//! 白名单（PRD ALR-06）：命中的事件不推送，仅记录本地日志。
//!
//! 支持维度：IP/CIDR（精确解析，配置错误直接失败）、用户（全等）、
//! 进程与路径（极简 glob：仅前缀/后缀 `*`，如 `python*`、`/var/lib/*`）。
//! 进程白名单有三个来源，语义一致：
//! - 配置 `whitelist.processes`（内联）；
//! - 规则文件 `whitelist.process_file`（默认 [`DEFAULT_PROCESS_FILE`]）：`honeyguard --allow-process`
//!   随时追加，守护进程启动时读取并跟随文件变化热加载（[`Whitelist::watch_rules`]）；
//! - 命令行 `--allow-pid`（按 pid，以启动时刻防 pid 复用，见 [`PidIdentity`]），仅当次运行有效。

use crate::config::WhitelistCfg;
use crate::detectors::process::parse_stat;
use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// 进程白名单规则文件的默认路径（配置 `whitelist.process_file` 可改）。
pub const DEFAULT_PROCESS_FILE: &str = "/etc/honeyguard/allow-processes";
/// 规则文件热加载的轮询间隔。
const RULES_RELOAD_INTERVAL: Duration = Duration::from_secs(10);
/// `--allow-process` 新建规则文件时写入的注释头。
const RULES_FILE_HEADER: &str = "# honeyguard 进程白名单：每行一个进程名或可执行文件路径（支持首尾 *），# 开头为注释。\n# 由 `honeyguard --allow-process <路径>` 维护，也可手工编辑；删除一行即取消放行。运行中的服务 10 秒内自动生效。\n";

#[derive(Debug, Default)]
pub struct Whitelist {
    nets: Vec<IpNet>,
    users: Vec<String>,
    /// 配置 `whitelist.processes` 的内联条目。
    processes: Vec<String>,
    paths: Vec<String>,
    /// `--allow-pid` 放行的进程快照。
    pids: Vec<PidIdentity>,
    /// 规则文件路径；文件不存在视为空。
    file: PathBuf,
    /// 规则文件的当前条目，可热替换（见 [`Whitelist::reload_process_file`]）。
    file_processes: RwLock<Vec<String>>,
}

/// 命令行 `--allow-pid` 放行的进程身份：pid + 启动时刻（`/proc/[pid]/stat` 第 22 字段）。
/// pid 会被复用：进程退出后同一个 pid 可能属于新进程，启动时刻不同就不再是放行的那个进程。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PidIdentity {
    pub pid: i32,
    pub starttime: u64,
}

impl PidIdentity {
    /// 读取进程当前身份；进程不存在（或 procfs 不可用）返回 None。
    pub fn read(pid: i32) -> Option<Self> {
        let content = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        Some(Self {
            pid,
            starttime: parse_stat(&content)?.starttime,
        })
    }

    /// 当前身份与快照一致（同一 pid 且启动时刻相同）。
    pub fn matches(&self, current: Option<Self>) -> bool {
        current == Some(*self)
    }
}

/// `honeyguard --allow-process` 的写入结果。
#[derive(Debug, PartialEq, Eq)]
pub struct Persisted {
    /// 本次新写入的条目（已规整）；为空表示所给条目都已在规则文件里。
    pub added: Vec<String>,
    /// 写入后规则文件里的全部条目。
    pub entries: Vec<String>,
}

impl Whitelist {
    pub fn from_cfg(cfg: &WhitelistCfg) -> Result<Self> {
        let mut nets = Vec::with_capacity(cfg.ips.len());
        for entry in &cfg.ips {
            let net = parse_net(entry.trim())
                .with_context(|| format!("whitelist.ips 存在无法解析的 IP/CIDR: {entry}"))?;
            nets.push(net);
        }
        let file = cfg
            .process_file
            .clone()
            .unwrap_or_else(|| PathBuf::from(DEFAULT_PROCESS_FILE));
        let file_processes = parse_rule_lines(&read_rule_file(&file)?);
        if !cfg.users.is_empty()
            || !cfg.processes.is_empty()
            || !cfg.paths.is_empty()
            || !file_processes.is_empty()
        {
            tracing::info!(
                ips = nets.len(),
                users = cfg.users.len(),
                processes = cfg.processes.len(),
                file_processes = file_processes.len(),
                file = %file.display(),
                paths = cfg.paths.len(),
                "已加载白名单"
            );
        }
        Ok(Self {
            nets,
            users: cfg.users.clone(),
            processes: cfg.processes.clone(),
            paths: cfg.paths.clone(),
            pids: Vec::new(),
            file,
            file_processes: RwLock::new(file_processes),
        })
    }

    /// 快照命令行 `--allow-pid` 指定的进程：pid 不存在直接失败（命令行写错应立刻暴露）。
    pub fn add_pids(&mut self, pids: &[u32]) -> Result<()> {
        for &pid in pids {
            let pid = i32::try_from(pid).context("--allow-pid 超出 pid 取值范围")?;
            if self.pids.iter().any(|p| p.pid == pid) {
                continue;
            }
            let identity = PidIdentity::read(pid).with_context(|| {
                format!("--allow-pid {pid}：读取 /proc/{pid}/stat 失败（进程不存在或非 Linux）")
            })?;
            self.pids.push(identity);
        }
        Ok(())
    }

    /// 进程白名单规则文件路径（`honeyguard --allow-process` 写入此处）。
    pub fn process_file(&self) -> &Path {
        &self.file
    }

    /// 规则文件当前生效的条目。
    pub fn file_processes(&self) -> Vec<String> {
        self.file_processes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 校验辅助：所有条目必须可解析，用于配置加载阶段提前失败。
    pub fn validate(cfg: &WhitelistCfg) -> Result<()> {
        for entry in &cfg.ips {
            if parse_net(entry.trim()).is_none() {
                bail!("whitelist.ips 存在无法解析的 IP/CIDR: {entry}");
            }
        }
        Ok(())
    }

    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        self.nets.iter().any(|n| n.contains(&ip))
    }

    pub fn allows_user(&self, user: &str) -> bool {
        self.users.iter().any(|u| u == user)
    }

    /// 进程名/可执行文件路径是否命中进程白名单（配置内联条目或规则文件条目）。
    pub fn allows_process(&self, name_or_path: &str) -> bool {
        self.processes.iter().any(|p| glob_match(p, name_or_path))
            || self
                .file_processes
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .any(|p| glob_match(p, name_or_path))
    }

    pub fn allows_path(&self, path: &str) -> bool {
        self.paths.iter().any(|p| glob_match(p, path))
    }

    /// pid 是否为放行且仍在运行的那个进程（启动时刻与快照一致，防 pid 复用误放行）。
    pub fn allows_pid(&self, pid: i32) -> bool {
        self.pids
            .iter()
            .any(|p| p.pid == pid && p.matches(PidIdentity::read(pid)))
    }

    /// 是否有进程维度的白名单（名/路径或 pid）：检测器据此决定是否值得反查 socket 归属进程。
    pub fn has_processes(&self) -> bool {
        !self.processes.is_empty()
            || !self
                .file_processes
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
            || !self.pids.is_empty()
    }

    /// 已退出（或 pid 已被复用）的放行 pid，供检测器提示放行已失效。
    pub fn exited_pids(&self) -> Vec<i32> {
        self.pids
            .iter()
            .filter(|p| !p.matches(PidIdentity::read(p.pid)))
            .map(|p| p.pid)
            .collect()
    }

    /// 重读规则文件：条目有变化才替换并记日志，返回是否变化。读取失败时报错，现有条目保持不动。
    pub fn reload_process_file(&self) -> Result<bool> {
        let fresh = parse_rule_lines(&read_rule_file(&self.file)?);
        let mut current = self
            .file_processes
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if *current == fresh {
            return Ok(false);
        }
        tracing::info!(
            file = %self.file.display(),
            entries = fresh.len(),
            "进程白名单规则文件已变化，已重载"
        );
        *current = fresh;
        Ok(true)
    }

    /// 常驻：按固定间隔跟随规则文件变化（PRD CFG-02 的进程白名单部分）。
    /// 读失败只告警、沿用现有条目，不让规则文件的问题中断检测。
    pub async fn watch_rules(whitelist: Arc<Whitelist>, token: CancellationToken) -> Result<()> {
        tracing::info!(
            file = %whitelist.file.display(),
            interval_sec = RULES_RELOAD_INTERVAL.as_secs(),
            "进程白名单规则文件监听已启动"
        );
        loop {
            tokio::select! {
                _ = tokio::time::sleep(RULES_RELOAD_INTERVAL) => {}
                _ = token.cancelled() => {
                    tracing::info!("进程白名单规则文件监听退出");
                    return Ok(());
                }
            }
            if let Err(err) = whitelist.reload_process_file() {
                tracing::warn!(error = %err, "进程白名单规则文件重载失败，沿用现有条目");
            }
        }
    }
}

/// 把进程写入规则文件（`honeyguard --allow-process`）：规整校验后只追加缺失的条目，重复不写；
/// 文件不存在时先写注释头。返回本次新增与当前全部条目。
pub fn persist_processes(file: &Path, names: &[String]) -> Result<Persisted> {
    let raw = read_rule_file(file)?;
    let mut entries = parse_rule_lines(&raw);
    let mut added = Vec::new();
    for name in names {
        let entry = normalize_process_entry(name)?;
        if !entries.contains(&entry) {
            entries.push(entry.clone());
            added.push(entry);
        }
    }
    if !added.is_empty() {
        if let Some(dir) = file.parent()
            && !dir.as_os_str().is_empty()
        {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("创建目录失败: {}", dir.display()))?;
        }
        let mut out = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(file)
            .with_context(|| {
                format!(
                    "打开进程白名单规则文件失败: {}（需要写权限，以 root 运行？）",
                    file.display()
                )
            })?;
        let mut buf = String::new();
        if raw.is_empty() {
            buf.push_str(RULES_FILE_HEADER);
        } else if !raw.ends_with('\n') {
            buf.push('\n'); // 原文件末行没有换行，先补上以免粘连
        }
        for entry in &added {
            buf.push_str(entry);
            buf.push('\n');
        }
        out.write_all(buf.as_bytes())
            .with_context(|| format!("写入进程白名单规则文件失败: {}", file.display()))?;
    }
    Ok(Persisted { added, entries })
}

/// 读取规则文件原文；文件不存在视为空，其他读取失败报错。
fn read_rule_file(file: &Path) -> Result<String> {
    match std::fs::read_to_string(file) {
        Ok(content) => Ok(content),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(err) => {
            Err(err).with_context(|| format!("读取进程白名单规则文件失败: {}", file.display()))
        }
    }
}

/// 解析规则文件内容：去 `#` 注释、去空白、保序去重（口径同黑名单文件）。
pub fn parse_rule_lines(content: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in content.lines() {
        let entry = line.split('#').next().unwrap_or("").trim();
        if !entry.is_empty() && !out.iter().any(|e| e == entry) {
            out.push(entry.to_string());
        }
    }
    out
}

/// 规整 `--allow-process` 条目。形如路径的条目（含 `/` 且无 `*`）解析为真实绝对路径：
/// `/proc/<pid>/exe` 记录的是真实路径，符号链接与相对路径不规整就匹配不上；路径不存在直接报错，
/// 避免手误写进规则后以为已放行。
fn normalize_process_entry(name: &str) -> Result<String> {
    let name = cli_process_entry(name)?;
    if name.contains('/') && !name.contains('*') {
        return std::fs::canonicalize(name)
            .map(|p| p.to_string_lossy().into_owned())
            .with_context(|| format!("--allow-process {name}：路径不存在"));
    }
    Ok(name.to_string())
}

/// 规整命令行 `--allow-process` 条目：去首尾空白，空值报错；`*` 会放行全部进程，给出提示。
fn cli_process_entry(name: &str) -> Result<&str> {
    let name = name.trim();
    if name.is_empty() {
        bail!("--allow-process 不能为空");
    }
    if name == "*" {
        tracing::warn!(
            "--allow-process * 将放行全部进程：出站检测、行为画像与挖矿检测对所有进程失效"
        );
    }
    Ok(name)
}

/// 解析 "a.b.c.d/nn"、IPv6 CIDR，或裸 IP（视为 /32 或 /128 主机掩码）。
fn parse_net(s: &str) -> Option<IpNet> {
    if let Ok(net) = IpNet::from_str(s) {
        return Some(net);
    }
    match IpAddr::from_str(s) {
        Ok(IpAddr::V4(v4)) => ipnet::Ipv4Net::new(v4, 32).ok().map(IpNet::V4),
        Ok(IpAddr::V6(v6)) => ipnet::Ipv6Net::new(v6, 128).ok().map(IpNet::V6),
        Err(_) => None,
    }
}

/// 极简 glob：仅支持尾部 `*`（前缀匹配）或头部 `*`（后缀匹配），其余全等。
fn glob_match(pattern: &str, target: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        target.starts_with(prefix)
    } else if let Some(suffix) = pattern.strip_prefix('*') {
        target.ends_with(suffix)
    } else {
        pattern == target
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wl(ips: &[&str], users: &[&str], processes: &[&str]) -> Whitelist {
        Whitelist {
            nets: ips.iter().map(|s| parse_net(s).unwrap()).collect(),
            users: users.iter().map(|s| s.to_string()).collect(),
            processes: processes.iter().map(|s| s.to_string()).collect(),
            paths: vec![],
            pids: vec![],
            file: PathBuf::new(),
            file_processes: RwLock::new(Vec::new()),
        }
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn ip_cidr_matching() {
        let w = wl(
            &["203.0.113.0/24", "2001:db8::/32", "198.51.100.7"],
            &[],
            &[],
        );
        let ip = |s: &str| IpAddr::from_str(s).unwrap();
        assert!(w.allows_ip(ip("203.0.113.45")));
        assert!(w.allows_ip(ip("203.0.113.255")));
        assert!(w.allows_ip(ip("2001:db8::1")));
        assert!(w.allows_ip(ip("198.51.100.7")), "裸 IP 应视为 /32");
        assert!(!w.allows_ip(ip("203.0.114.1")));
        assert!(!w.allows_ip(ip("192.0.2.1")));
    }

    #[test]
    fn user_and_process_matching() {
        let w = wl(&[], &["deploy"], &["kube-*", "python3"]);
        assert!(w.allows_user("deploy"));
        assert!(!w.allows_user("root"));
        assert!(w.allows_process("kube-proxy"));
        assert!(w.allows_process("python3"));
        assert!(!w.allows_process("python3.10"));
        assert!(!w.allows_process("xmrig"));
    }

    #[test]
    fn rule_lines_strip_comments_and_duplicates() {
        let parsed = parse_rule_lines(
            "# 注释\n\n  xray  \n/usr/local/bin/frpc # 行尾注释\nxray\n#/opt/gone\n",
        );
        assert_eq!(parsed, names(&["xray", "/usr/local/bin/frpc"]));
    }

    #[test]
    fn persist_creates_file_and_dedupes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("rules").join("allow-processes");
        let tool = dir.path().join("tool");
        std::fs::write(&tool, "#!/bin/sh\n").unwrap();
        let real = std::fs::canonicalize(&tool)
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let first = persist_processes(
            &file,
            &names(&["/opt/frp/*", " xray ", &tool.to_string_lossy(), "xray"]),
        )
        .unwrap();
        assert_eq!(
            first.added,
            names(&["/opt/frp/*", "xray", &real]),
            "去空白、路径规整为真实路径、重复条目只保留一条"
        );
        assert_eq!(first.entries, first.added);
        let content = std::fs::read_to_string(&file).unwrap();
        assert!(
            content.starts_with("# honeyguard 进程白名单"),
            "新文件先写注释头；所在目录不存在会一并创建"
        );

        let again = persist_processes(&file, &names(&["xray", &real])).unwrap();
        assert!(again.added.is_empty(), "已有条目不重复写入");
        assert_eq!(again.entries, first.entries);
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            content,
            "没有新增时文件保持原样"
        );

        std::fs::write(&file, "xray").unwrap(); // 末行没有换行
        persist_processes(&file, &names(&["curl"])).unwrap();
        assert_eq!(
            std::fs::read_to_string(&file).unwrap(),
            "xray\ncurl\n",
            "先补换行，不与原末行粘连"
        );
    }

    #[test]
    fn persist_rejects_missing_path_and_empty_name() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("allow-processes");
        let err = persist_processes(&file, &names(&["/no/such/bin/xray"])).unwrap_err();
        assert!(format!("{err:#}").contains("路径不存在"));
        assert!(!file.exists(), "校验失败不应留下文件");
        assert!(persist_processes(&file, &names(&["  "])).is_err());
    }

    #[test]
    fn reload_follows_rule_file_changes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("allow-processes");
        let cfg = WhitelistCfg {
            process_file: Some(file.clone()),
            ..Default::default()
        };
        let w = Whitelist::from_cfg(&cfg).unwrap();
        assert!(!w.has_processes(), "文件不存在视为空");

        std::fs::write(&file, "a\n# c\nb\n").unwrap();
        assert!(w.reload_process_file().unwrap(), "内容变化应报告");
        assert!(w.allows_process("a") && w.allows_process("b"));
        assert!(!w.allows_process("c"), "注释行不是条目");
        assert!(!w.reload_process_file().unwrap(), "内容未变不重复报告");

        std::fs::write(&file, "a\n").unwrap();
        assert!(w.reload_process_file().unwrap(), "删除条目也是变化");
        assert!(w.allows_process("a") && !w.allows_process("b"));

        std::fs::remove_file(&file).unwrap();
        assert!(w.reload_process_file().unwrap());
        assert!(!w.has_processes(), "文件被删后回到空");
    }

    #[test]
    fn unreadable_rule_file_fails_config_load() {
        let dir = tempfile::tempdir().unwrap();
        // 用目录冒充文件：读取必然失败且不是 NotFound
        let cfg = WhitelistCfg {
            process_file: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        assert!(
            Whitelist::from_cfg(&cfg).is_err(),
            "读不了的规则文件应在启动时报错"
        );
    }

    #[cfg(unix)]
    #[test]
    fn persist_resolves_symlink_to_real_path() {
        let dir = tempfile::tempdir().unwrap();
        let tool = dir.path().join("tool");
        std::fs::write(&tool, "#!/bin/sh\n").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&tool, &link).unwrap();
        let file = dir.path().join("allow-processes");
        let real = std::fs::canonicalize(&tool)
            .unwrap()
            .to_string_lossy()
            .into_owned();

        let first = persist_processes(&file, &names(&[&link.to_string_lossy()])).unwrap();
        assert_eq!(first.entries, vec![real.clone()], "写入的应是真实路径");
        let again = persist_processes(&file, &names(&[&tool.to_string_lossy()])).unwrap();
        assert!(again.added.is_empty(), "同一文件的另一种写法不应重复写入");
        let content = std::fs::read_to_string(&file).unwrap();
        assert!(
            content.starts_with("# honeyguard 进程白名单"),
            "新文件先写注释头"
        );
        assert_eq!(content.lines().filter(|l| !l.starts_with('#')).count(), 1);
    }

    #[test]
    fn pid_identity_requires_same_starttime() {
        let snapshot = PidIdentity {
            pid: 4242,
            starttime: 98765,
        };
        assert!(snapshot.matches(Some(snapshot)));
        assert!(
            !snapshot.matches(Some(PidIdentity {
                pid: 4242,
                starttime: 98766
            })),
            "pid 被复用：启动时刻不同即不是放行的那个进程"
        );
        assert!(!snapshot.matches(Some(PidIdentity {
            pid: 4243,
            starttime: 98765
        })));
        assert!(!snapshot.matches(None), "进程已退出");
    }

    #[test]
    fn pid_whitelist_rejects_mismatched_snapshot() {
        let me = std::process::id() as i32;
        let w = Whitelist {
            pids: vec![PidIdentity {
                pid: me,
                starttime: u64::MAX,
            }],
            ..Default::default()
        };
        assert!(w.has_processes());
        // 快照的启动时刻不可能命中（非 Linux 无 procfs 时同样不放行）
        assert!(!w.allows_pid(me));
        assert!(!w.allows_pid(me + 1), "未放行的 pid");
        assert_eq!(w.exited_pids(), vec![me]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pid_whitelist_matches_live_process() {
        let me = std::process::id();
        let mut w = Whitelist::default();
        w.add_pids(&[me, me]).unwrap();
        assert_eq!(w.pids.len(), 1, "重复 pid 不重复快照");
        assert!(w.allows_pid(me as i32));
        assert!(w.exited_pids().is_empty());
        // 超过默认 pid_max 的 pid 不可能存在
        assert!(w.add_pids(&[4_200_000]).is_err(), "不存在的 pid 应报错");
    }

    #[test]
    fn invalid_cidr_rejected() {
        assert!(
            Whitelist::validate(&WhitelistCfg {
                ips: vec!["not-a-cidr".to_string()],
                ..Default::default()
            })
            .is_err()
        );
    }
}
