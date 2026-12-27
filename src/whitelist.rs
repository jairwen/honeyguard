//! 白名单（PRD ALR-06）：命中的事件不推送，仅记录本地日志。
//!
//! 支持维度：IP/CIDR（精确解析，配置错误直接失败）、用户（全等）、
//! 进程与路径（极简 glob：仅前缀/后缀 `*`，如 `python*`、`/var/lib/*`）。
//! 进程白名单除配置 `whitelist.processes` 外还可由命令行追加：`--allow-process`（名/路径，
//! 与配置同义）与 `--allow-pid`（按 pid，以启动时刻防 pid 复用，见 [`PidIdentity`]）。

use crate::config::WhitelistCfg;
use crate::detectors::process::parse_stat;
use anyhow::{Context, Result, bail};
use ipnet::IpNet;
use std::net::IpAddr;
use std::str::FromStr;

#[derive(Debug, Default)]
pub struct Whitelist {
    nets: Vec<IpNet>,
    users: Vec<String>,
    processes: Vec<String>,
    paths: Vec<String>,
    /// `--allow-pid` 放行的进程快照。
    pids: Vec<PidIdentity>,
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

impl Whitelist {
    pub fn from_cfg(cfg: &WhitelistCfg) -> Result<Self> {
        let mut nets = Vec::with_capacity(cfg.ips.len());
        for entry in &cfg.ips {
            let net = parse_net(entry.trim())
                .with_context(|| format!("whitelist.ips 存在无法解析的 IP/CIDR: {entry}"))?;
            nets.push(net);
        }
        if !cfg.users.is_empty() || !cfg.processes.is_empty() || !cfg.paths.is_empty() {
            tracing::info!(
                ips = nets.len(),
                users = cfg.users.len(),
                processes = cfg.processes.len(),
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
        })
    }

    /// 追加命令行 `--allow-process` 的进程名/路径（与配置 `whitelist.processes` 同义，重复条目不重复追加）。
    pub fn add_processes(
        &mut self,
        names: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Result<()> {
        for name in names {
            let name = cli_process_entry(name.as_ref())?;
            if !self.processes.iter().any(|p| p == name) {
                self.processes.push(name.to_string());
            }
        }
        Ok(())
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

    pub fn allows_process(&self, name_or_path: &str) -> bool {
        self.processes.iter().any(|p| glob_match(p, name_or_path))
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
        !self.processes.is_empty() || !self.pids.is_empty()
    }

    /// 已退出（或 pid 已被复用）的放行 pid，供检测器提示放行已失效。
    pub fn exited_pids(&self) -> Vec<i32> {
        self.pids
            .iter()
            .filter(|p| !p.matches(PidIdentity::read(p.pid)))
            .map(|p| p.pid)
            .collect()
    }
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

/// 规整命令行 `--allow-process` 条目：去首尾空白，空值报错；`*` 会放行全部进程，给出提示。
/// 返回借用自入参的条目，`run` 与 `once` 共用，保证校验口径一致。
pub fn cli_process_entry(name: &str) -> Result<&str> {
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
        }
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
    fn cli_processes_appended_and_validated() {
        let mut w = Whitelist::default();
        assert!(!w.has_processes());
        w.add_processes([" xray ", "/usr/local/bin/frpc"]).unwrap();
        assert!(w.allows_process("xray"));
        assert!(w.allows_process("/usr/local/bin/frpc"));
        assert!(w.has_processes());
        w.add_processes(["xray"]).unwrap();
        assert_eq!(w.processes.len(), 2, "重复条目不重复追加");
        assert!(w.add_processes(["  "]).is_err(), "空条目应报错");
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
