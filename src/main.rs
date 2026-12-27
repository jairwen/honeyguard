use anyhow::{Context, Result, bail};
use clap::{ArgAction, Parser, Subcommand};
use honeyguard::alert::{self, Alert, Level};
use honeyguard::ban;
use honeyguard::config::{self, Config};
use honeyguard::detectors;
use honeyguard::egress;
use honeyguard::lifecycle;
use honeyguard::logging;
use honeyguard::notify::{Delivery, Notifier, webhook};
use honeyguard::whitelist::Whitelist;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// honeyguard — 轻量级 Linux VPS 入侵威胁检测与告警 Agent。
#[derive(Parser)]
#[command(
    name = "honeyguard",
    version,
    about = "轻量级 Linux VPS 入侵威胁检测与告警 Agent",
    disable_help_subcommand = true,
    arg_required_else_help = true
)]
struct Cli {
    /// 配置文件路径（默认 $HONEYGUARD_CONFIG > /etc/honeyguard/config.toml > ./config.toml）
    #[arg(short, long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,

    /// 提高日志详细度：-v 输出 debug，-vv 输出 trace
    #[arg(short, long, global = true, action = ArgAction::Count)]
    verbose: u8,

    /// 把本地进程加入白名单规则文件并持久化（可重复；服务运行中也可随时执行，10 秒内自动生效）：
    /// 进程名或可执行文件路径，支持首尾 *（如 xray、/usr/local/bin/frpc）。该进程的出站通信不做任何检查
    /// （含恶意 IP 黑名单），也不进入行为画像。不带子命令时写入后即退出
    #[arg(long = "allow-process", global = true, value_name = "NAME|PATH")]
    allow_process: Vec<String>,

    /// 按 pid 临时放行本地进程（仅本次运行有效），可重复；放行范围同 --allow-process。
    /// 进程重启后 pid 变化即失效；以启动时刻校验，pid 被复用不会误放行
    #[arg(
        long = "allow-pid",
        global = true,
        value_name = "PID",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    allow_pid: Vec<u32>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// 前台运行（生产环境由 systemd 以 honeyguard.service 拉起）
    Run,
    /// 校验配置并打印策略摘要后退出（检测器在 run 中持续运行）
    Once,
    /// 向已配置的 Webhook 发送三级测试告警
    TestAlert,
    /// 重建文件完整性与监听端口基线（当前状态视为正常，之后的变化才告警）
    Baseline {
        /// 无交互意义占位：update 本身即重建
        #[arg(long)]
        force: bool,
    },
    /// 环境自检：配置、权限、日志源、状态库、Webhook 连通性
    Doctor,
    /// 列出封禁记录（状态库 + 防火墙实际规则对账）
    Bans,
    /// 手动封禁 IP（永久；写入防火墙与状态库，用于人工处置或链路验证）
    Ban {
        ip: IpAddr,
        /// 允许封禁内网/私网地址（默认拒绝，防误封网关/跳板机）
        #[arg(long)]
        allow_private: bool,
    },
    /// 手动解封 IP（删除防火墙规则与状态库记录；封禁误伤时的应急通道）
    Unban {
        /// 要解封的 IP（可多个）
        ips: Vec<IpAddr>,
        /// 解封全部
        #[arg(long)]
        all: bool,
    },
    /// 自更新到最新 Release（下载、sha256 校验、原子替换并重启服务）
    Update {
        /// 只检查是否有新版本，不执行更新
        #[arg(long)]
        check: bool,
    },
    /// 打印版本信息
    Version,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    logging::init(cli.verbose)?;
    // --allow-process 是「写入规则文件」的动作：无论是否带子命令，先落盘再继续
    if !cli.allow_process.is_empty() {
        persist_allow_process(&cli)?;
    }
    match cli.command {
        None if cli.allow_process.is_empty() => Err(anyhow::anyhow!(
            "缺少子命令：--help 查看用法；--allow-process <路径> 可添加进程白名单"
        )),
        None => Ok(()), // 只执行了 --allow-process
        Some(Command::Run) => cmd_run(&cli).await,
        Some(Command::Once) => cmd_once(&cli),
        Some(Command::TestAlert) => cmd_test_alert(&cli).await,
        Some(Command::Baseline { .. }) => cmd_baseline(&cli),
        Some(Command::Doctor) => cmd_doctor(&cli).await,
        Some(Command::Bans) => cmd_bans().await,
        Some(Command::Ban { ip, allow_private }) => cmd_ban(ip, allow_private).await,
        Some(Command::Unban { ips, all }) => cmd_unban(ips, all).await,
        Some(Command::Update { check }) => {
            // update 不依赖完整配置可用：镜像设置尽力读取，配置坏了也能升级
            let mirror = load_config(&cli.config)
                .ok()
                .and_then(|cfg| cfg.server.update_mirror);
            honeyguard::update::run(check, mirror.as_deref()).await
        }
        Some(Command::Version) => {
            println!(
                "honeyguard {} ({} {})",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            Ok(())
        }
    }
}

/// `honeyguard --allow-process`：写入进程白名单规则文件，随时可执行；运行中的服务 10 秒内自动生效。
/// 规则文件路径取配置 `whitelist.process_file`，配置不可用时退回默认路径——加白名单不该被
/// 配置问题挡住（同 update 的处理）。
fn persist_allow_process(cli: &Cli) -> Result<()> {
    let file = load_config(&cli.config)
        .ok()
        .and_then(|cfg| cfg.whitelist.process_file)
        .unwrap_or_else(|| PathBuf::from(honeyguard::whitelist::DEFAULT_PROCESS_FILE));
    let persisted = honeyguard::whitelist::persist_processes(&file, &cli.allow_process)?;
    if persisted.added.is_empty() {
        println!("已在进程白名单规则文件中，未重复写入：{}", file.display());
    } else {
        println!(
            "已写入进程白名单规则文件 {}（新增 {} 条）：",
            file.display(),
            persisted.added.len()
        );
        for entry in &persisted.added {
            println!("  {entry}");
        }
        println!(
            "放行进程的出站通信不做任何检查（含恶意 IP 黑名单）；运行中的 honeyguard 10 秒内自动生效。"
        );
    }
    Ok(())
}

fn load_config(path: &Option<PathBuf>) -> Result<Config> {
    let path = path
        .clone()
        .or_else(config::default_path)
        .context("未找到配置文件：请通过 --config 指定，或放置到 /etc/honeyguard/config.toml（示例见仓库根目录 config.example.toml）")?;
    let cfg = Config::load(&path)?;
    if let Some(host) = cfg.server.host.as_deref().filter(|h| !h.trim().is_empty()) {
        alert::set_host(host);
    }
    tracing::info!(config = %path.display(), "已加载配置");
    Ok(cfg)
}

async fn cmd_run(cli: &Cli) -> Result<()> {
    let cfg = load_config(&cli.config)?;
    let mut whitelist = Whitelist::from_cfg(&cfg.whitelist)?;
    // --allow-pid 仅当次运行有效：在此快照启动时刻，进程不存在直接失败
    whitelist.add_pids(&cli.allow_pid)?;
    if !cli.allow_pid.is_empty() {
        tracing::info!(pids = ?cli.allow_pid, "已追加命令行 pid 白名单（仅当次运行有效）");
    }
    let whitelist = Arc::new(whitelist);
    let store = match honeyguard::store::Store::open_default() {
        Ok(store) => {
            tracing::info!(db = honeyguard::store::DEFAULT_DB_PATH, "状态数据库已打开");
            Some(Arc::new(store))
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                "状态数据库不可用：告警不持久化（断网恢复后不补发），new_ip 模式重启后重置"
            );
            None
        }
    };
    let client = webhook::http_client();
    // 启动上报要带节点标识 NODEA(1.2.3.4)：先尽力探测一次出口 IP，离线时按预算放弃
    if cfg.server.egress_ip {
        egress::refresh_within(&client, egress::STARTUP_PROBE_BUDGET).await;
    }
    let (notifier, done) = Notifier::start(
        cfg.alert.clone(),
        cfg.alert.webhooks.clone(),
        Delivery::Webhook(client.clone()),
        store.clone(),
    );
    let startup = report_startup(&notifier, store.as_deref()).await;
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        host = %alert::host(),
        webhooks = cfg.alert.webhooks.len(),
        min_level = %cfg.alert.min_level,
        persist = store.is_some(),
        startup = ?startup,
        "honeyguard 已启动"
    );

    // 检测器注册：每个检测器由 supervised 监督，崩溃后自动重启（PRD NF-02）；
    // shutdown_token 负责让全部检测器释放 Notifier 克隆，分发器才能正常退出。
    let shutdown_token = tokio_util::sync::CancellationToken::new();
    let mut detector_tasks = Vec::new();
    let d = cfg.detector.clone();
    if d.ssh_bruteforce.enabled || d.ssh_login.enabled {
        let (brute, login) = (d.ssh_bruteforce.clone(), d.ssh_login.clone());
        let (wl, n, st) = (whitelist.clone(), notifier.clone(), store.clone());
        let token = shutdown_token.clone();
        let firewall: Option<Arc<dyn ban::Firewall>> = if brute.ban.enabled {
            match ban::detect().await {
                Ok(fw) => {
                    tracing::info!(
                        backend = fw.name(),
                        duration = brute.ban.duration_sec,
                        "自动封禁已就绪（达到 ssh_bruteforce 阈值即封禁来源 IP）"
                    );
                    Some(Arc::from(fw))
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "自动封禁不可用：达到阈值仅告警不封禁（doctor 可诊断）"
                    );
                    None
                }
            }
        } else {
            None
        };
        detector_tasks.push(tokio::spawn(detectors::supervised(
            "ssh",
            token,
            move |t| {
                detectors::ssh::run(
                    brute.clone(),
                    login.clone(),
                    wl.clone(),
                    n.clone(),
                    st.clone(),
                    firewall.clone(),
                    t,
                )
            },
        )));
    }
    if d.outbound.enabled {
        let outbound = d.outbound.clone();
        let (wl, n, st) = (whitelist.clone(), notifier.clone(), store.clone());
        let token = shutdown_token.clone();
        detector_tasks.push(tokio::spawn(detectors::supervised(
            "outbound",
            token,
            move |t| detectors::net::run(outbound.clone(), wl.clone(), n.clone(), st.clone(), t),
        )));
    }
    if d.process.enabled {
        let process = d.process.clone();
        let (wl, n) = (whitelist.clone(), notifier.clone());
        let token = shutdown_token.clone();
        detector_tasks.push(tokio::spawn(detectors::supervised(
            "process",
            token,
            move |t| detectors::process::run(process.clone(), wl.clone(), n.clone(), t),
        )));
    }
    if d.file_integrity.enabled {
        let fim = d.file_integrity.clone();
        let (wl, n, st) = (whitelist.clone(), notifier.clone(), store.clone());
        let token = shutdown_token.clone();
        detector_tasks.push(tokio::spawn(detectors::supervised(
            "file_integrity",
            token,
            move |t| detectors::fim::run(fim.clone(), wl.clone(), n.clone(), st.clone(), t),
        )));
    }
    if d.listen_ports.enabled {
        let ports = d.listen_ports.clone();
        let (n, st) = (notifier.clone(), store.clone());
        let token = shutdown_token.clone();
        detector_tasks.push(tokio::spawn(detectors::supervised(
            "listen_ports",
            token,
            move |t| detectors::ports::run(ports.clone(), n.clone(), st.clone(), t),
        )));
    }
    if d.behavior.enabled {
        let behavior = d.behavior.clone();
        let (wl, n, st) = (whitelist.clone(), notifier.clone(), store.clone());
        let token = shutdown_token.clone();
        detector_tasks.push(tokio::spawn(detectors::supervised(
            "behavior",
            token,
            move |t| {
                detectors::behavior::run(behavior.clone(), wl.clone(), n.clone(), st.clone(), t)
            },
        )));
    }
    if cfg.alert.heartbeat.enabled || cfg.alert.digest.enabled {
        let (hb, dg) = (cfg.alert.heartbeat, cfg.alert.digest);
        let (n, st) = (notifier.clone(), store.clone());
        let token = shutdown_token.clone();
        detector_tasks.push(tokio::spawn(detectors::supervised(
            "report",
            token,
            move |t| detectors::report::run(hb, dg, n.clone(), st.clone(), t),
        )));
    }
    if cfg.server.egress_ip {
        let token = shutdown_token.clone();
        let egress_client = client.clone();
        detector_tasks.push(tokio::spawn(detectors::supervised(
            "egress",
            token,
            move |t| egress::run(egress_client.clone(), t),
        )));
    }
    // 自动升级（PRD DEP-03）：定时检查 Release，有新版即替换二进制并重启服务
    if cfg.server.auto_update.enabled {
        let (interval_sec, mirror) = (
            cfg.server.auto_update.interval_sec,
            cfg.server.update_mirror.clone(),
        );
        let (n, st) = (notifier.clone(), store.clone());
        let token = shutdown_token.clone();
        detector_tasks.push(tokio::spawn(detectors::supervised(
            "auto_update",
            token,
            move |t| {
                honeyguard::update::auto_run(interval_sec, mirror.clone(), n.clone(), st.clone(), t)
            },
        )));
    }
    // 进程白名单规则文件热加载（honeyguard --allow-process 随时写入，PRD CFG-02 的进程白名单部分）
    {
        let (wl, token) = (whitelist.clone(), shutdown_token.clone());
        detector_tasks.push(tokio::spawn(detectors::supervised(
            "process_rules",
            token,
            move |t| Whitelist::watch_rules(wl.clone(), t),
        )));
    }

    wait_for_shutdown().await;
    tracing::info!("收到退出信号，正在停止…");
    // 记下正常退出：下次启动据此上报为“服务重启”，而不是“上次运行未正常退出”
    lifecycle::record_stop(store.as_deref(), chrono::Utc::now().timestamp());
    shutdown_token.cancel();
    for task in detector_tasks {
        let _ = task.await;
    }
    drop(notifier);
    done.shutdown().await?;
    Ok(())
}

/// 启动上报（PRD ALR-11）：每次进程启动推送一条——首次启动 / 服务重启 / 机器重启 /
/// 异常退出后拉起，附版本变化与离线期间的积压告警数。返回判定出的启动原因（记日志用）。
async fn report_startup(
    notifier: &Notifier,
    store: Option<&honeyguard::store::Store>,
) -> lifecycle::Reason {
    let boot = lifecycle::boot_id();
    let startup = lifecycle::record_start(store, boot.as_deref(), chrono::Utc::now().timestamp());
    if let Some(alert) = startup.alert
        && let Err(err) = notifier.publish(alert).await
    {
        tracing::warn!(error = %err, "启动上报发布失败");
    }
    startup.reason
}

fn cmd_baseline(cli: &Cli) -> Result<()> {
    let cfg = load_config(&cli.config)?;
    let store = honeyguard::store::Store::open_default()
        .context("状态数据库不可用，无法重建基线（以 root 运行？）")?;
    let (files, users, suid) =
        detectors::fim::rebuild_baseline(&cfg.detector.file_integrity, &store)?;
    let ports = detectors::ports::rebuild_baseline(&store)?;
    println!("基线已重建（当前状态视为正常）：");
    println!("  受控文件   : {files} 个");
    println!("  可登录用户 : {users} 个");
    println!("  SUID 文件  : {suid} 个");
    println!("  监听端口   : {ports} 个");
    let (procs, pairs) = store.behavior_clear()?;
    if procs > 0 || pairs > 0 {
        println!(
            "  行为画像   : 已清空（{} 个进程 / {} 条关系），重新进入观测学习期",
            procs, pairs
        );
    } else {
        println!("  行为画像   : 空（将由 behavior 检测器首轮普查建立）");
    }
    Ok(())
}

async fn cmd_doctor(cli: &Cli) -> Result<()> {
    let mut ok = true;
    let mut check = |name: &str, pass: bool, detail: String| {
        ok &= pass;
        println!(
            "  [{}] {name:<14} {detail}",
            if pass { "OK " } else { "FAIL" }
        );
    };

    println!("honeyguard doctor");
    // 1. 配置
    match load_config(&cli.config) {
        Ok(cfg) => {
            check(
                "配置文件",
                true,
                format!("{} 个 webhook", cfg.alert.webhooks.len()),
            );
            // 2. root 权限
            let root = nix_uid() == 0;
            check(
                "root 权限",
                root,
                if root {
                    "以 root 运行".into()
                } else {
                    "非 root，部分检测器受限".into()
                },
            );
            // 3. 日志源
            let journalctl = which("journalctl");
            let auth_log = std::path::Path::new("/var/log/auth.log").exists();
            let log_ok = journalctl || auth_log;
            check(
                "SSH 日志源",
                log_ok,
                if journalctl {
                    "journald".into()
                } else if auth_log {
                    "/var/log/auth.log".into()
                } else {
                    "不可用（SSH 检测器不工作）".into()
                },
            );
            // 3.5 自动封禁后端（仅在配置开启 ban 时检查）
            if cfg.detector.ssh_bruteforce.enabled && cfg.detector.ssh_bruteforce.ban.enabled {
                match ban::detect().await {
                    Ok(fw) => check("封禁后端", true, fw.name().into()),
                    Err(err) => check("封禁后端", false, format!("{err:#}")),
                }
            }
            // 4. /proc
            let proc_ok = std::path::Path::new("/proc/net/tcp").exists();
            check(
                "procfs",
                proc_ok,
                if proc_ok {
                    "/proc/net 可读".into()
                } else {
                    "不可用（外连/进程/端口检测器不工作）".into()
                },
            );
            // 5. 状态库
            match honeyguard::store::Store::open_default() {
                Ok(store) => {
                    let pending = store.outbox_pending_count().unwrap_or(-1);
                    check("状态数据库", true, format!("可写，待发积压 {pending} 条"));
                }
                Err(err) => check("状态数据库", false, format!("{err}")),
            }
            // 6. Webhook 连通性（发送空 JSON，收到任意 HTTP 响应即视为可达）
            let client = webhook::http_client();
            for wh in &cfg.alert.webhooks {
                let reachable = client
                    .post(&wh.url)
                    .header("Content-Type", "application/json")
                    .body("{}")
                    .send()
                    .await;
                match reachable {
                    Ok(resp) => check(
                        "webhook",
                        true,
                        format!("{} 返回 HTTP {}", wh.provider, resp.status()),
                    ),
                    Err(err) => check("webhook", false, format!("{} 不可达：{err}", wh.provider)),
                }
            }
        }
        Err(err) => {
            check("配置文件", false, format!("{err:#}"));
        }
    }
    println!();
    if ok {
        println!("全部检查通过。");
        Ok(())
    } else {
        bail!("存在未通过的检查项，详见上方输出");
    }
}

/// `honeyguard bans`：状态库记录 + 防火墙实际规则对账。
async fn cmd_bans() -> Result<()> {
    let store =
        honeyguard::store::Store::open_default().context("状态数据库不可用（以 root 运行？）")?;
    let rows = store.ban_load().context("读取封禁记录失败")?;
    let fw_rules = match ban::detect().await {
        Ok(fw) => fw.list().await.unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    if rows.is_empty() && fw_rules.is_empty() {
        println!("当前没有封禁记录。");
        return Ok(());
    }
    let now = chrono::Utc::now().timestamp();
    println!("{:<42} {:<17} 剩余", "IP", "封禁时间(本地)");
    for (ip, banned_at, duration_sec) in &rows {
        let time = chrono::DateTime::from_timestamp(*banned_at, 0)
            .map(|t| {
                t.with_timezone(&chrono::Local)
                    .format("%Y-%m-%d %H:%M")
                    .to_string()
            })
            .unwrap_or_else(|| "-".into());
        let remaining = if *duration_sec == 0 {
            "永久".to_string()
        } else {
            let left = (banned_at + duration_sec - now).max(0);
            format!("{} 分钟", (left + 59) / 60)
        };
        let on_fw = if fw_rules.contains(ip) {
            ""
        } else {
            "  [防火墙无规则]"
        };
        println!("{ip:<42} {time:<17} {remaining}{on_fw}");
    }
    // 防火墙有规则但状态库无记录（如手工往 HONEYGUARD 链加的规则）
    for ip in &fw_rules {
        if !rows.iter().any(|(banned, _, _)| banned == ip) {
            println!("{ip:<42} {:<17} [状态库无记录，重启后不会恢复]", "-");
        }
    }
    Ok(())
}

/// `honeyguard ban <IP>`：手动永久封禁（安全规则同自动封禁）。
async fn cmd_ban(ip: IpAddr, allow_private: bool) -> Result<()> {
    if let Some(reason) = ban::ban_refusal(ip, allow_private) {
        bail!("拒绝封禁：{ip} 是{reason}");
    }
    let fw = ban::detect().await?;
    let store =
        honeyguard::store::Store::open_default().context("状态数据库不可用（以 root 运行？）")?;
    fw.ban(ip).await?;
    store.ban_put(&ip, chrono::Utc::now().timestamp(), 0)?;
    println!("已封禁 {ip}（永久）。解封命令：honeyguard unban {ip}");
    Ok(())
}

/// `honeyguard unban <IP>... / --all`：删除防火墙规则与状态库记录。
async fn cmd_unban(ips: Vec<IpAddr>, all: bool) -> Result<()> {
    if ips.is_empty() && !all {
        bail!("请指定要解封的 IP，或使用 --all 解封全部");
    }
    let store =
        honeyguard::store::Store::open_default().context("状态数据库不可用（以 root 运行？）")?;
    let mut targets = ips;
    if all {
        targets = store.ban_load()?.into_iter().map(|(ip, _, _)| ip).collect();
        if targets.is_empty() {
            println!("没有封禁记录。");
            return Ok(());
        }
    }
    let firewall = ban::detect().await.ok();
    if firewall.is_none() {
        println!("警告：防火墙后端不可用，只清除状态库记录；规则若仍在需以 root 执行。");
    }
    for ip in &targets {
        let fw_note = match firewall.as_ref() {
            Some(fw) => match fw.unban(*ip).await {
                Ok(true) => "已删防火墙规则".to_string(),
                Ok(false) => "防火墙本无规则".to_string(),
                Err(e) => format!("防火墙解封失败：{e:#}"),
            },
            None => "未处理".to_string(),
        };
        store.ban_delete(ip)?;
        println!("已解封 {ip}（{fw_note}）");
    }
    Ok(())
}

fn nix_uid() -> u32 {
    // Linux：读 /proc/self/status 的 Uid 行（避免引入 libc）；其余平台退回环境变量
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:")
                && let Some(first) = rest.split_whitespace().next()
                && let Ok(uid) = first.parse::<u32>()
            {
                return uid;
            }
        }
    }
    std::env::var("UID")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(999)
}

fn which(bin: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(bin).is_file()))
        .unwrap_or(false)
}

async fn wait_for_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn cmd_once(cli: &Cli) -> Result<()> {
    let cfg = load_config(&cli.config)?;
    let d = &cfg.detector;
    println!("honeyguard 配置检查通过：");
    println!("  主机名          : {}", alert::host());
    println!("  Webhook 数量    : {}", cfg.alert.webhooks.len());
    println!("  最低推送级别    : {}", cfg.alert.min_level);
    println!(
        "  限流            : {} 条/分钟（critical 不受限）",
        cfg.alert.rate_limit_per_min
    );
    println!(
        "  聚合窗口 / 静默 : {}s / {}s",
        cfg.alert.aggregate_window_sec, cfg.alert.silence_sec
    );
    println!("检测器：");
    println!(
        "  ssh_bruteforce  : enabled={} window={}s max_failures={} ban={} ban_duration={}",
        d.ssh_bruteforce.enabled,
        d.ssh_bruteforce.window_sec,
        d.ssh_bruteforce.max_failures,
        if d.ssh_bruteforce.ban.enabled {
            "on"
        } else {
            "off"
        },
        if d.ssh_bruteforce.ban.duration_sec == 0 {
            "永久".to_string()
        } else {
            format!("{}s", d.ssh_bruteforce.ban.duration_sec)
        }
    );
    println!(
        "  ssh_login       : enabled={} mode={:?}",
        d.ssh_login.enabled, d.ssh_login.mode
    );
    println!(
        "  outbound        : enabled={} interval={}s blocklist_files={} 个",
        d.outbound.enabled,
        d.outbound.interval_sec,
        d.outbound.blocklist_files.len()
    );
    println!(
        "  process         : enabled={} interval={}s cpu>={}% lasting={}s",
        d.process.enabled, d.process.interval_sec, d.process.cpu_threshold, d.process.duration_sec
    );
    // 进程白名单规则文件：honeyguard --allow-process 写入此处，守护进程热加载
    let wl = Whitelist::from_cfg(&cfg.whitelist)?;
    let entries = wl.file_processes();
    println!(
        "  进程白名单文件  : {}（{} 条）",
        wl.process_file().display(),
        entries.len()
    );
    for entry in &entries {
        println!("      {entry}");
    }
    if !cli.allow_pid.is_empty() {
        println!(
            "  临时放行 pid    : {:?}（仅 run 生效，存在性在启动时校验）",
            cli.allow_pid
        );
    }
    Ok(())
}

async fn cmd_test_alert(cli: &Cli) -> Result<()> {
    let cfg = load_config(&cli.config)?;
    if cfg.alert.webhooks.is_empty() {
        bail!("配置中没有任何 [[alert.webhooks]]，请先在配置文件中配置推送目标");
    }
    let client = webhook::http_client();
    // 尽力探测一次出口 IP，让测试告警也带上 NODEA(x.x.x.x) 标识
    if cfg.server.egress_ip {
        let _ = egress::refresh(&client).await;
    }
    println!(
        "发送测试告警到 {} 个 Webhook…（主机标识：{}）",
        cfg.alert.webhooks.len(),
        alert::host()
    );
    let mut failed = 0usize;
    for level in [Level::Info, Level::Warning, Level::Critical] {
        let alert = Alert::new(
            level,
            "test",
            format!("测试告警（{level}）"),
            format!(
                "这是 honeyguard test-alert 发出的 {level} 级测试推送，收到即代表该渠道工作正常。\nhost: {}",
                alert::host()
            ),
        );
        for wh in &cfg.alert.webhooks {
            // 测试命令用小退避快重试，避免长时间等待
            let result =
                webhook::send_with_retry(&client, wh, &alert, 3, Duration::from_millis(500)).await;
            match result {
                Ok(()) => println!("  [OK]   {:>8} | {level} | {}", wh.provider, alert.title),
                Err(err) => {
                    failed += 1;
                    println!(
                        "  [FAIL] {:>8} | {level} | {}：{err:#}",
                        wh.provider, alert.title
                    );
                }
            }
        }
    }
    println!();
    if failed == 0 {
        println!("全部测试告警发送成功。");
        Ok(())
    } else {
        bail!("{failed} 条测试告警发送失败，请检查 webhook 配置或网络");
    }
}
