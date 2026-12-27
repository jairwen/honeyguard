//! DET-03 可疑出站连接（PRD §5.1）：周期解析 `/proc/net/tcp{,6}` 与 `udp{,6}`。
//!
//! 规则：IP 命中本地黑名单文件 → critical；
//! 非 53/80/123/443 端口上的 ESTABLISHED 连接持续 ≥ 3 个扫描周期 → warning
//! （与 DET-09 行为基线联动去噪：连接可归属且归属进程已被行为画像跟踪——
//! 含学习期与广泛连接型——时不触发，交由行为基线判定；无法归属进程的连接仍告警；
//! honeyguard 自身的 socket 同样不触发该启发规则，见 [`SelfIdentity`]）。
//! 对端为回环地址的连接是本机 IPC（应用 ↔ mongod/redis 等），不属于出站，整体不在范围。
//! 归属进程命中进程白名单（配置 whitelist.processes、命令行 --allow-process / --allow-pid）的连接
//! 在所有规则之前整体跳过，恶意 IP 黑名单也不例外——白名单的语义就是“不检查”，与 IP 白名单一致。
//! 告警正文附带 socket 归属进程（通过 `/proc/[pid]/fd` 的 socket inode 反查，尽力而为）。

use crate::alert::{Alert, Level};
use crate::config::OutboundCfg;
use crate::notify::Notifier;
use crate::store::Store;
use crate::whitelist::Whitelist;
use anyhow::Result;
use ipnet::IpNet;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// 视为“常见业务端口”的长连接不告警。
const COMMON_PORTS: &[u16] = &[53, 80, 123, 443];
/// 长连接判定所需连续出现的扫描周期数。
const SUSTAINED_CYCLES: u32 = 3;
/// TCP state 01 = ESTABLISHED；UDP 的“已连接”表项固定为 07。
pub(crate) const TCP_ESTABLISHED: u8 = 0x01;
pub(crate) const UDP_CONNECTED: u8 = 0x07;
/// TCP state 0A = LISTEN（供 listen_ports 检测器复用）。
pub(crate) const TCP_LISTEN: u8 = 0x0A;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnEntry {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: u8,
    pub uid: u32,
    pub inode: u64,
}

/// 解析 /proc/net/{tcp,tcp6,udp,udp6} 内容（纯函数，fixture 测试）。
pub fn parse_proc_net(data: &str, ipv6: bool) -> Vec<ConnEntry> {
    let mut out = Vec::new();
    for line in data.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let Some(local) = parse_addr_port(fields[1], ipv6) else {
            continue;
        };
        let Some(remote) = parse_addr_port(fields[2], ipv6) else {
            continue;
        };
        let Ok(state) = u8::from_str_radix(fields[3], 16) else {
            continue;
        };
        let Ok(uid) = fields[7].parse() else { continue };
        let Ok(inode) = fields[9].parse() else {
            continue;
        };
        out.push(ConnEntry {
            local,
            remote,
            state,
            uid,
            inode,
        });
    }
    out
}

/// "0100007F:0016" → 127.0.0.1:22（内核侧为小端十六进制）。
fn parse_addr_port(s: &str, ipv6: bool) -> Option<SocketAddr> {
    let (hex_addr, hex_port) = s.split_once(':')?;
    let port = u16::from_str_radix(hex_port, 16).ok()?;
    let ip = if ipv6 {
        // 内核把 IPv6 按 4 个 32 位小端字输出：每 8 个 hex 字符一个字，逐字字节翻转
        let hex_bytes = hex_addr.as_bytes();
        if hex_bytes.len() != 32 {
            return None;
        }
        let mut fixed = [0u8; 16];
        let (words, _) = hex_bytes.as_chunks::<8>();
        for (i, chunk) in words.iter().enumerate() {
            let word = u32::from_str_radix(std::str::from_utf8(chunk.as_slice()).ok()?, 16).ok()?;
            fixed[i * 4..i * 4 + 4].copy_from_slice(&word.swap_bytes().to_be_bytes());
        }
        IpAddr::V6(Ipv6Addr::from(fixed))
    } else {
        let bits = u32::from_str_radix(hex_addr, 16).ok()?;
        IpAddr::V4(Ipv4Addr::from(bits.swap_bytes()))
    };
    Some(SocketAddr::new(ip, port))
}

/// 出站监测范围（outbound 与行为基线共用口径）：已建立（TCP）/已连接（UDP）、
/// 对端端口非 0、且对端非回环。对端为回环即本机内部连接，不属于出站；
/// tcp6 中 IPv4 映射形态（::ffff:127.0.0.1）`is_loopback` 不识别，须先 `to_canonical` 归一。
pub(crate) fn is_outbound_candidate(entry: &ConnEntry, wanted_state: u8) -> bool {
    entry.state == wanted_state
        && entry.remote.port() != 0
        && !entry.remote.ip().to_canonical().is_loopback()
}

pub async fn run(
    cfg: OutboundCfg,
    whitelist: Arc<Whitelist>,
    notifier: Notifier,
    store: Option<Arc<Store>>,
    token: CancellationToken,
) -> Result<()> {
    if !Path::new("/proc/net/tcp").exists() {
        tracing::warn!("outbound 检测器：/proc/net 不可用（非 Linux？），不启动");
        return Ok(());
    }
    let blocklist = load_blocklists(&cfg.blocklist_files);
    let interval = Duration::from_secs(cfg.interval_sec.max(1));
    let me = SelfIdentity::current();
    // remote → 连续出现周期数 + 是否已告警（断开后重连可再次告警）
    let mut sustained: HashMap<SocketAddr, (u32, bool)> = HashMap::new();
    // 已提示过“已退出”的放行 pid（每个只提示一次）
    let mut exited_pids: HashSet<i32> = HashSet::new();
    tracing::info!(
        interval_sec = cfg.interval_sec,
        blocklist_nets = blocklist.len(),
        behavior_linked = store.is_some(),
        "outbound 检测器已启动"
    );

    loop {
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = token.cancelled() => {
                tracing::info!("outbound 检测器退出");
                return Ok(());
            }
        }
        let mut entries = Vec::new();
        for (file, ipv6, tcp) in [
            ("/proc/net/tcp", false, true),
            ("/proc/net/tcp6", true, true),
            ("/proc/net/udp", false, false),
            ("/proc/net/udp6", true, false),
        ] {
            if let Ok(data) = std::fs::read_to_string(file) {
                let wanted = if tcp { TCP_ESTABLISHED } else { UDP_CONNECTED };
                entries.extend(
                    parse_proc_net(&data, ipv6)
                        .into_iter()
                        .filter(|e| is_outbound_candidate(e, wanted)),
                );
            }
        }

        // 进程白名单与行为基线联动都要知道 socket 归属进程：每轮只遍历一次 /proc 建立映射
        // （两者都用不上时不建，省去无谓开销）。
        let owners = (whitelist.has_processes() || store.is_some()).then(build_inode_map);
        // --allow-pid 的进程退出（或 pid 被复用）后放行自然失效：各提示一次，免得误以为仍在生效
        for pid in whitelist.exited_pids() {
            if exited_pids.insert(pid) {
                tracing::warn!(pid, "--allow-pid 指定的进程已退出，不再放行");
            }
        }

        let mut seen: HashSet<SocketAddr> = HashSet::new();
        for entry in &entries {
            let remote = entry.remote;
            if !seen.insert(remote) {
                continue; // 同一 remote 多条 socket 只处理一次
            }
            let rip = remote.ip();
            if whitelist.allows_ip(rip) {
                continue;
            }
            let owner = owners.as_ref().and_then(|m| m.get(&entry.inode));
            if owner_whitelisted(&whitelist, owner) {
                // 放行进程不占用去重名额：同一 remote 若还有其他进程的连接，仍按后者检查
                seen.remove(&remote);
                if let Some((pid, comm, exe)) = owner {
                    tracing::debug!(remote = %remote, pid, comm, exe, "outbound：归属进程命中进程白名单，跳过检查");
                }
                continue;
            }
            if blocklist.iter().any(|net| net.contains(&rip)) {
                let alert = build_alert(
                    Level::Critical,
                    "可疑外连：命中恶意 IP 黑名单",
                    &format!("远程 {rip} 命中本地黑名单"),
                    entry,
                );
                notifier.publish(alert.with_key(rip.to_string())).await?;
                continue;
            }
            // 长连接判定（非黑名单路径）
            let (cycles, alerted) = sustained.entry(remote).or_insert((0, false));
            *cycles += 1;
            // 行为基线联动去噪：连接可归属且归属进程已被行为画像跟踪（含学习期与
            // 广泛连接型）时，其通信习惯由 DET-09 负责判定，本规则不再打扰；
            // honeyguard 自身的 socket 不入画像（见 SelfIdentity），在此直接免除。
            // 无行为基线（无存储）或无法归属进程的连接仍按原规则告警。
            let exempt = store.as_ref().is_some_and(|store| {
                owner.is_some_and(|(pid, _, exe)| {
                    me.matches(*pid, exe)
                        || (!exe.is_empty() && store.behavior_proc_known(exe).unwrap_or(false))
                })
            });
            if should_alert_sustained(*cycles, *alerted, remote.port(), exempt) {
                *alerted = true;
                let alert = build_alert(
                    Level::Warning,
                    "可疑长连接",
                    &format!("非通用端口上的连接已持续 {} 个扫描周期", *cycles),
                    entry,
                );
                notifier.publish(alert.with_key(remote.to_string())).await?;
            }
        }
        // 清理已消失的连接
        sustained.retain(|remote, _| seen.contains(remote));
    }
}

/// 可疑长连接判定（纯函数，联动行为基线去噪）。
/// `exempt`：连接归属进程不受本启发规则约束——已被行为画像跟踪（DET-09 域）或为 honeyguard 自身。
pub(crate) fn should_alert_sustained(cycles: u32, alerted: bool, port: u16, exempt: bool) -> bool {
    cycles >= SUSTAINED_CYCLES && !alerted && !COMMON_PORTS.contains(&port) && !exempt
}

/// socket 归属进程是否命中进程白名单（纯函数）：名/路径命中（配置 `whitelist.processes`
/// 与 `--allow-process`）或 pid 命中（`--allow-pid`）。归属不明（None）永不放行。
pub(crate) fn owner_whitelisted(
    whitelist: &Whitelist,
    owner: Option<&(i32, String, String)>,
) -> bool {
    owner.is_some_and(|(pid, comm, exe)| {
        whitelist.allows_process(comm)
            || whitelist.allows_process(exe)
            || whitelist.allows_pid(*pid)
    })
}

fn build_alert(level: Level, title: &str, reason: &str, entry: &ConnEntry) -> Alert {
    let owner = find_socket_owner(entry.inode)
        .map(|(pid, comm, cmdline, _)| format!("进程 {comm} (pid {pid})，命令行：{cmdline}"))
        .unwrap_or_else(|| "归属进程未知（需要 root 权限或连接已消失）".to_string());
    Alert::new(
        level,
        "outbound",
        title,
        format!(
            "{reason}\n本地 {} → 远程 {}\nuid {}，inode {}\n{owner}",
            entry.local, entry.remote, entry.uid, entry.inode
        ),
    )
}

/// `/proc/[pid]/exe` 的身份形态：二进制在运行中被替换/删除后 readlink 带 " (deleted)" 后缀，
/// 去掉以保持进程身份稳定（升级后未重启的服务不应变成“另一个进程”）。
pub(crate) fn exe_path_string(path: &Path) -> String {
    path.to_string_lossy()
        .trim_end_matches(" (deleted)")
        .to_string()
}

/// honeyguard 自身身份，供检测器把自己的 socket 排除在**行为类启发规则**之外。
///
/// 自身出站（出口 IP 探测、告警 webhook、版本检查/升级下载）对端多为 CDN，IP 轮换是常态，
/// 不存在可学习的“通信习惯”，纳入画像只会在学习期满后持续误报“通信对象异常”。
/// 同一二进制的 CLI 调用（`sudo honeyguard update`）pid 不同但 exe 相同，故以 exe 为主、
/// 守护进程 pid 兜底。恶意 IP 黑名单规则不走此免除。
pub(crate) struct SelfIdentity {
    pid: i32,
    exe: Option<String>,
}

impl SelfIdentity {
    pub(crate) fn current() -> Self {
        Self::new(
            std::process::id() as i32,
            std::env::current_exe().ok().as_deref(),
        )
    }

    fn new(pid: i32, exe: Option<&Path>) -> Self {
        Self {
            pid,
            exe: exe.map(exe_path_string),
        }
    }

    /// `exe` 为空表示归属不明，永不视为自身。
    pub(crate) fn matches(&self, pid: i32, exe: &str) -> bool {
        pid == self.pid || (!exe.is_empty() && self.exe.as_deref() == Some(exe))
    }
}

/// 通过 socket inode 反查归属进程：遍历 /proc/[pid]/fd/* 的 "socket:[inode]" 链接。
/// 返回 (pid, comm, cmdline, exe)。
pub(crate) fn find_socket_owner(inode: u64) -> Option<(i32, String, String, String)> {
    let dir = std::fs::read_dir("/proc").ok()?;
    for entry in dir.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = std::fs::read_dir(&fd_dir) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path())
                && target.to_string_lossy() == format!("socket:[{inode}]")
            {
                let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                let cmdline = std::fs::read_to_string(format!("/proc/{pid}/cmdline"))
                    .map(|s| s.trim_matches('\0').replace('\0', " "))
                    .unwrap_or_default();
                let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
                    .map(|p| exe_path_string(&p))
                    .unwrap_or_default();
                return Some((pid, comm, cmdline, exe));
            }
        }
    }
    None
}

/// 单次遍历 /proc 建立 inode → (pid, comm, exe) 映射，供行为基线每轮批量归属。
pub(crate) fn build_inode_map() -> std::collections::HashMap<u64, (i32, String, String)> {
    let mut map = std::collections::HashMap::new();
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return map;
    };
    for entry in dir.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<i32>().ok()) else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = std::fs::read_dir(&fd_dir) else {
            continue;
        };
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| exe_path_string(&p))
            .unwrap_or_default();
        for fd in fds.flatten() {
            if let Ok(target) = std::fs::read_link(fd.path())
                && let Some(rest) = target.to_string_lossy().strip_prefix("socket:[")
                && let Ok(inode) = rest.trim_end_matches(']').parse::<u64>()
            {
                map.insert(inode, (pid, comm.clone(), exe.clone()));
            }
        }
    }
    map
}

/// 加载本地黑名单文件（每行一个 IP 或 CIDR，# 注释）；坏行告警跳过，不让检测器挂掉。
fn load_blocklists(files: &[std::path::PathBuf]) -> Vec<IpNet> {
    let mut nets = Vec::new();
    for file in files {
        match std::fs::read_to_string(file) {
            Ok(content) => {
                for (no, line) in content.lines().enumerate() {
                    let line = line.split('#').next().unwrap_or("").trim();
                    if line.is_empty() {
                        continue;
                    }
                    match IpNet::from_str(line) {
                        Ok(net) => nets.push(net),
                        Err(_) => {
                            tracing::warn!(file = %file.display(), line = no + 1, "黑名单行无法解析，已跳过")
                        }
                    }
                }
                tracing::info!(file = %file.display(), "已加载黑名单文件");
            }
            Err(err) => {
                tracing::warn!(file = %file.display(), error = %err, "黑名单文件读取失败，跳过")
            }
        }
    }
    nets
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP_FIXTURE: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n \
        0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0\n \
        1: 0100007F:9C4A 69A1C2B4:0D05 01 00000000:00000000 00:00000000 00000000     0        0 54321 1 0000000000000000 24 4 30 10 -1\n \
        2: 00000000:0000 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11111 1 0000000000000000 100 0 0 10 0\n";

    #[test]
    fn parses_ipv4_entries() {
        let entries = parse_proc_net(TCP_FIXTURE, false);
        assert_eq!(entries.len(), 3, "表头应被跳过");
        let listen = &entries[0];
        assert_eq!(
            listen.local,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 22)
        );
        assert_eq!(listen.state, 0x0A, "LISTEN");
        assert_eq!(listen.inode, 12345);
        let established = &entries[1];
        assert_eq!(established.local.port(), 0x9C4A);
        // 69A1C2B4 小端翻转 → 180.194.161.105
        assert_eq!(
            established.remote.ip(),
            IpAddr::V4(Ipv4Addr::new(180, 194, 161, 105))
        );
        assert_eq!(established.remote.port(), 0x0D05, "端口 3333");
        assert_eq!(established.state, TCP_ESTABLISHED);
        assert_eq!(established.uid, 0);
        assert_eq!(established.inode, 54321);
    }

    #[test]
    fn parses_ipv6_entries() {
        // ::1 内核形态为 00000000×3 + 01000000；2001:db8::1 = b80d0120 + 0×16 + 01000000
        let local_hex = format!("{}01000000", "00000000".repeat(3));
        let remote_hex = format!("{}{}01000000", "b80d0120", "0".repeat(16));
        assert_eq!(local_hex.len(), 32);
        assert_eq!(remote_hex.len(), 32);
        let fixture = format!(
            "  sl  local_address rem_address st ...\n \
             0: {local_hex}:0035 {remote_hex}:D042 01 0:0 00:0 0 0 0 99999\n"
        );
        let entries = parse_proc_net(&fixture, true);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].local.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(entries[0].local.port(), 53);
        assert_eq!(
            entries[0].remote.ip(),
            IpAddr::V6(Ipv6Addr::from_str("2001:db8::1").unwrap())
        );
        assert_eq!(entries[0].remote.port(), 0xD042);
        assert_eq!(entries[0].inode, 99999);
    }

    #[test]
    fn common_port_set_only_lists_standard_ports() {
        assert!(COMMON_PORTS.contains(&443));
        assert!(!COMMON_PORTS.contains(&8080));
    }

    #[test]
    fn loopback_peers_are_out_of_scope() {
        // 本机 IPC（mongod 服务端视角 127.0.0.1:27017 ← 127.0.0.1:52672 及其客户端视角）
        // 两条都应排除；真正的出站连接保留
        let fixture = "  sl  local_address rem_address st ...\n \
            0: 0100007F:6989 0100007F:CDC0 01 0:0 00:0 0 111 0 12170\n \
            1: 0100007F:CDC0 0100007F:6989 01 0:0 00:0 0 1000 0 12171\n \
            2: 0A00000A:9C4A 69A1C2B4:0D05 01 0:0 00:0 0 0 0 54321\n \
            3: 0A00000A:9C4B 69A1C2B4:0D05 0A 0:0 00:0 0 0 0 54322\n";
        let kept: Vec<ConnEntry> = parse_proc_net(fixture, false)
            .into_iter()
            .filter(|e| is_outbound_candidate(e, TCP_ESTABLISHED))
            .collect();
        assert_eq!(kept.len(), 1, "回环对端与非 ESTABLISHED 均应排除");
        assert_eq!(kept[0].inode, 54321);
        assert_eq!(
            kept[0].remote.ip(),
            IpAddr::V4(Ipv4Addr::new(180, 194, 161, 105))
        );
    }

    #[test]
    fn ipv4_mapped_loopback_peer_is_out_of_scope() {
        // 双栈守护进程（监听 ::）接受 IPv4 回环连接时，tcp6 中对端呈 ::ffff:127.0.0.1 形态
        let mapped_hex = "0000000000000000FFFF00000100007F";
        let fixture = format!(
            "  sl  local_address rem_address st ...\n \
             0: {mapped_hex}:6989 {mapped_hex}:CDC0 01 0:0 00:0 0 111 0 12170\n"
        );
        let entries = parse_proc_net(&fixture, true);
        assert_eq!(entries.len(), 1);
        let remote = entries[0].remote.ip();
        assert_eq!(
            remote,
            IpAddr::V6(Ipv6Addr::from_str("::ffff:127.0.0.1").unwrap())
        );
        assert!(
            !remote.is_loopback(),
            "映射形态本身不被 is_loopback 识别，正是需要归一化的原因"
        );
        assert!(
            !is_outbound_candidate(&entries[0], TCP_ESTABLISHED),
            "归一化后应识别为回环对端"
        );
    }

    #[test]
    fn sustained_rule_suppressed_by_behavior_baseline() {
        // 无行为基线（未跟踪）：达到周期即告警
        assert!(should_alert_sustained(SUSTAINED_CYCLES, false, 8080, false));
        assert!(
            !should_alert_sustained(SUSTAINED_CYCLES - 1, false, 8080, false),
            "未达周期"
        );
        assert!(
            !should_alert_sustained(SUSTAINED_CYCLES, true, 8080, false),
            "已告警过"
        );
        assert!(
            !should_alert_sustained(SUSTAINED_CYCLES, false, 443, false),
            "通用端口"
        );
        // 行为基线已跟踪该进程（学习期/已知关系/广泛连接型）或为 honeyguard 自身：去噪，不再告警
        assert!(!should_alert_sustained(SUSTAINED_CYCLES, false, 8080, true));
    }

    #[test]
    fn owner_whitelisted_by_name_or_path() {
        // 规则文件条目（honeyguard --allow-process 写入）与配置内联条目同等生效
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("allow-processes");
        crate::whitelist::persist_processes(&file, &["xray".to_string()]).unwrap();
        let wl = Whitelist::from_cfg(&crate::config::WhitelistCfg {
            processes: vec!["/opt/frp/*".into()],
            process_file: Some(file),
            ..Default::default()
        })
        .unwrap();
        let owner = |comm: &str, exe: &str| (4242, comm.to_string(), exe.to_string());
        assert!(
            owner_whitelisted(&wl, Some(&owner("xray", "/usr/local/bin/xray-v2"))),
            "进程名命中"
        );
        assert!(
            owner_whitelisted(&wl, Some(&owner("frpc", "/opt/frp/frpc"))),
            "exe 路径 glob 命中"
        );
        assert!(!owner_whitelisted(
            &wl,
            Some(&owner("curl", "/usr/bin/curl"))
        ));
        assert!(!owner_whitelisted(&wl, None), "归属不明永不放行");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn owner_whitelisted_by_pid() {
        let me = std::process::id();
        let mut wl = Whitelist::default();
        wl.add_pids(&[me]).unwrap();
        assert!(owner_whitelisted(
            &wl,
            Some(&(me as i32, "any".into(), "/any".into()))
        ));
        assert!(!owner_whitelisted(
            &wl,
            Some(&(me as i32 + 1, "any".into(), "/any".into()))
        ));
    }

    #[test]
    fn self_identity_matches_daemon_pid_or_same_binary() {
        // 升级后未重启：/proc/self/exe 带 " (deleted)"，归一化后仍是同一身份
        let me = SelfIdentity::new(4242, Some(Path::new("/usr/local/bin/honeyguard (deleted)")));
        assert!(me.matches(4242, "/anything"), "守护进程 pid 命中即自身");
        assert!(
            me.matches(1, "/usr/local/bin/honeyguard"),
            "同一二进制的 CLI 调用（honeyguard update）按 exe 命中"
        );
        assert!(!me.matches(1, "/usr/bin/curl"));
        assert!(!me.matches(1, ""), "归属不明的空 exe 不应误判为自身");

        // current_exe 不可得时只剩 pid 兜底
        let pid_only = SelfIdentity::new(4242, None);
        assert!(pid_only.matches(4242, "/usr/local/bin/honeyguard"));
        assert!(!pid_only.matches(1, "/usr/local/bin/honeyguard"));

        // 真实进程：自身 pid 必然命中
        let real = SelfIdentity::current();
        assert!(real.matches(std::process::id() as i32, ""));
    }

    #[test]
    fn exe_path_string_strips_deleted_suffix_only() {
        assert_eq!(
            exe_path_string(Path::new("/usr/local/bin/honeyguard (deleted)")),
            "/usr/local/bin/honeyguard"
        );
        assert_eq!(exe_path_string(Path::new("/usr/bin/curl")), "/usr/bin/curl");
        assert_eq!(
            exe_path_string(Path::new("/opt/app (deleted)/bin")),
            "/opt/app (deleted)/bin",
            "只去尾部后缀，路径中间的同名片段保留"
        );
    }
}
