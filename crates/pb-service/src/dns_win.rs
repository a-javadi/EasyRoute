//! Crash-safe per-adapter Windows DNS configuration manager and multi-stub loopback DNS
//! (`127.0.0.53+`, serving both UDP/53 and TCP/53).
//!
//! - Snapshots each modified adapter's prior DNS settings into `%ProgramData%\Easy-Proxy\dns-restore.json`
//!   before applying any override, and restores them on `StopEngine`, service `Shutdown`, or crash recovery.
//! - Plain `UDP:53` + `Direct` servers are written directly to the adapter's DNS server list (zero stub hop).
//! - `TCP`, `DoH`, `DoT`, custom-port, or `Proxy`-routed servers each receive a dedicated loopback IP
//!   (`127.0.0.53`, `127.0.0.54`, ...) serving both `UDP/53` and `TCP/53` through `pb_relay::resolve_dns_query`,
//!   avoiding collisions with `127.0.0.1:53` (ICS / local resolvers) and keeping distinct adapter DNS profiles isolated.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use pb_core::{Config, DnsKind, DnsServer, Event, EventSink, Target};
use pb_relay::{
    build_error_response, resolve_dns_query, CredentialStore, MAX_DNS_MESSAGE_BYTES, RCODE_REFUSED,
    RCODE_SERVFAIL,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing::{info, warn};
use uuid::Uuid;

const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(4);
const DNS_TCP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_UDP_BUF_BYTES: usize = 4096;

/// Allocates a deterministic loopback IPv4 address (`127.0.0.53`..=`127.0.0.250`)
/// for a local DNS stub slot, avoiding `127.0.0.1:53` collisions with ICS / local resolvers.
pub fn stub_bind_ip_for_slot(slot: usize) -> Option<Ipv4Addr> {
    let last = 53u16.checked_add(u16::try_from(slot).ok()?)?;
    if last > 250 {
        return None;
    }
    Some(Ipv4Addr::new(127, 0, 0, last as u8))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdapterDnsSnapshot {
    pub adapter_id: String,
    pub adapter_name: String,
    /// When `true`, restore by resetting to DHCP (`Set-DnsClientServerAddress -ResetServerAddresses`).
    pub was_dhcp: bool,
    pub prior_servers: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsRestoreState {
    pub snapshots: BTreeMap<String, AdapterDnsSnapshot>,
}

impl DnsRestoreState {
    pub fn default_path() -> PathBuf {
        #[cfg(windows)]
        {
            if let Ok(pd) = std::env::var("ProgramData") {
                return PathBuf::from(pd)
                    .join("Easy-Proxy")
                    .join("dns-restore.json");
            }
        }
        std::env::temp_dir().join("easy-proxy-dns-restore.json")
    }

    pub fn load(path: &Path) -> Option<Self> {
        let raw = fs::read_to_string(path).ok()?;
        serde_json::from_str(&raw).ok()
    }

    pub fn save_atomic(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let data = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        fs::write(&tmp, data)?;
        #[cfg(windows)]
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&tmp, path)
    }

    pub fn remove(path: &Path) {
        let _ = fs::remove_file(path);
    }
}

struct ActiveDnsStub {
    bind_ip: Ipv4Addr,
    server: Arc<ArcSwap<DnsServer>>,
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl ActiveDnsStub {
    fn stop(mut self) {
        let _ = self.shutdown.send(true);
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

/// Manages active Windows per-adapter DNS overrides and per-server loopback UDP+TCP DNS stubs.
pub struct DnsAdapterManager {
    restore_path: PathBuf,
    stubs: BTreeMap<Uuid, ActiveDnsStub>,
    snapshots: BTreeMap<String, AdapterDnsSnapshot>,
}

impl DnsAdapterManager {
    pub fn new(restore_path: PathBuf) -> Self {
        Self {
            restore_path,
            stubs: BTreeMap::new(),
            snapshots: BTreeMap::new(),
        }
    }

    /// Restores any stale adapter DNS snapshot left behind after an unexpected crash/power loss.
    pub fn recover_stale(&mut self, events: &EventSink) {
        if let Some(stale) = DnsRestoreState::load(&self.restore_path) {
            let mut changed = false;
            if !stale.snapshots.is_empty() {
                warn!(
                    count = stale.snapshots.len(),
                    "restoring stale per-adapter DNS settings from prior session"
                );
                for snap in stale.snapshots.values() {
                    if let Err(err) = apply_restore_snapshot(snap) {
                        events.emit(Event::Warning(format!(
                            "Failed to restore DNS for adapter `{}`: {err}",
                            snap.adapter_name
                        )));
                    } else {
                        changed = true;
                    }
                }
            }
            if changed {
                flush_windows_dns_cache();
            }
            DnsRestoreState::remove(&self.restore_path);
        }
    }

    /// Applies `cfg.adapter_dns` overrides (and starts/updates/stops loopback UDP+TCP DNS stubs as needed).
    pub async fn apply_config(
        &mut self,
        cfg: Arc<ArcSwap<Config>>,
        credentials: Arc<dyn CredentialStore>,
        events: &EventSink,
    ) {
        let current = cfg.load_full();
        let wanted = &current.adapter_dns;
        let mut dns_changed = false;

        // 1. Restore any previously overridden adapters that are no longer in `adapter_dns`.
        let removed_ids: Vec<String> = self
            .snapshots
            .keys()
            .filter(|id| !wanted.contains_key(*id))
            .cloned()
            .collect();
        for id in removed_ids {
            if let Some(snap) = self.snapshots.remove(&id) {
                if let Err(err) = apply_restore_snapshot(&snap) {
                    events.emit(Event::Warning(format!(
                        "Failed to restore DNS for adapter `{}`: {err}",
                        snap.adapter_name
                    )));
                } else {
                    dns_changed = true;
                }
            }
        }

        if wanted.is_empty() {
            self.stop_all_stubs();
            self.persist_snapshots();
            if dns_changed {
                flush_windows_dns_cache();
            }
            return;
        }

        // 2. Collect distinct stub-requiring DnsServer profiles referenced by `adapter_dns`.
        let mut needed_stub_servers: BTreeMap<Uuid, DnsServer> = BTreeMap::new();
        for dns_id in wanted.values() {
            if let Some(server) = current.dns_servers.iter().find(|d| d.id == *dns_id) {
                if needs_local_stub(server) {
                    needed_stub_servers.insert(*dns_id, server.clone());
                }
            }
        }

        // Stop stubs no longer referenced.
        let stale_stub_ids: Vec<Uuid> = self
            .stubs
            .keys()
            .filter(|id| !needed_stub_servers.contains_key(id))
            .copied()
            .collect();
        for id in stale_stub_ids {
            if let Some(stub) = self.stubs.remove(&id) {
                stub.stop();
            }
        }

        // Start or hot-update each needed stub on a dedicated loopback IP (`127.0.0.53+`).
        let mut used_ips: BTreeSet<Ipv4Addr> = self.stubs.values().map(|s| s.bind_ip).collect();
        for (dns_id, server) in needed_stub_servers {
            if let Some(existing) = self.stubs.get(&dns_id) {
                existing.server.store(Arc::new(server));
                continue;
            }
            let Some(bind_ip) = (0..200)
                .filter_map(stub_bind_ip_for_slot)
                .find(|ip| !used_ips.contains(ip))
            else {
                events.emit(Event::Warning(format!(
                    "No free loopback DNS stub IP left for `{}`.",
                    server.name
                )));
                continue;
            };
            let shared_server = Arc::new(ArcSwap::from_pointee(server.clone()));
            let bind_addr = SocketAddr::from((bind_ip, 53));
            match spawn_dns_stub_on(
                bind_addr,
                Arc::clone(&shared_server),
                Arc::clone(&cfg),
                Arc::clone(&credentials),
            )
            .await
            {
                Ok((actual_addr, shutdown, tasks)) => {
                    info!(
                        dns = %server.name,
                        addr = %actual_addr,
                        "local UDP+TCP DNS stub started"
                    );
                    used_ips.insert(bind_ip);
                    self.stubs.insert(
                        dns_id,
                        ActiveDnsStub {
                            bind_ip,
                            server: shared_server,
                            shutdown,
                            tasks,
                        },
                    );
                }
                Err(err) => {
                    events.emit(Event::Warning(format!(
                        "Could not bind local DNS stub on {bind_addr} for `{}`: {err}. Plain UDP direct DNS overrides still work.",
                        server.name
                    )));
                }
            }
        }

        // 3. Apply each wanted adapter override (snapshotting first if not yet saved).
        for (adapter_id, dns_id) in wanted {
            let Some(server) = current.dns_servers.iter().find(|d| d.id == *dns_id) else {
                continue;
            };
            let Some(adapter_info) = pb_procinfo::resolve_network_adapter(adapter_id) else {
                events.emit(Event::Warning(format!(
                    "Cannot apply DNS `{}`: adapter `{adapter_id}` not found.",
                    server.name
                )));
                continue;
            };

            if !self.snapshots.contains_key(adapter_id) {
                match snapshot_adapter_dns(adapter_id, &adapter_info.name) {
                    Ok(snap) => {
                        self.snapshots.insert(adapter_id.clone(), snap);
                        self.persist_snapshots();
                    }
                    Err(err) => {
                        events.emit(Event::Warning(format!(
                            "Skipping DNS override for `{}` (could not snapshot prior DNS): {err}",
                            adapter_info.name
                        )));
                        continue;
                    }
                }
            }

            let target_ip = if needs_local_stub(server) {
                let Some(stub) = self.stubs.get(dns_id) else {
                    continue;
                };
                stub.bind_ip.to_string()
            } else {
                server.endpoint.trim().trim_matches(['[', ']']).to_string()
            };

            if let Err(err) = set_adapter_dns_ip(&adapter_info.name, &target_ip) {
                events.emit(Event::Warning(format!(
                    "Failed to set DNS `{}` ({target_ip}) on adapter `{}`: {err}",
                    server.name, adapter_info.name
                )));
            } else {
                dns_changed = true;
                info!(
                    adapter = %adapter_info.name,
                    dns = %server.name,
                    target_ip = %target_ip,
                    "applied per-adapter DNS override"
                );
            }
        }

        if dns_changed {
            flush_windows_dns_cache();
        }
    }

    /// Restores every adapter overridden during this session and stops all local DNS stubs.
    pub fn restore_all(&mut self, events: &EventSink) {
        self.stop_all_stubs();
        let snaps: Vec<AdapterDnsSnapshot> = self.snapshots.values().cloned().collect();
        self.snapshots.clear();
        let mut changed = false;
        for snap in snaps {
            if let Err(err) = apply_restore_snapshot(&snap) {
                events.emit(Event::Warning(format!(
                    "Failed to restore DNS for adapter `{}`: {err}",
                    snap.adapter_name
                )));
            } else {
                changed = true;
                info!(adapter = %snap.adapter_name, "restored original adapter DNS settings");
            }
        }
        if changed {
            flush_windows_dns_cache();
        }
        DnsRestoreState::remove(&self.restore_path);
    }

    fn persist_snapshots(&self) {
        if self.snapshots.is_empty() {
            DnsRestoreState::remove(&self.restore_path);
            return;
        }
        let state = DnsRestoreState {
            snapshots: self.snapshots.clone(),
        };
        if let Err(err) = state.save_atomic(&self.restore_path) {
            warn!(error = %err, "failed to persist dns-restore.json");
        }
    }

    fn stop_all_stubs(&mut self) {
        let stubs = std::mem::take(&mut self.stubs);
        for (_, stub) in stubs {
            stub.stop();
        }
    }
}

async fn resolve_stub_query(
    server: &DnsServer,
    query: &[u8],
    cfg: &Config,
    credentials: &dyn CredentialStore,
) -> Vec<u8> {
    match resolve_dns_query(server, query, cfg, credentials, DNS_QUERY_TIMEOUT).await {
        Ok(reply) => reply,
        Err(pb_relay::DnsQueryError::Blocked) => build_error_response(query, RCODE_REFUSED),
        Err(_) => build_error_response(query, RCODE_SERVFAIL),
    }
}

async fn handle_tcp_stub_conn(
    mut stream: TcpStream,
    server: Arc<ArcSwap<DnsServer>>,
    cfg: Arc<ArcSwap<Config>>,
    credentials: Arc<dyn CredentialStore>,
) {
    let _ = stream.set_nodelay(true);
    let mut len_buf = [0u8; 2];
    if timeout(DNS_TCP_IO_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        return;
    }
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if !(12..=MAX_DNS_MESSAGE_BYTES).contains(&msg_len) {
        return;
    }
    let mut query = vec![0u8; msg_len];
    if timeout(DNS_TCP_IO_TIMEOUT, stream.read_exact(&mut query))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        return;
    }

    let dns_now = server.load_full();
    let cfg_now = cfg.load_full();
    let reply = resolve_stub_query(&dns_now, &query, &cfg_now, credentials.as_ref()).await;
    let Ok(reply_len) = u16::try_from(reply.len()) else {
        return;
    };
    let mut framed = Vec::with_capacity(2 + reply.len());
    framed.extend_from_slice(&reply_len.to_be_bytes());
    framed.extend_from_slice(&reply);
    let _ = timeout(DNS_TCP_IO_TIMEOUT, stream.write_all(&framed)).await;
}

/// Disables Windows `SIO_UDP_CONNRESET` on a bound UDP socket so ICMP Port Unreachable
/// from closed/timed-out clients never causes `recv_from` to fail with `WSAECONNRESET` (10054).
#[cfg(windows)]
fn disable_udp_connreset(sock: &UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::{WSAIoctl, SOCKET, SOCKET_ERROR};

    const SIO_UDP_CONNRESET: u32 = 0x9800_000C; // IOC_IN | IOC_VENDOR | 12
    let mut enable: i32 = 0; // FALSE
    let mut bytes_returned: u32 = 0;
    // SAFETY: `sock` is a valid bound WinSock UDP handle; input buffer holds `i32` (4 bytes)
    // and `bytes_returned` is a valid writable `u32`.
    let rc = unsafe {
        WSAIoctl(
            SOCKET(sock.as_raw_socket() as usize),
            SIO_UDP_CONNRESET,
            Some((&mut enable as *mut i32).cast()),
            std::mem::size_of::<i32>() as u32,
            None,
            0,
            &mut bytes_returned,
            None,
            None,
        )
    };
    if rc == SOCKET_ERROR {
        warn!("WSAIoctl(SIO_UDP_CONNRESET=FALSE) failed on local DNS UDP stub");
    }
}

/// Returns `true` for transient UDP `recv_from` errors that should be ignored immediately.
fn is_ignorable_udp_recv_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
    ) || matches!(err.raw_os_error(), Some(10054 | 10040)) // WSAECONNRESET | WSAEMSGSIZE
}

/// Binds and spawns a dual UDP + TCP DNS stub sharing the same loopback IP and port.
pub(crate) async fn spawn_dns_stub_on(
    bind_addr: SocketAddr,
    server: Arc<ArcSwap<DnsServer>>,
    cfg: Arc<ArcSwap<Config>>,
    credentials: Arc<dyn CredentialStore>,
) -> std::io::Result<(SocketAddr, watch::Sender<bool>, Vec<JoinHandle<()>>)> {
    let udp_sock = Arc::new(UdpSocket::bind(bind_addr).await?);
    #[cfg(windows)]
    disable_udp_connreset(&udp_sock);
    let actual_addr = udp_sock.local_addr()?;
    let tcp_listener = TcpListener::bind(actual_addr).await?;

    let (tx, rx_udp) = watch::channel(false);
    let rx_tcp = tx.subscribe();

    let server_udp = Arc::clone(&server);
    let cfg_udp = Arc::clone(&cfg);
    let creds_udp = Arc::clone(&credentials);
    let task_udp = tokio::spawn(async move {
        let mut rx = rx_udp;
        let mut buf = vec![0u8; DNS_UDP_BUF_BYTES];
        loop {
            tokio::select! {
                _ = rx.changed() => {
                    if *rx.borrow() { break; }
                }
                res = udp_sock.recv_from(&mut buf) => {
                    let (n, peer) = match res {
                        Ok(pair) => pair,
                        Err(err) => {
                            if is_ignorable_udp_recv_error(&err) {
                                continue;
                            }
                            warn!(error = %err, "transient error on local DNS UDP stub; continuing");
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            continue;
                        }
                    };
                    let query = buf[..n].to_vec();
                    let sock_c = Arc::clone(&udp_sock);
                    let dns_now = server_udp.load_full();
                    let cfg_now = cfg_udp.load_full();
                    let creds_c = Arc::clone(&creds_udp);
                    tokio::spawn(async move {
                        let reply = resolve_stub_query(&dns_now, &query, &cfg_now, creds_c.as_ref()).await;
                        let _ = sock_c.send_to(&reply, peer).await;
                    });
                }
            }
        }
    });

    let task_tcp = tokio::spawn(async move {
        let mut rx = rx_tcp;
        loop {
            tokio::select! {
                _ = rx.changed() => {
                    if *rx.borrow() { break; }
                }
                res = tcp_listener.accept() => {
                    let (stream, _peer) = match res {
                        Ok(pair) => pair,
                        Err(err) => {
                            warn!(error = %err, "transient error on local DNS TCP stub; continuing");
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            continue;
                        }
                    };
                    let server_c = Arc::clone(&server);
                    let cfg_c = Arc::clone(&cfg);
                    let creds_c = Arc::clone(&credentials);
                    tokio::spawn(handle_tcp_stub_conn(stream, server_c, cfg_c, creds_c));
                }
            }
        }
    });

    Ok((actual_addr, tx, vec![task_udp, task_tcp]))
}

pub fn needs_local_stub(server: &DnsServer) -> bool {
    !(server.kind == DnsKind::Udp
        && server.effective_port() == 53
        && server.route_via == Target::Direct)
}

#[cfg(windows)]
fn hidden_ps(script: &str) -> std::io::Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    std::process::Command::new("powershell.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
}

#[cfg(windows)]
fn flush_windows_dns_cache() {
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let _ = std::process::Command::new("ipconfig.exe")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .arg("/flushdns")
        .status();
}

#[cfg(not(windows))]
fn flush_windows_dns_cache() {}

#[cfg(windows)]
fn snapshot_adapter_dns(
    adapter_id: &str,
    adapter_name: &str,
) -> Result<AdapterDnsSnapshot, String> {
    let escaped = adapter_name.replace('\'', "''");
    let script = format!(
        "$a = Get-DnsClientServerAddress -InterfaceAlias '{escaped}' -AddressFamily IPv4 -ErrorAction Stop; \
         $reg = Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\{adapter_id}' -ErrorAction SilentlyContinue; \
         $static = if ($reg -and $reg.NameServer) {{ [string]$reg.NameServer }} else {{ '' }}; \
         $wasDhcp = [string]::IsNullOrWhiteSpace($static); \
         [pscustomobject]@{{ was_dhcp = $wasDhcp; servers = @($a.ServerAddresses) }} | ConvertTo-Json -Compress"
    );
    let out = hidden_ps(&script).map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    #[derive(Deserialize)]
    struct Raw {
        was_dhcp: bool,
        #[serde(default)]
        servers: Vec<String>,
    }
    let parsed: Raw = serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
    Ok(AdapterDnsSnapshot {
        adapter_id: adapter_id.to_string(),
        adapter_name: adapter_name.to_string(),
        was_dhcp: parsed.was_dhcp,
        prior_servers: parsed.servers,
    })
}

#[cfg(not(windows))]
fn snapshot_adapter_dns(
    adapter_id: &str,
    adapter_name: &str,
) -> Result<AdapterDnsSnapshot, String> {
    Ok(AdapterDnsSnapshot {
        adapter_id: adapter_id.to_string(),
        adapter_name: adapter_name.to_string(),
        was_dhcp: true,
        prior_servers: Vec::new(),
    })
}

#[cfg(windows)]
fn set_adapter_dns_ip(adapter_name: &str, ip: &str) -> Result<(), String> {
    let escaped_name = adapter_name.replace('\'', "''");
    let escaped_ip = ip.replace('\'', "''");
    let script = format!(
        "Set-DnsClientServerAddress -InterfaceAlias '{escaped_name}' -ServerAddresses @('{escaped_ip}') -ErrorAction Stop"
    );
    let out = hidden_ps(&script).map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

#[cfg(not(windows))]
fn set_adapter_dns_ip(_adapter_name: &str, _ip: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
fn apply_restore_snapshot(snap: &AdapterDnsSnapshot) -> Result<(), String> {
    let escaped_name = snap.adapter_name.replace('\'', "''");
    let script = if snap.was_dhcp || snap.prior_servers.is_empty() {
        format!(
            "Set-DnsClientServerAddress -InterfaceAlias '{escaped_name}' -ResetServerAddresses -ErrorAction Stop"
        )
    } else {
        let list = snap
            .prior_servers
            .iter()
            .map(|s| format!("'{}'", s.replace('\'', "''")))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "Set-DnsClientServerAddress -InterfaceAlias '{escaped_name}' -ServerAddresses @({list}) -ErrorAction Stop"
        )
    };
    let out = hidden_ps(&script).map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(())
}

#[cfg(not(windows))]
fn apply_restore_snapshot(_snap: &AdapterDnsSnapshot) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::ServiceCredentials;
    use pb_relay::{build_a_query, get_rcode};

    #[test]
    fn stub_bind_ip_slots_start_at_127_0_0_53_and_stay_bounded() {
        assert_eq!(stub_bind_ip_for_slot(0), Some(Ipv4Addr::new(127, 0, 0, 53)));
        assert_eq!(stub_bind_ip_for_slot(1), Some(Ipv4Addr::new(127, 0, 0, 54)));
        assert_eq!(
            stub_bind_ip_for_slot(197),
            Some(Ipv4Addr::new(127, 0, 0, 250))
        );
        assert_eq!(stub_bind_ip_for_slot(198), None);
    }

    #[tokio::test]
    async fn local_stub_serves_udp_and_tcp_and_refuses_blocked() {
        let server = Arc::new(ArcSwap::from_pointee(DnsServer {
            id: Uuid::new_v4(),
            name: "Blocked".into(),
            kind: DnsKind::Tcp,
            endpoint: "127.0.0.1".into(),
            port: Some(53),
            tls_server_name: None,
            route_via: Target::Block,
        }));
        let cfg = Arc::new(ArcSwap::from_pointee(Config::default()));
        let creds: Arc<dyn CredentialStore> = Arc::new(ServiceCredentials::new());

        let (addr, shutdown, tasks) =
            spawn_dns_stub_on("127.0.0.1:0".parse().unwrap(), server, cfg, creds)
                .await
                .unwrap();

        // 1. UDP query -> RCODE_REFUSED with matching TXID.
        let udp_query = build_a_query("example.com", 0x1234).unwrap();
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_udp.send_to(&udp_query, addr).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = timeout(Duration::from_secs(2), client_udp.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..2], &0x1234u16.to_be_bytes());
        assert_eq!(get_rcode(&buf[..n]), Some(RCODE_REFUSED));

        // 2. TCP RFC 1035 length-prefixed query -> RCODE_REFUSED with matching TXID.
        let tcp_query = build_a_query("example.com", 0x5678).unwrap();
        let mut client_tcp = TcpStream::connect(addr).await.unwrap();
        let mut framed = Vec::with_capacity(2 + tcp_query.len());
        framed.extend_from_slice(&(tcp_query.len() as u16).to_be_bytes());
        framed.extend_from_slice(&tcp_query);
        client_tcp.write_all(&framed).await.unwrap();

        let mut len_buf = [0u8; 2];
        timeout(Duration::from_secs(2), client_tcp.read_exact(&mut len_buf))
            .await
            .unwrap()
            .unwrap();
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        let mut resp = vec![0u8; resp_len];
        timeout(Duration::from_secs(2), client_tcp.read_exact(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&resp[..2], &0x5678u16.to_be_bytes());
        assert_eq!(get_rcode(&resp), Some(RCODE_REFUSED));

        let _ = shutdown.send(true);
        for task in tasks {
            task.abort();
        }
    }

    #[tokio::test]
    async fn local_udp_stub_survives_closed_client_socket() {
        let server = Arc::new(ArcSwap::from_pointee(DnsServer {
            id: Uuid::new_v4(),
            name: "Blocked".into(),
            kind: DnsKind::Tcp,
            endpoint: "127.0.0.1".into(),
            port: Some(53),
            tls_server_name: None,
            route_via: Target::Block,
        }));
        let cfg = Arc::new(ArcSwap::from_pointee(Config::default()));
        let creds: Arc<dyn CredentialStore> = Arc::new(ServiceCredentials::new());

        let (addr, shutdown, tasks) =
            spawn_dns_stub_on("127.0.0.1:0".parse().unwrap(), server, cfg, creds)
                .await
                .unwrap();

        // Fire queries from short-lived UDP sockets and close immediately to provoke ICMP
        // Port Unreachable / WSAECONNRESET (10054) on Windows when the stub replies.
        for i in 0..3u16 {
            let query = build_a_query("closed-client.example", 0x3000 + i).unwrap();
            let ephemeral = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            ephemeral.send_to(&query, addr).await.unwrap();
            drop(ephemeral);
        }

        tokio::time::sleep(Duration::from_millis(50)).await;

        let verify_query = build_a_query("alive-check.example", 0x9999).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&verify_query, addr).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..2], &0x9999u16.to_be_bytes());
        assert_eq!(get_rcode(&buf[..n]), Some(RCODE_REFUSED));

        let _ = shutdown.send(true);
        for task in tasks {
            task.abort();
        }
    }

    #[test]
    fn dns_restore_state_roundtrip_and_stub_detection() {
        let path = std::env::temp_dir().join(format!("ep_dns_restore_{}.json", Uuid::new_v4()));
        let mut state = DnsRestoreState::default();
        state.snapshots.insert(
            "{WIFI-1}".into(),
            AdapterDnsSnapshot {
                adapter_id: "{WIFI-1}".into(),
                adapter_name: "Wi-Fi".into(),
                was_dhcp: false,
                prior_servers: vec!["8.8.8.8".into(), "8.8.4.4".into()],
            },
        );
        state.save_atomic(&path).unwrap();
        let loaded = DnsRestoreState::load(&path).unwrap();
        assert_eq!(loaded, state);
        DnsRestoreState::remove(&path);
        assert!(DnsRestoreState::load(&path).is_none());

        let direct_udp = DnsServer {
            id: Uuid::new_v4(),
            name: "CF".into(),
            kind: DnsKind::Udp,
            endpoint: "1.1.1.1".into(),
            port: None,
            tls_server_name: None,
            route_via: Target::Direct,
        };
        assert!(!needs_local_stub(&direct_udp));

        let proxied_udp = DnsServer {
            route_via: Target::Proxy(Uuid::new_v4()),
            ..direct_udp.clone()
        };
        assert!(needs_local_stub(&proxied_udp));

        let doh = DnsServer {
            kind: DnsKind::Doh,
            endpoint: "https://1.1.1.1/dns-query".into(),
            ..direct_udp
        };
        assert!(needs_local_stub(&doh));
    }
}
