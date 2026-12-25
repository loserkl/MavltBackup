//! Remote managed-server operations: metrics, logs, diagnostics, services, JVM, and configs.

mod configs;
mod diagnostics;
mod java;
mod logs;
mod metrics;
mod services;
pub mod windows;

pub use configs::*;
pub use diagnostics::*;
pub use java::*;
use logs::compact_log_label;
pub use logs::*;
pub use metrics::*;
pub use services::*;

use crate::common::posix_path::shell_single_quote;
use crate::common::redact::truncate_chars as truncate_str;
use crate::common::remote_path::RemoteOs;
use crate::config::SecurityConfig;
use crate::error::{MavltBackupError, Result};
use crate::security::exec_guard::{audit_dangerous_ops_command_with_options, redact_exec_output};
use crate::ssh::client::{ConnectedSftp, HostKeyInfo};
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize)]
pub struct DiskUsage {
    pub filesystem: String,
    pub mount: String,
    pub total_kb: u64,
    pub used_kb: u64,
    pub avail_kb: u64,
    pub use_pct: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inode_use_pct: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CpuBreakdown {
    pub user_pct: f64,
    pub system_pct: f64,
    pub iowait_pct: f64,
    pub steal_pct: f64,
    pub idle_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListeningPort {
    pub proto: String,
    pub bind_addr: String,
    pub port: u16,
    pub process: String,
    pub is_public: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessInfo {
    pub pid: String,
    pub user: String,
    pub cpu_pct: f64,
    pub mem_pct: f64,
    pub command: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DockerContainerInfo {
    pub name: String,
    pub image: String,
    pub status: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetIfaceMetric {
    pub iface: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_drop: u64,
    pub tx_drop: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct IpHit {
    pub ip: String,
    pub count: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerAnomalyAlert {
    pub level: String, // "err" | "warn"
    pub code: String,
    pub title: String,
    pub detail: String,
    pub suggestion: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ServerSecurityPulse {
    pub ssh_failed_24h: u32,
    pub ssh_fail_top_ips: Vec<IpHit>,
    pub conn_top_ips: Vec<IpHit>,
    pub active_sessions: Vec<String>,
    pub fail2ban_status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SystemdServiceInfo {
    pub name: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerMetrics {
    pub hostname: String,
    pub os_pretty: String,
    pub kernel: String,
    pub arch: String,
    pub ip_addrs: Vec<String>,
    pub uptime_secs: Option<u64>,
    pub uptime_human: String,
    pub load_avg: [f64; 3],
    pub cpu_cores: u32,
    pub cpu_usage_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_breakdown: Option<CpuBreakdown>,
    pub mem_total_mb: u64,
    pub mem_used_mb: u64,
    pub mem_avail_mb: u64,
    pub mem_buffers_mb: u64,
    pub mem_cached_mb: u64,
    pub mem_free_mb: u64,
    pub mem_usage_pct: f64,
    pub swap_total_mb: u64,
    pub swap_used_mb: u64,
    pub disks: Vec<DiskUsage>,
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
    pub top_processes: Vec<ProcessInfo>,
    pub top_mem_processes: Vec<ProcessInfo>,
    pub docker_running: Option<usize>,
    pub docker_total: Option<usize>,
    pub docker_containers: Vec<DockerContainerInfo>,
    pub systemd_failed: Option<usize>,
    pub net_ifaces: Vec<NetIfaceMetric>,
    pub net_total_rx_bytes: u64,
    pub net_total_tx_bytes: u64,
    pub tcp_established: u32,
    pub tcp_syn_recv: u32,
    pub tcp_time_wait: u32,
    pub tcp_listen: u32,
    pub tcp_close_wait: u32,
    pub listening_ports: Vec<ListeningPort>,
    pub security_pulse: ServerSecurityPulse,
    pub alerts: Vec<ServerAnomalyAlert>,
    pub collected_at: DateTime<Utc>,
    pub latency_ms: u64,
    pub host_key: Option<HostKeyInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticResult {
    pub action: String,
    pub title: String,
    pub exit_code: u32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub executed_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredLogFile {
    pub path: String,
    pub label: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct JavaAppInfo {
    pub pid: u32,
    pub name: String,
    pub user: String,
    pub cpu_pct: f64,
    pub mem_pct: f64,
    pub rss_mb: u64,
    pub uptime: String,
    pub heap_args: String,
    pub cwd: String,
    pub ports: Vec<u16>,
    pub systemd_unit: Option<String>,
    pub log_files: Vec<DiscoveredLogFile>,
    pub command_brief: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredService {
    pub name: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredDockerLog {
    pub name: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerLogSources {
    pub has_journalctl: bool,
    pub services: Vec<DiscoveredService>,
    pub app_logs: Vec<DiscoveredLogFile>,
    pub files: Vec<DiscoveredLogFile>,
    pub docker_containers: Vec<DiscoveredDockerLog>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerLogResponse {
    pub kind: String,
    pub target: String,
    pub title: String,
    pub lines_requested: usize,
    pub line_count: usize,
    pub content: String,
    pub exit_code: u32,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

// =========================================================================
// OS-aware Ops dispatchers (Linux/POSIX vs Windows OpenSSH/PowerShell)
// =========================================================================

pub async fn collect_server_metrics_for_os(
    conn: &ConnectedSftp,
    os: RemoteOs,
    cancel: &CancellationToken,
) -> Result<ServerMetrics> {
    if os.is_windows() {
        windows::collect_windows_server_metrics(conn, cancel).await
    } else {
        collect_server_metrics(conn, cancel).await
    }
}

pub async fn run_server_diagnostic_for_os(
    conn: &ConnectedSftp,
    os: RemoteOs,
    action: &str,
    path: Option<&str>,
    custom_cmd: Option<&str>,
    sec: &SecurityConfig,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    if os.is_windows() {
        windows::run_windows_diagnostic(conn, action, path, custom_cmd, sec, cancel).await
    } else {
        run_server_diagnostic(conn, action, path, custom_cmd, sec, cancel).await
    }
}

pub async fn list_services_for_os(
    conn: &ConnectedSftp,
    os: RemoteOs,
    cancel: &CancellationToken,
) -> Result<Vec<SystemdServiceInfo>> {
    if os.is_windows() {
        windows::list_windows_services(conn, cancel).await
    } else {
        list_systemd_services(conn, cancel).await
    }
}

pub async fn run_service_action_for_os(
    conn: &ConnectedSftp,
    os: RemoteOs,
    unit: &str,
    action: &str,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    if os.is_windows() {
        windows::run_windows_service_action(conn, unit, action, cancel).await
    } else {
        run_systemd_service_action(conn, unit, action, cancel).await
    }
}

pub async fn discover_server_log_sources_for_os(
    conn: &ConnectedSftp,
    os: RemoteOs,
    cancel: &CancellationToken,
) -> Result<ServerLogSources> {
    if os.is_windows() {
        windows::discover_windows_log_sources(conn, cancel).await
    } else {
        discover_server_log_sources(conn, cancel).await
    }
}

pub async fn scan_remote_log_dir_for_os(
    conn: &ConnectedSftp,
    os: RemoteOs,
    dir: &str,
    cancel: &CancellationToken,
) -> Result<Vec<DiscoveredLogFile>> {
    if os.is_windows() {
        windows::scan_windows_log_dir(conn, dir, cancel).await
    } else {
        scan_remote_log_dir(conn, dir, cancel).await
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn read_server_log_for_os(
    conn: &ConnectedSftp,
    os: RemoteOs,
    kind: &str,
    target: &str,
    lines: usize,
    keyword: Option<&str>,
    level: Option<&str>,
    before_lines: usize,
    after_lines: usize,
    since: Option<&str>,
    until: Option<&str>,
    cancel: &CancellationToken,
) -> Result<ServerLogResponse> {
    if os.is_windows() {
        let range = parse_log_time_range(since, until)?;
        windows::read_windows_server_log(
            conn,
            kind,
            target,
            lines,
            keyword,
            level,
            before_lines,
            after_lines,
            &range,
            cancel,
        )
        .await
    } else {
        read_server_log(
            conn,
            kind,
            target,
            lines,
            keyword,
            level,
            before_lines,
            after_lines,
            since,
            until,
            cancel,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn export_server_log_for_os(
    conn: &ConnectedSftp,
    os: RemoteOs,
    kind: &str,
    target: &str,
    lines: usize,
    keyword: Option<&str>,
    level: Option<&str>,
    before_lines: usize,
    after_lines: usize,
    since: Option<&str>,
    until: Option<&str>,
    cancel: &CancellationToken,
) -> Result<ServerLogResponse> {
    if os.is_windows() {
        let range = parse_log_time_range(since, until)?;
        windows::export_windows_server_log(
            conn,
            kind,
            target,
            lines,
            keyword,
            level,
            before_lines,
            after_lines,
            &range,
            cancel,
        )
        .await
    } else {
        export_server_log(
            conn,
            kind,
            target,
            lines,
            keyword,
            level,
            before_lines,
            after_lines,
            since,
            until,
            cancel,
        )
        .await
    }
}

pub async fn discover_server_config_files_for_os(
    conn: &ConnectedSftp,
    os: RemoteOs,
    default_path: Option<&str>,
    allowed_paths: &[String],
    cancel: &CancellationToken,
) -> Result<ServerConfigCatalog> {
    if os.is_windows() {
        windows::discover_windows_config_files(conn, default_path, allowed_paths, cancel).await
    } else {
        discover_server_config_files(conn, default_path, allowed_paths, cancel).await
    }
}

pub async fn validate_server_config_for_os(
    conn: &ConnectedSftp,
    os: RemoteOs,
    validator: &str,
    path: Option<&str>,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    if os.is_windows() {
        windows::validate_windows_server_config(conn, validator, path, cancel).await
    } else {
        validate_server_config(conn, validator, path, cancel).await
    }
}

pub async fn discover_java_apps_for_os(
    conn: &ConnectedSftp,
    os: RemoteOs,
    cancel: &CancellationToken,
) -> Result<Vec<JavaAppInfo>> {
    if os.is_windows() {
        windows::discover_windows_java_apps(conn, cancel).await
    } else {
        discover_java_apps(conn, cancel).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_config_files_filters_secrets_and_assigns_validators() {
        let raw = "\
CFG|web|/etc/nginx/nginx.conf|2048|1
CFG|web|/etc/nginx/conf.d/app.conf|1024|1
CFG|system|/etc/shadow|999|0
CFG|system|/etc/ssh/sshd_config|3300|1
CFG|app|/opt/app/id_rsa|1675|0
CFG|app|/opt/app/application-prod.yml|4096|1
CFG|app|/opt/app/application-prod.yml.mavlt.bak.20261220-120000|4096|1
";
        let cat = parse_config_files(raw, &[]);
        assert_eq!(cat.items.len(), 4);
        assert!(cat.items.iter().all(|i| !i.path.contains("shadow")
            && !i.path.contains("id_rsa")
            && !i.path.contains(".mavlt.bak.")));
        let ng = cat
            .items
            .iter()
            .find(|i| i.path == "/etc/nginx/nginx.conf")
            .unwrap();
        assert_eq!(ng.validator.as_deref(), Some("nginx"));
        assert_eq!(ng.risk, "normal");
        let sshd = cat
            .items
            .iter()
            .find(|i| i.path == "/etc/ssh/sshd_config")
            .unwrap();
        assert_eq!(sshd.validator.as_deref(), Some("sshd"));
        assert_eq!(sshd.risk, "high");

        // Allowed roots filter
        let scoped = parse_config_files(raw, &["/opt/app".into()]);
        assert_eq!(scoped.items.len(), 1);
        assert_eq!(scoped.items[0].path, "/opt/app/application-prod.yml");
    }

    #[test]
    fn test_parse_server_metrics_linux_sample() {
        let sample = r#"
===MVB_HOST===
prod-db-01
===MVB_OS===
Ubuntu 22.04.4 LTS
===MVB_KERNEL===
5.15.0-112-generic
===MVB_ARCH===
x86_64
===MVB_IP===
10.0.1.25
127.0.0.1
===MVB_UPTIME===
1234567
===MVB_LOAD===
0.42 0.38 0.31
===MVB_CORES===
8
===MVB_CPU===
14.6
===MVB_MEM===
MemTotal: 16384000
MemFree: 2048000
MemAvailable: 10240000
SwapTotal: 2097152
SwapFree: 1572864
===MVB_DISK===
/dev/vda1 104857600 41943040 62914560 40% /
tmpfs 8192000 1024 8190976 1% /run
/dev/vdb1 524288000 471859200 52428800 90% /home/data
===MVB_PROCS===
1234 mysql 12.5 28.4 /usr/sbin/mysqld --daemonize
2345 root 2.1 1.2 /usr/bin/dockerd
===MVB_DOCKER===
mysql-prod|mysql:8.0|running|Up 14 days
redis-cache|redis:7|exited|Exited (0) 2 days ago
===MVB_SYSTEMD===
0
"#;
        let m = parse_server_metrics(sample);
        assert_eq!(m.hostname, "prod-db-01");
        assert_eq!(m.os_pretty, "Ubuntu 22.04.4 LTS");
        assert_eq!(m.cpu_cores, 8);
        assert_eq!(m.cpu_usage_pct, Some(14.6));
        assert_eq!(m.ip_addrs, vec!["10.0.1.25"]);
        assert_eq!(m.uptime_secs, Some(1234567));
        assert!(m.uptime_human.contains("14 天"));
        assert_eq!(m.mem_total_mb, 16000);
        assert_eq!(m.mem_avail_mb, 10000);
        assert_eq!(m.mem_used_mb, 6000);
        assert!((m.mem_usage_pct - 37.5).abs() < 0.2);
        assert_eq!(m.swap_total_mb, 2048);
        assert_eq!(m.swap_used_mb, 512);
        assert_eq!(m.disks.len(), 2); // tmpfs filtered out
        assert_eq!(m.disks[0].mount, "/home/data"); // sorted by highest usage pct
        assert_eq!(m.disks[0].use_pct, 90);
        assert_eq!(m.top_processes.len(), 2);
        assert_eq!(m.top_processes[0].pid, "1234");
        assert_eq!(m.docker_running, Some(1));
        assert_eq!(m.docker_total, Some(2));
        assert_eq!(m.systemd_failed, Some(0));
    }

    #[test]
    fn test_parse_log_sources_filters_sensitive_paths_and_dedups() {
        let sample = r#"
===MVB_JCTL===
1
===MVB_SVCS===
nginx|failed
mysql|active
nginx|active
===MVB_FILES===
/var/log/syslog|4096
/var/log/nginx/error.log|1024
/var/log/nginx/error.log|1024
/etc/shadow|512
===MVB_DOCKER===
app-web|running
"#;
        let s = parse_log_sources(sample);
        assert!(s.has_journalctl);
        assert_eq!(s.services.len(), 2);
        assert_eq!(s.services[0].name, "nginx");
        assert_eq!(s.services[0].state, "failed");
        assert_eq!(s.files.len(), 2); // /etc/shadow blocked + duplicate deduped
        assert_eq!(s.files[0].label, "syslog");
        assert_eq!(s.files[1].label, "nginx/error.log");
        assert_eq!(s.docker_containers.len(), 1);
        assert_eq!(s.docker_containers[0].name, "app-web");
    }

    #[test]
    fn test_validate_docker_container_name() {
        assert_eq!(
            validate_docker_container_name("nginx_prod-1.2").unwrap(),
            "nginx_prod-1.2"
        );
        assert!(validate_docker_container_name("").is_err());
        assert!(validate_docker_container_name("-all").is_err());
        assert!(validate_docker_container_name("web;rm -rf /").is_err());
        assert!(validate_docker_container_name("a/b").is_err());
        assert!(validate_docker_container_name(&"a".repeat(129)).is_err());
    }

    #[test]
    fn test_validate_systemd_unit_name_and_net_probe_target() {
        assert_eq!(
            validate_systemd_unit_name("nginx.service").unwrap(),
            "nginx"
        );
        assert_eq!(
            validate_systemd_unit_name("postgresql@15-main").unwrap(),
            "postgresql@15-main"
        );
        assert!(validate_systemd_unit_name("-bad").is_err());
        assert!(validate_systemd_unit_name("nginx;id").is_err());

        assert_eq!(
            validate_net_probe_target("10.0.0.5:3306").unwrap(),
            ("10.0.0.5".into(), 3306)
        );
        assert_eq!(
            validate_net_probe_target("[2001:db8::1]:443").unwrap(),
            ("2001:db8::1".into(), 443)
        );
        assert!(validate_net_probe_target("10.0.0.5").is_err());
        assert!(validate_net_probe_target("10.0.0.5:0").is_err());
        assert!(validate_net_probe_target("10.0.0.5;id:80").is_err());
    }

    #[test]
    fn test_parse_server_metrics_network_and_attack_alerts() {
        let sample = r#"
===MVB_HOST===
edge-gw-01
===MVB_CORES===
4
===MVB_CPU===
94.2
===MVB_MEM===
MemTotal: 8192000
MemAvailable: 500000
===MVB_DISK===
/dev/vda1 100000 95000 5000 95% /
===MVB_SYSTEMD===
2
===MVB_NET===
eth0|104857600|80000|0|1200|209715200|90000|0|50
docker0|5000|10|0|0|5000|10|0|0
===MVB_TCP===
COUNTS|412|350|120
245|203.0.113.55
12|198.51.100.7
===MVB_SEC===
SSH_FAIL_24H|280
SSH_IP|198.51.100.99|110
WHO|ops pts/0 2026-12-20 11:00 (198.51.100.2)
FAIL2BAN|active
"#;
        let m = parse_server_metrics(sample);
        assert_eq!(m.net_ifaces.len(), 2);
        // Host totals exclude docker0 when physical eth0 is present
        assert_eq!(m.net_total_rx_bytes, 104_857_600);
        assert_eq!(m.net_total_tx_bytes, 209_715_200);
        assert_eq!(m.tcp_established, 412);
        assert_eq!(m.tcp_syn_recv, 350);
        assert_eq!(m.tcp_time_wait, 120);
        assert_eq!(m.security_pulse.ssh_failed_24h, 280);
        assert_eq!(m.security_pulse.ssh_fail_top_ips[0].ip, "198.51.100.99");
        assert_eq!(m.security_pulse.conn_top_ips[0].count, 245);
        assert_eq!(m.security_pulse.fail2ban_status, "active");
        assert_eq!(m.security_pulse.active_sessions.len(), 1);

        let codes: Vec<&str> = m.alerts.iter().map(|a| a.code.as_str()).collect();
        assert!(codes.contains(&"ssh_bruteforce"));
        assert!(codes.contains(&"syn_flood"));
        assert!(codes.contains(&"conn_flood"));
        assert!(codes.contains(&"disk_critical"));
        assert!(codes.contains(&"cpu_high"));
        assert!(codes.contains(&"mem_high"));
        assert!(codes.contains(&"systemd_failed"));
        assert!(codes.contains(&"net_drops"));
    }

    #[test]
    fn test_monitor_suspicious_process_and_burst_attack_detection() {
        let sample = r#"
===MVB_HOST===
prod-app-02
===MVB_CORES===
4
===MVB_CPU===
96.5
===MVB_MEM===
MemTotal: 8192000
MemAvailable: 4096000
===MVB_PROCS===
9999 www-data 95.0 4.2 /tmp/.cache/xmrig --url stratum+tcp://pool.example:3333
===MVB_NET===
eth0|1000|100|0|1800|1000|100|0|100
===MVB_TCP===
COUNTS|20|15|10
===MVB_SEC===
SSH_FAIL_24H|55
SSH_IP|198.51.100.88|45
FAIL2BAN|inactive
"#;
        let m = parse_server_metrics(sample);
        assert!(m.alerts.iter().any(|a| a.code == "suspicious_process"));

        let mon = crate::config::ServerMonitorConfig {
            enabled: true,
            ssh_fail_24h_threshold: 200,
            ssh_fail_ip_threshold: 60,
            ssh_fail_delta_threshold: 30,
            ..Default::default()
        };
        // Previous cycle had 10 SSH failures & 1000 net drops -> now +45 SSH failures & +900 drops!
        let evaluated = evaluate_monitor_alerts(&m, &mon, Some(10), Some(1000));
        let codes: Vec<&str> = evaluated.iter().map(|a| a.code.as_str()).collect();
        assert!(codes.contains(&"suspicious_process"));
        assert!(codes.contains(&"ssh_bruteforce_burst"));
        assert!(codes.contains(&"ddos_net_drop_spike"));
        assert!(codes.contains(&"cpu_high"));
        assert!(is_attack_alert_code("suspicious_process"));
        assert!(is_attack_alert_code("ssh_bruteforce_burst"));
        assert!(is_attack_alert_code("ddos_net_drop_spike"));
        assert!(!is_attack_alert_code("cpu_high"));
    }

    #[test]
    fn test_parse_java_apps_and_redaction() {
        let sample = r#"
===MVB_PORTS===
11760|8080
11760|9090
16643|8081
===MVB_JAVA===
PROC|/data/order-svc|order-api|11760|appuser|12.4|18.2|1048576|3-04:12:00|/usr/bin/java -Xms512m -Xmx2g -Dspring.datasource.password=SuperSecret99 -jar /data/order-svc/order-service.jar --spring.profiles.active=prod
JLOG|11760|/data/order-svc/logs/order.log|2048000
JLOG|11760|/etc/shadow|512
PROC|/opt/tomcat| |16643|tomcat|3.1|9.5|524288|02:15:10|/usr/local/jdk17/bin/java -Xmx1g -Dcatalina.base=/opt/tomcat-pay org.apache.catalina.startup.Bootstrap start
JLOG|16643|/opt/tomcat-pay/logs/catalina.out|512000
"#;
        let apps = parse_java_apps(sample);
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].pid, 11760);
        assert_eq!(apps[0].name, "order-service.jar");
        assert_eq!(apps[0].rss_mb, 1024);
        assert_eq!(apps[0].heap_args, "-Xms512m -Xmx2g");
        assert_eq!(apps[0].ports, vec![8080, 9090]);
        assert_eq!(apps[0].systemd_unit.as_deref(), Some("order-api"));
        assert_eq!(apps[0].log_files.len(), 1); // /etc/shadow filtered out
        assert_eq!(apps[0].log_files[0].label, "order-svc/order.log");
        assert!(!apps[0].command_brief.contains("SuperSecret99"));

        assert_eq!(apps[1].pid, 16643);
        assert_eq!(apps[1].name, "Tomcat (tomcat-pay)");
        assert_eq!(apps[1].ports, vec![8081]);
        assert_eq!(apps[1].systemd_unit, None);
        assert_eq!(apps[1].log_files[0].label, "tomcat-pay/catalina.out");
    }

    #[test]
    fn test_parse_log_sources_includes_app_logs() {
        let sample = r#"
===MVB_JCTL===
1
===MVB_APP_FILES===
/data/order/logs/spring.log|102400
/var/log/syslog|4096
/etc/shadow|512
===MVB_FILES===
/var/log/syslog|4096
"#;
        let s = parse_log_sources(sample);
        assert_eq!(s.app_logs.len(), 1);
        assert_eq!(s.app_logs[0].path, "/data/order/logs/spring.log");
        assert_eq!(s.app_logs[0].label, "order/spring.log");
        assert_eq!(s.files.len(), 1);
    }
}
