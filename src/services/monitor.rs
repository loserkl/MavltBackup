//! Periodic server status & anti-attack patrol service.
//!
//! Runs cooperatively in the background daemon (every `monitor.interval_secs` seconds, configurable
//! in minutes or hours) and can also be triggered on demand from the Web console. Evaluates live
//! SSH telemetry against security & resource thresholds, deduplicates notifications via per-alert
//! cooldowns, and dispatches alerts to configured SMTP email, webhooks, and desktop notifications.

use crate::common::sync::{MutexExt, RwLockExt};
use crate::config::{AppConfig, ServerConfig, ServerMonitorConfig};
use crate::engine::runner::JobRunner;
use crate::error::MavltBackupError;
use crate::notify::{
    anonymize_job_id, current_hostname, send_desktop_notification, AlertEventKind, AlertFinding,
    AlertPayload, Notifier,
};
use crate::security::authz::{authorize_ops_action, authorize_ssh_identity, OpsAction};
use crate::security::known_hosts::HostKeyVerifier;
use crate::security::secrets::SecretStore;
use crate::ssh::client::connect_sftp;
use crate::ssh::ops::{
    collect_server_metrics_for_os, evaluate_monitor_alerts, is_attack_alert_code, total_net_drops,
    ServerAnomalyAlert, ServerMetrics,
};
use crate::storage::db::Database;
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::{watch, Semaphore};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

const MAX_CONCURRENT_PATROLS: usize = 4;

#[derive(Debug, Clone, Serialize)]
pub struct ServerPatrolSnapshot {
    pub server_id: String,
    pub server_name: String,
    pub host: String,
    pub status: String, // "ok" | "attack" | "anomaly" | "unreachable" | "skipped" | "pending"
    pub last_checked_at: Option<String>,
    pub latency_ms: Option<u64>,
    pub cpu_pct: Option<f64>,
    pub mem_pct: Option<f64>,
    pub max_disk_pct: Option<u32>,
    pub ssh_failed_24h: Option<u32>,
    pub tcp_syn_recv: Option<u32>,
    pub max_conn_ip_count: Option<u32>,
    pub alerts: Vec<ServerAnomalyAlert>,
    pub skip_reason: Option<String>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MonitorStatusSnapshot {
    pub enabled: bool,
    pub interval_secs: u64,
    pub cooldown_secs: u64,
    pub running: bool,
    pub last_cycle_at: Option<String>,
    pub next_cycle_at: Option<String>,
    pub total_servers: usize,
    pub eligible_servers: usize,
    pub attack_count: usize,
    pub anomaly_count: usize,
    pub unreachable_count: usize,
    pub servers: Vec<ServerPatrolSnapshot>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MonitorCycleReport {
    pub trigger: String,
    pub started_at: String,
    pub finished_at: String,
    pub checked: usize,
    pub skipped: usize,
    pub attack_alerts_sent: usize,
    pub anomaly_alerts_sent: usize,
    pub recovery_alerts_sent: usize,
    pub snapshot: MonitorStatusSnapshot,
}

#[derive(Debug, Clone, Default)]
struct PerServerTracker {
    snapshot: Option<ServerPatrolSnapshot>,
    active_alert_codes: HashSet<String>,
    /// Alert codes for which we actually dispatched a notification (used to gate recovery emails).
    notified_alert_codes: HashSet<String>,
    last_notified_at: HashMap<String, DateTime<Utc>>,
    prev_ssh_failed_24h: Option<u32>,
    prev_net_drops: Option<u64>,
}

#[derive(Debug, Default)]
struct MonitorRuntimeState {
    running: bool,
    last_cycle_at: Option<DateTime<Utc>>,
    next_cycle_at: Option<DateTime<Utc>>,
    per_server: HashMap<String, PerServerTracker>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatrolDecision {
    None,
    Notify {
        event: AlertEventKind,
        due_codes: Vec<String>,
    },
    Recover {
        resolved_codes: Vec<String>,
    },
}

/// Pure decision engine for attack/anomaly/recovery deduplication & cooldown enforcement.
pub fn decide_patrol_notification(
    alerts: &[ServerAnomalyAlert],
    mon: &ServerMonitorConfig,
    prev_notified_codes: &HashSet<String>,
    last_notified_at: &HashMap<String, DateTime<Utc>>,
    now: DateTime<Utc>,
) -> PatrolDecision {
    let cooldown = chrono::Duration::seconds(mon.cooldown_secs.max(60) as i64);

    // Filter alerts according to monitor notification switches
    let eligible: Vec<&ServerAnomalyAlert> = alerts
        .iter()
        .filter(|a| {
            if a.code == "server_unreachable" {
                mon.notify_on_unreachable
            } else if is_attack_alert_code(&a.code) {
                mon.notify_on_attack
            } else {
                mon.notify_on_anomaly
            }
        })
        .collect();

    if eligible.is_empty() {
        if mon.notify_on_recovery && !prev_notified_codes.is_empty() {
            let mut resolved: Vec<String> = prev_notified_codes.iter().cloned().collect();
            resolved.sort();
            return PatrolDecision::Recover {
                resolved_codes: resolved,
            };
        }
        return PatrolDecision::None;
    }

    let mut due_codes = Vec::new();
    let mut has_due_attack = false;
    for a in &eligible {
        let is_due = match last_notified_at.get(&a.code) {
            None => true,
            Some(ts) => now - *ts >= cooldown,
        };
        if is_due {
            if is_attack_alert_code(&a.code) {
                has_due_attack = true;
            }
            if !due_codes.contains(&a.code) {
                due_codes.push(a.code.clone());
            }
        }
    }

    if due_codes.is_empty() {
        return PatrolDecision::None;
    }

    let event = if has_due_attack {
        AlertEventKind::ServerAttack
    } else {
        AlertEventKind::ServerAnomaly
    };
    PatrolDecision::Notify { event, due_codes }
}

/// Coordinates periodic background and manual server health/attack patrols.
#[derive(Clone)]
pub struct ServerMonitor {
    config: Arc<RwLock<AppConfig>>,
    db: Arc<Database>,
    secrets: SecretStore,
    verifier: HostKeyVerifier,
    notifier: Notifier,
    runner: JobRunner,
    state: Arc<Mutex<MonitorRuntimeState>>,
    cycle_lock: Arc<tokio::sync::Mutex<()>>,
}

impl ServerMonitor {
    pub fn new(
        config: Arc<RwLock<AppConfig>>,
        db: Arc<Database>,
        secrets: SecretStore,
        verifier: HostKeyVerifier,
        notifier: Notifier,
        runner: JobRunner,
    ) -> Self {
        Self {
            config,
            db,
            secrets,
            verifier,
            notifier,
            runner,
            state: Arc::new(Mutex::new(MonitorRuntimeState::default())),
            cycle_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Returns a live snapshot of periodic server patrol configuration and per-server status.
    pub fn status_snapshot(&self) -> MonitorStatusSnapshot {
        let cfg = self.config.read_unpoisoned();
        let st = self.state.lock_unpoisoned();

        let selected = target_server_indices(&cfg);
        let mut eligible_servers = 0usize;
        let mut attack_count = 0usize;
        let mut anomaly_count = 0usize;
        let mut unreachable_count = 0usize;
        let mut servers = Vec::with_capacity(selected.len());

        for index in selected {
            let srv = &cfg.servers[index];
            let is_eligible = srv.capabilities.allow_diagnostics
                && cfg.suspended_server_reason(&srv.id).is_none();
            if is_eligible {
                eligible_servers += 1;
            }
            let snap = if let Some(mut existing) =
                st.per_server.get(&srv.id).and_then(|t| t.snapshot.clone())
            {
                existing.server_name = srv.name.clone();
                existing.host = format!("{}:{}", srv.ssh.host, srv.ssh.port);
                if !srv.capabilities.allow_diagnostics {
                    existing.status = "skipped".to_string();
                    existing.skip_reason =
                        Some("未开启「诊断与日志 (allow_diagnostics)」权限".to_string());
                } else if let Some(reason) = cfg.suspended_server_reason(&srv.id) {
                    existing.status = "skipped".to_string();
                    existing.skip_reason = Some(reason.to_string());
                } else if existing.status == "skipped" {
                    existing.status = "pending".to_string();
                    existing.skip_reason = None;
                }
                existing
            } else {
                let (status, skip_reason) = if !srv.capabilities.allow_diagnostics {
                    (
                        "skipped".to_string(),
                        Some("未开启「诊断与日志 (allow_diagnostics)」权限".to_string()),
                    )
                } else if let Some(reason) = cfg.suspended_server_reason(&srv.id) {
                    ("skipped".to_string(), Some(reason.to_string()))
                } else {
                    ("pending".to_string(), None)
                };
                ServerPatrolSnapshot {
                    server_id: srv.id.clone(),
                    server_name: srv.name.clone(),
                    host: format!("{}:{}", srv.ssh.host, srv.ssh.port),
                    status,
                    last_checked_at: None,
                    latency_ms: None,
                    cpu_pct: None,
                    mem_pct: None,
                    max_disk_pct: None,
                    ssh_failed_24h: None,
                    tcp_syn_recv: None,
                    max_conn_ip_count: None,
                    alerts: Vec::new(),
                    skip_reason,
                    last_error: None,
                }
            };
            match snap.status.as_str() {
                "attack" => attack_count += 1,
                "anomaly" => anomaly_count += 1,
                "unreachable" => unreachable_count += 1,
                _ => {}
            }
            servers.push(snap);
        }

        MonitorStatusSnapshot {
            enabled: cfg.monitor.enabled,
            interval_secs: cfg.monitor.interval_secs,
            cooldown_secs: cfg.monitor.cooldown_secs,
            running: st.running,
            last_cycle_at: st.last_cycle_at.map(|t| t.to_rfc3339()),
            next_cycle_at: if cfg.monitor.enabled {
                st.next_cycle_at.map(|t| t.to_rfc3339())
            } else {
                None
            },
            total_servers: cfg.servers.len(),
            eligible_servers,
            attack_count,
            anomaly_count,
            unreachable_count,
            servers,
        }
    }

    /// Runs a single patrol cycle across all configured managed servers and returns a full report.
    pub async fn run_patrol_cycle(
        &self,
        trigger: &str,
        cancel: CancellationToken,
    ) -> MonitorCycleReport {
        let _guard = self.cycle_lock.lock().await;
        let started_at = Utc::now();
        {
            let mut st = self.state.lock_unpoisoned();
            st.running = true;
        }

        let cfg = Arc::new(self.config.read_unpoisoned().clone());
        let targets = target_server_indices(&cfg);
        let active_ids: HashSet<String> = cfg.servers.iter().map(|s| s.id.clone()).collect();
        {
            let mut st = self.state.lock_unpoisoned();
            st.per_server.retain(|id, _| active_ids.contains(id));
        }

        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PATROLS));
        let mut handles = Vec::with_capacity(targets.len());

        for index in targets {
            let monitor = self.clone();
            let cfg_c = cfg.clone();
            let cancel_c = cancel.clone();
            let sem_c = sem.clone();
            handles.push(tokio::spawn(async move {
                let Ok(_permit) = sem_c.acquire_owned().await else {
                    return SingleCheckCounts::default();
                };
                monitor
                    .check_one_server(&cfg_c, &cfg_c.servers[index], cancel_c)
                    .await
            }));
        }

        let mut totals = SingleCheckCounts::default();
        for h in handles {
            if let Ok(c) = h.await {
                totals.checked += c.checked;
                totals.skipped += c.skipped;
                totals.attack_sent += c.attack_sent;
                totals.anomaly_sent += c.anomaly_sent;
                totals.recovery_sent += c.recovery_sent;
            }
        }

        let finished_at = Utc::now();
        {
            let mut st = self.state.lock_unpoisoned();
            st.running = false;
            st.last_cycle_at = Some(finished_at);
            if cfg.monitor.enabled {
                st.next_cycle_at =
                    Some(finished_at + chrono::Duration::seconds(cfg.monitor.interval_secs as i64));
            } else {
                st.next_cycle_at = None;
            }
        }

        let snapshot = self.status_snapshot();
        self.runner.emit_event(
            if snapshot.attack_count > 0 || snapshot.unreachable_count > 0 {
                "error"
            } else if snapshot.anomaly_count > 0 {
                "warn"
            } else {
                "info"
            },
            None,
            None,
            "server_patrol",
            format!(
                "服务器巡检完成（{trigger}）：已检查 {} 台，跳过 {} 台，攻击预警 {} 台，异常 {} 台，离线 {} 台",
                totals.checked,
                totals.skipped,
                snapshot.attack_count,
                snapshot.anomaly_count,
                snapshot.unreachable_count
            ),
        );

        MonitorCycleReport {
            trigger: trigger.to_string(),
            started_at: started_at.to_rfc3339(),
            finished_at: finished_at.to_rfc3339(),
            checked: totals.checked,
            skipped: totals.skipped,
            attack_alerts_sent: totals.attack_sent,
            anomaly_alerts_sent: totals.anomaly_sent,
            recovery_alerts_sent: totals.recovery_sent,
            snapshot,
        }
    }

    async fn check_one_server(
        &self,
        cfg: &AppConfig,
        srv: &ServerConfig,
        cancel: CancellationToken,
    ) -> SingleCheckCounts {
        let host_port = format!("{}:{}", srv.ssh.host, srv.ssh.port);
        let now = Utc::now();

        // Enforce exact S4 authorization (never bypass allow_diagnostics or SSH key/secret bindings!)
        if let Err(e) = authorize_ops_action(cfg, srv, OpsAction::RemoteCommandRead, &[]) {
            self.record_skipped(srv, &host_port, e.to_string(), now);
            return SingleCheckCounts {
                skipped: 1,
                ..Default::default()
            };
        }
        if let Err(e) = authorize_ssh_identity(cfg, &self.db, &srv.ssh, "ops", Some(&srv.ssh)) {
            self.record_skipped(srv, &host_port, e.to_string(), now);
            return SingleCheckCounts {
                skipped: 1,
                ..Default::default()
            };
        }

        // Probe server with 1 fast retry on transient connect failure (never retry host-key rejections!)
        let probe_res = self.probe_metrics_once(cfg, srv, &cancel).await;
        let probe_res = match probe_res {
            Ok(m) => Ok(m),
            Err(e @ MavltBackupError::HostKeyRejected { .. }) => Err(e),
            Err(MavltBackupError::Cancelled) => return SingleCheckCounts::default(),
            Err(_) => {
                tokio::select! {
                    _ = cancel.cancelled() => return SingleCheckCounts::default(),
                    _ = sleep(Duration::from_secs(2)) => {}
                }
                self.probe_metrics_once(cfg, srv, &cancel).await
            }
        };

        let mut counts = SingleCheckCounts {
            checked: 1,
            ..Default::default()
        };

        match probe_res {
            Ok(metrics) => {
                let cpu_pct = metrics.cpu_usage_pct.unwrap_or_else(|| {
                    let load = metrics.load_avg.first().copied().unwrap_or(0.0);
                    ((load / metrics.cpu_cores.max(1) as f64) * 100.0).min(100.0)
                });
                let max_disk = metrics.disks.iter().map(|d| d.use_pct).max().unwrap_or(0);
                let _ = self.db.record_server_metric_sample(
                    &srv.id,
                    cpu_pct,
                    metrics.mem_usage_pct,
                    max_disk as f64,
                    metrics.net_total_rx_bytes,
                    metrics.net_total_tx_bytes,
                    metrics.tcp_established,
                    metrics.tcp_syn_recv,
                    metrics.security_pulse.ssh_failed_24h,
                    metrics.alerts.len(),
                    metrics.latency_ms,
                );

                let (prev_ssh, prev_drops) = {
                    let st = self.state.lock_unpoisoned();
                    st.per_server
                        .get(&srv.id)
                        .map(|t| (t.prev_ssh_failed_24h, t.prev_net_drops))
                        .unwrap_or((None, None))
                };

                let alerts = evaluate_monitor_alerts(&metrics, &cfg.monitor, prev_ssh, prev_drops);
                let has_attack = alerts.iter().any(|a| is_attack_alert_code(&a.code));
                let status = if has_attack {
                    "attack"
                } else if !alerts.is_empty() {
                    "anomaly"
                } else {
                    "ok"
                };

                let snap = ServerPatrolSnapshot {
                    server_id: srv.id.clone(),
                    server_name: srv.name.clone(),
                    host: host_port.clone(),
                    status: status.to_string(),
                    last_checked_at: Some(now.to_rfc3339()),
                    latency_ms: Some(metrics.latency_ms),
                    cpu_pct: Some((cpu_pct * 10.0).round() / 10.0),
                    mem_pct: Some(metrics.mem_usage_pct),
                    max_disk_pct: Some(max_disk),
                    ssh_failed_24h: Some(metrics.security_pulse.ssh_failed_24h),
                    tcp_syn_recv: Some(metrics.tcp_syn_recv),
                    max_conn_ip_count: metrics.security_pulse.conn_top_ips.first().map(|x| x.count),
                    alerts: alerts.clone(),
                    skip_reason: None,
                    last_error: None,
                };

                let decision = self.update_tracker_and_decide(
                    srv,
                    snap,
                    &alerts,
                    &cfg.monitor,
                    Some(metrics.security_pulse.ssh_failed_24h),
                    Some(total_net_drops(&metrics)),
                    now,
                );

                let summary_line = format!(
                    "CPU {:.1}% · 内存 {:.1}% · 磁盘 {}% · SSH 24h 失败 {} 次 · SYN_RECV {} · 延迟 {}ms",
                    cpu_pct,
                    metrics.mem_usage_pct,
                    max_disk,
                    metrics.security_pulse.ssh_failed_24h,
                    metrics.tcp_syn_recv,
                    metrics.latency_ms
                );

                self.dispatch_decision(
                    cfg,
                    srv,
                    &host_port,
                    &alerts,
                    &summary_line,
                    decision,
                    &mut counts,
                )
                .await;
            }
            Err(MavltBackupError::Cancelled) => {
                counts.checked = 0;
            }
            Err(e) => {
                let err_str = e.to_string();
                let err_lower = err_str.to_ascii_lowercase();
                let is_mitm = matches!(&e, MavltBackupError::HostKeyRejected { reason, .. } if !reason.to_ascii_lowercase().starts_with("unknown host key"))
                    || err_lower.contains("mitm")
                    || err_lower.contains("host key mismatch")
                    || err_lower.contains("host key changed");
                let alert = if is_mitm {
                    ServerAnomalyAlert {
                        level: "err".into(),
                        code: "host_key_mismatch".into(),
                        title: "严重安全告警：SSH 主机指纹发生变化（疑似中间人攻击或重装）".into(),
                        detail: format!("巡检连接 {host_port} 时检测到主机公钥与已固定指纹不匹配"),
                        suggestion: "请立即通过带外控制台核实服务器是否遭受劫持或重装系统，核实前切勿重新信任指纹".into(),
                    }
                } else {
                    ServerAnomalyAlert {
                        level: "err".into(),
                        code: "server_unreachable".into(),
                        title: "服务器失联：定时巡检无法通过 SSH 连接".into(),
                        detail: format!("连续 2 次尝试连接 {host_port} 均失败：{err_str}"),
                        suggestion:
                            "请立即检查服务器是否宕机、遭受 DDoS 流量打满、SSH 服务异常或防火墙阻断"
                                .into(),
                    }
                };
                let alerts = vec![alert];
                let snap = ServerPatrolSnapshot {
                    server_id: srv.id.clone(),
                    server_name: srv.name.clone(),
                    host: host_port.clone(),
                    status: if is_mitm { "attack" } else { "unreachable" }.to_string(),
                    last_checked_at: Some(now.to_rfc3339()),
                    latency_ms: None,
                    cpu_pct: None,
                    mem_pct: None,
                    max_disk_pct: None,
                    ssh_failed_24h: None,
                    tcp_syn_recv: None,
                    max_conn_ip_count: None,
                    alerts: alerts.clone(),
                    skip_reason: None,
                    last_error: Some(err_str.clone()),
                };

                let decision = self.update_tracker_and_decide(
                    srv,
                    snap,
                    &alerts,
                    &cfg.monitor,
                    None,
                    None,
                    now,
                );
                self.dispatch_decision(
                    cfg,
                    srv,
                    &host_port,
                    &alerts,
                    &err_str,
                    decision,
                    &mut counts,
                )
                .await;
            }
        }

        counts
    }

    async fn probe_metrics_once(
        &self,
        cfg: &AppConfig,
        srv: &ServerConfig,
        cancel: &CancellationToken,
    ) -> crate::error::Result<ServerMetrics> {
        let target_policy = cfg.effective_ssh_host_key_policy(&srv.ssh);
        let jump_policy = srv
            .ssh
            .jump_host
            .as_ref()
            .map(|j| cfg.effective_jump_host_key_policy(j));
        let conn = connect_sftp(
            &srv.ssh,
            target_policy,
            jump_policy,
            &self.verifier,
            &self.secrets,
        )
        .await?;
        let res = collect_server_metrics_for_os(&conn, srv.os, cancel).await;
        conn.close().await;
        res
    }

    fn record_skipped(
        &self,
        srv: &ServerConfig,
        host_port: &str,
        reason: String,
        now: DateTime<Utc>,
    ) {
        let mut st = self.state.lock_unpoisoned();
        let entry = st.per_server.entry(srv.id.clone()).or_default();
        entry.snapshot = Some(ServerPatrolSnapshot {
            server_id: srv.id.clone(),
            server_name: srv.name.clone(),
            host: host_port.to_string(),
            status: "skipped".into(),
            last_checked_at: Some(now.to_rfc3339()),
            latency_ms: None,
            cpu_pct: None,
            mem_pct: None,
            max_disk_pct: None,
            ssh_failed_24h: None,
            tcp_syn_recv: None,
            max_conn_ip_count: None,
            alerts: Vec::new(),
            skip_reason: Some(reason),
            last_error: None,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn update_tracker_and_decide(
        &self,
        srv: &ServerConfig,
        snap: ServerPatrolSnapshot,
        alerts: &[ServerAnomalyAlert],
        mon: &ServerMonitorConfig,
        ssh_failed_24h: Option<u32>,
        net_drops: Option<u64>,
        now: DateTime<Utc>,
    ) -> PatrolDecision {
        let mut st = self.state.lock_unpoisoned();
        let tracker = st.per_server.entry(srv.id.clone()).or_default();
        let decision = decide_patrol_notification(
            alerts,
            mon,
            &tracker.notified_alert_codes,
            &tracker.last_notified_at,
            now,
        );

        tracker.snapshot = Some(snap);
        tracker.active_alert_codes = alerts.iter().map(|a| a.code.clone()).collect();
        if let Some(v) = ssh_failed_24h {
            tracker.prev_ssh_failed_24h = Some(v);
        }
        if let Some(v) = net_drops {
            tracker.prev_net_drops = Some(v);
        }

        match &decision {
            PatrolDecision::Notify { due_codes, .. } => {
                for code in due_codes {
                    tracker.last_notified_at.insert(code.clone(), now);
                    tracker.notified_alert_codes.insert(code.clone());
                }
            }
            PatrolDecision::Recover { .. } => {
                // Keep `last_notified_at` intact so flapping metrics still honor `cooldown_secs`.
                tracker.notified_alert_codes.clear();
            }
            PatrolDecision::None => {
                if alerts.is_empty() {
                    tracker.notified_alert_codes.clear();
                }
            }
        }

        decision
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_decision(
        &self,
        cfg: &AppConfig,
        srv: &ServerConfig,
        host_port: &str,
        alerts: &[ServerAnomalyAlert],
        summary_line: &str,
        decision: PatrolDecision,
        counts: &mut SingleCheckCounts,
    ) {
        match decision {
            PatrolDecision::None => {}
            PatrolDecision::Notify { event, due_codes } => {
                let due_set: HashSet<&str> = due_codes.iter().map(String::as_str).collect();
                let findings: Vec<AlertFinding> = alerts
                    .iter()
                    .filter(|a| due_set.contains(a.code.as_str()))
                    .map(|a| AlertFinding {
                        level: a.level.clone(),
                        code: a.code.clone(),
                        title: a.title.clone(),
                        detail: a.detail.clone(),
                        suggestion: a.suggestion.clone(),
                    })
                    .collect();
                let titles: Vec<&str> = findings.iter().map(|f| f.title.as_str()).collect();
                let message = format!(
                    "服务器「{}」巡检触发 {} 项告警：{}\n实时快照：{}",
                    srv.name,
                    findings.len(),
                    titles.join("；"),
                    summary_line
                );
                let payload = AlertPayload {
                    event,
                    job_id: format!("server:{}", srv.id),
                    job_name: srv.name.clone(),
                    run_id: format!("patrol-{}", Utc::now().timestamp()),
                    host: host_port.to_string(),
                    status: if event == AlertEventKind::ServerAttack {
                        "attack_detected".into()
                    } else {
                        "anomaly".into()
                    },
                    files_downloaded: 0,
                    files_skipped: 0,
                    files_failed: findings.len(),
                    bytes_downloaded: 0,
                    duration_ms: 0,
                    retention_deleted: 0,
                    message: message.clone(),
                    timestamp: Utc::now().to_rfc3339(),
                    node_hostname: current_hostname(),
                    findings,
                };

                self.notifier
                    .dispatch_all_with_email(&cfg.notifications, &cfg.email, &payload)
                    .await;

                if cfg.general.desktop_notifications && cfg.general.desktop_notify_on_failure {
                    let srv_ref = anonymize_job_id(&format!("server:{}", srv.id));
                    let title = if event == AlertEventKind::ServerAttack {
                        "服务器安全告警"
                    } else {
                        "服务器状态异常"
                    };
                    let body = format!(
                        "定时巡检发现 {} 项告警，请打开工作台查看详情。",
                        due_codes.len()
                    );
                    match send_desktop_notification(title, &srv_ref, &body).await {
                        Ok(()) => {
                            let _ = self.db.record_audit(
                                "system",
                                "notify",
                                "notify.desktop",
                                &srv_ref,
                                "success",
                                Some(&format!("event={event:?}")),
                            );
                        }
                        Err(e) => {
                            let _ = self.db.record_audit(
                                "system",
                                "notify",
                                "notify.desktop",
                                &srv_ref,
                                "failed",
                                Some(&format!("event={event:?} error={e}")),
                            );
                            warn!(error = %e, "failed to display desktop server patrol alert");
                        }
                    }
                }

                let audit_action = if event == AlertEventKind::ServerAttack {
                    counts.attack_sent += 1;
                    "monitor.attack_alert"
                } else {
                    counts.anomaly_sent += 1;
                    "monitor.anomaly_alert"
                };
                let _ = self.db.record_audit(
                    "system",
                    "server_monitor",
                    audit_action,
                    &srv.id,
                    "alert",
                    Some(&format!("codes={}", due_codes.join(","))),
                );
                warn!(
                    server_id = %srv.id,
                    event = ?event,
                    codes = ?due_codes,
                    "server patrol alert dispatched"
                );
            }
            PatrolDecision::Recover { resolved_codes } => {
                counts.recovery_sent += 1;
                let payload = AlertPayload {
                    event: AlertEventKind::ServerRecovery,
                    job_id: format!("server:{}", srv.id),
                    job_name: srv.name.clone(),
                    run_id: format!("patrol-recover-{}", Utc::now().timestamp()),
                    host: host_port.to_string(),
                    status: "recovered".into(),
                    files_downloaded: 0,
                    files_skipped: 0,
                    files_failed: 0,
                    bytes_downloaded: 0,
                    duration_ms: 0,
                    retention_deleted: 0,
                    message: format!(
                        "服务器「{}」状态已恢复正常（已解除告警：{}）。\n实时快照：{}",
                        srv.name,
                        resolved_codes.join(", "),
                        summary_line
                    ),
                    timestamp: Utc::now().to_rfc3339(),
                    node_hostname: current_hostname(),
                    findings: Vec::new(),
                };
                self.notifier
                    .dispatch_all_with_email(&cfg.notifications, &cfg.email, &payload)
                    .await;
                let _ = self.db.record_audit(
                    "system",
                    "server_monitor",
                    "monitor.recovered",
                    &srv.id,
                    "success",
                    Some(&format!("resolved={}", resolved_codes.join(","))),
                );
                info!(server_id = %srv.id, "server patrol recovery alert dispatched");
            }
        }
    }

    /// Cooperative daemon background loop: polls every `monitor.interval_secs` when enabled,
    /// reacts immediately to config hot-reloads, and shuts down cleanly on cancellation.
    pub async fn run_loop(self, mut reload_rx: watch::Receiver<u64>, shutdown: CancellationToken) {
        info!("server status patrol loop started");
        let mut next_due: Option<DateTime<Utc>> = None;
        let mut prev_interval_secs: u64 = self.config.read_unpoisoned().monitor.interval_secs;

        loop {
            let mon_cfg = self.config.read_unpoisoned().monitor.clone();
            if !mon_cfg.enabled {
                next_due = None;
                prev_interval_secs = mon_cfg.interval_secs;
                {
                    let mut st = self.state.lock_unpoisoned();
                    st.next_cycle_at = None;
                }
                tokio::select! {
                    _ = shutdown.cancelled() => {
                        info!("server status patrol loop stopping gracefully");
                        break;
                    }
                    changed = reload_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        debug!("server patrol received config reload while disabled");
                    }
                }
                continue;
            }

            let now = Utc::now();
            let interval =
                chrono::Duration::seconds(mon_cfg.interval_secs.clamp(60, 86_400) as i64);
            let due = match next_due {
                Some(t) => t,
                None => {
                    // Run first check promptly (5s after enabling/booting) so user doesn't wait a full interval!
                    let first = now + chrono::Duration::seconds(5);
                    next_due = Some(first);
                    first
                }
            };
            {
                let mut st = self.state.lock_unpoisoned();
                st.next_cycle_at = Some(due);
            }

            if due <= now {
                self.run_patrol_cycle("schedule", shutdown.child_token())
                    .await;
                let fresh_interval = {
                    let c = self.config.read_unpoisoned().monitor.interval_secs;
                    prev_interval_secs = c;
                    chrono::Duration::seconds(c.clamp(60, 86_400) as i64)
                };
                next_due = Some(Utc::now() + fresh_interval);
                continue;
            }

            let wait = (due - now)
                .to_std()
                .unwrap_or_else(|_| Duration::from_secs(1))
                .min(Duration::from_secs(30));

            tokio::select! {
                _ = shutdown.cancelled() => {
                    info!("server status patrol loop stopping gracefully");
                    break;
                }
                changed = reload_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let updated = self.config.read_unpoisoned().monitor.clone();
                    if !updated.enabled {
                        next_due = None;
                        prev_interval_secs = updated.interval_secs;
                    } else if updated.interval_secs != prev_interval_secs || next_due.is_none() {
                        prev_interval_secs = updated.interval_secs;
                        let new_interval = chrono::Duration::seconds(updated.interval_secs.clamp(60, 86_400) as i64);
                        let now_reload = Utc::now();
                        let last_cycle = self.state.lock_unpoisoned().last_cycle_at;
                        next_due = Some(match last_cycle {
                            Some(last) => {
                                let candidate = last + new_interval;
                                let min_soon = now_reload + chrono::Duration::seconds(5);
                                if candidate < min_soon {
                                    min_soon
                                } else {
                                    candidate
                                }
                            }
                            None => now_reload + chrono::Duration::seconds(5),
                        });
                    }
                    debug!("server patrol reloaded config");
                }
                _ = sleep(wait) => {
                    let _ = interval;
                }
            }
        }
    }
}

#[derive(Default)]
struct SingleCheckCounts {
    checked: usize,
    skipped: usize,
    attack_sent: usize,
    anomaly_sent: usize,
    recovery_sent: usize,
}

// Each index is used only with the immutable configuration snapshot that selected it.
fn target_server_indices(cfg: &AppConfig) -> Vec<usize> {
    let filter: HashSet<&str> = cfg.monitor.server_ids.iter().map(String::as_str).collect();
    cfg.servers
        .iter()
        .enumerate()
        .filter(|(_, s)| s.uses_ssh() && (filter.is_empty() || filter.contains(s.id.as_str())))
        .map(|(index, _)| index)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_alert(code: &str, level: &str) -> ServerAnomalyAlert {
        ServerAnomalyAlert {
            level: level.into(),
            code: code.into(),
            title: code.into(),
            detail: "detail".into(),
            suggestion: "fix".into(),
        }
    }

    #[test]
    fn test_patrol_decision_attack_cooldown_and_recovery() {
        let mon = ServerMonitorConfig {
            enabled: true,
            interval_secs: 300,
            cooldown_secs: 1800,
            ..Default::default()
        };
        let t0 = Utc::now();
        let mut notified = HashSet::new();
        let mut last_ts = HashMap::new();

        // 1. First SSH brute-force detection fires ServerAttack immediately
        let alerts = vec![
            mk_alert("ssh_bruteforce", "err"),
            mk_alert("cpu_high", "err"),
        ];
        let d1 = decide_patrol_notification(&alerts, &mon, &notified, &last_ts, t0);
        assert_eq!(
            d1,
            PatrolDecision::Notify {
                event: AlertEventKind::ServerAttack,
                due_codes: vec!["ssh_bruteforce".into(), "cpu_high".into()],
            }
        );
        notified.insert("ssh_bruteforce".into());
        notified.insert("cpu_high".into());
        last_ts.insert("ssh_bruteforce".into(), t0);
        last_ts.insert("cpu_high".into(), t0);

        // 2. 5 minutes later (within 30m cooldown) -> suppressed (no spam!)
        let t1 = t0 + chrono::Duration::minutes(5);
        assert_eq!(
            decide_patrol_notification(&alerts, &mon, &notified, &last_ts, t1),
            PatrolDecision::None
        );

        // 3. New distinct attack code (syn_flood) appears during cooldown -> fires immediately for syn_flood!
        let alerts_plus = vec![
            mk_alert("ssh_bruteforce", "err"),
            mk_alert("syn_flood", "err"),
        ];
        let d3 = decide_patrol_notification(&alerts_plus, &mon, &notified, &last_ts, t1);
        assert_eq!(
            d3,
            PatrolDecision::Notify {
                event: AlertEventKind::ServerAttack,
                due_codes: vec!["syn_flood".into()],
            }
        );

        // 4. 31 minutes later (past cooldown) -> re-alerts ongoing attack
        let t2 = t0 + chrono::Duration::minutes(31);
        let d4 = decide_patrol_notification(&alerts, &mon, &notified, &last_ts, t2);
        assert_eq!(
            d4,
            PatrolDecision::Notify {
                event: AlertEventKind::ServerAttack,
                due_codes: vec!["ssh_bruteforce".into(), "cpu_high".into()],
            }
        );

        // 5. All alerts clear -> fires Recover!
        let d5 = decide_patrol_notification(&[], &mon, &notified, &last_ts, t2);
        assert_eq!(
            d5,
            PatrolDecision::Recover {
                resolved_codes: vec!["cpu_high".into(), "ssh_bruteforce".into()],
            }
        );

        // 6. Recovery also fires when all *eligible* alerts clear even if an unsubscribed alert remains
        let mut mon_attack_only = mon.clone();
        mon_attack_only.notify_on_anomaly = false;
        let only_unsubscribed = vec![mk_alert("cpu_high", "err")];
        let mut attack_notified = HashSet::new();
        attack_notified.insert("ssh_bruteforce".into());
        assert_eq!(
            decide_patrol_notification(
                &only_unsubscribed,
                &mon_attack_only,
                &attack_notified,
                &last_ts,
                t2
            ),
            PatrolDecision::Recover {
                resolved_codes: vec!["ssh_bruteforce".into()],
            }
        );

        // 7. Flapping: if prev_notified_codes was cleared on recover while last_ts is retained,
        //    re-occurring within cooldown is still suppressed!
        let empty_notified = HashSet::new();
        let t_flap = t0 + chrono::Duration::minutes(10);
        assert_eq!(
            decide_patrol_notification(&alerts, &mon, &empty_notified, &last_ts, t_flap),
            PatrolDecision::None
        );
    }
}
