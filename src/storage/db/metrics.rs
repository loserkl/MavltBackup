//! Persisted server telemetry time-series samples and retention pruning.

use super::*;

impl Database {
    /// Persists a lightweight numeric server telemetry sample and keeps per-server history
    /// strictly bounded (<= 480 samples and <= 7 days) so SQLite stays tiny.
    #[allow(clippy::too_many_arguments)]
    pub fn record_server_metric_sample(
        &self,
        server_id: &str,
        cpu_pct: f64,
        mem_pct: f64,
        max_disk_pct: f64,
        net_rx_bytes: u64,
        net_tx_bytes: u64,
        tcp_established: u32,
        tcp_syn_recv: u32,
        ssh_failed_24h: u32,
        alert_count: usize,
        latency_ms: u64,
    ) -> Result<()> {
        let conn = self.conn.lock_unpoisoned();
        let now = Utc::now();
        let now_iso = now.to_rfc3339();
        let cutoff_iso = (now - chrono::Duration::days(7)).to_rfc3339();
        conn.execute(
            r#"
            INSERT INTO server_metric_samples (
                server_id, sampled_at, cpu_pct, mem_pct, max_disk_pct,
                net_rx_bytes, net_tx_bytes, tcp_established, tcp_syn_recv,
                ssh_failed_24h, alert_count, latency_ms
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            "#,
            params![
                server_id,
                now_iso,
                cpu_pct,
                mem_pct,
                max_disk_pct,
                net_rx_bytes.min(i64::MAX as u64) as i64,
                net_tx_bytes.min(i64::MAX as u64) as i64,
                tcp_established as i64,
                tcp_syn_recv as i64,
                ssh_failed_24h as i64,
                alert_count as i64,
                latency_ms.min(i64::MAX as u64) as i64,
            ],
        )?;
        // An indexed cutoff avoids materializing all 480 retained IDs on each insert.
        // If the 481st row is absent only the age limit applies.
        conn.execute(
            "DELETE FROM server_metric_samples
             WHERE server_id = ?1
               AND (sampled_at < ?2 OR id <= (
                   SELECT id FROM server_metric_samples WHERE server_id = ?1 ORDER BY id DESC LIMIT 1 OFFSET 480
               ))",
            params![server_id, cutoff_iso],
        )?;
        Ok(())
    }

    /// Returns recent metric samples for a server in chronological order (oldest -> newest).
    pub fn list_server_metric_samples(
        &self,
        server_id: &str,
        limit: usize,
    ) -> Result<Vec<ServerMetricSample>> {
        let conn = self.conn.lock_unpoisoned();
        let mut stmt = conn.prepare(
            "SELECT id, server_id, sampled_at, cpu_pct, mem_pct, max_disk_pct,
                    net_rx_bytes, net_tx_bytes, tcp_established, tcp_syn_recv,
                    ssh_failed_24h, alert_count, latency_ms
             FROM server_metric_samples
             WHERE server_id = ?1
             ORDER BY id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![server_id, limit.clamp(1, 200) as i64], |r| {
            Ok(ServerMetricSample {
                id: r.get(0)?,
                server_id: r.get(1)?,
                sampled_at: r.get(2)?,
                cpu_pct: r.get(3)?,
                mem_pct: r.get(4)?,
                max_disk_pct: r.get(5)?,
                net_rx_bytes: r.get(6)?,
                net_tx_bytes: r.get(7)?,
                tcp_established: r.get(8)?,
                tcp_syn_recv: r.get(9)?,
                ssh_failed_24h: r.get(10)?,
                alert_count: r.get(11)?,
                latency_ms: r.get(12)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out.reverse();
        Ok(out)
    }

    pub fn delete_server_metric_samples(&self, server_id: &str) -> Result<usize> {
        let conn = self.conn.lock_unpoisoned();
        let n = conn.execute(
            "DELETE FROM server_metric_samples WHERE server_id = ?1",
            params![server_id],
        )?;
        Ok(n)
    }
}
