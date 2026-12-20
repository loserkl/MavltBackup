//! Live Linux/POSIX server telemetry collection and security-pulse parsing.

use super::*;

const METRICS_PROBE_SCRIPT: &str = r#"
echo "===MVB_HOST==="
hostname 2>/dev/null || uname -n
echo "===MVB_OS==="
if [ -r /etc/os-release ]; then . /etc/os-release 2>/dev/null; printf "%s\n" "${PRETTY_NAME:-${NAME:-Linux}}"; else uname -s; fi
echo "===MVB_KERNEL==="
uname -r 2>/dev/null
echo "===MVB_ARCH==="
uname -m 2>/dev/null
echo "===MVB_IP==="
(hostname -I 2>/dev/null || ip -o -4 addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 || ifconfig 2>/dev/null | awk '/inet / && $2 != "127.0.0.1" {print $2}') | tr ' ' '\n' | head -n 6
echo "===MVB_UPTIME==="
if [ -r /proc/uptime ]; then awk '{print int($1)}' /proc/uptime; else uptime 2>/dev/null; fi
echo "===MVB_LOAD==="
if [ -r /proc/loadavg ]; then awk '{print $1, $2, $3}' /proc/loadavg; else uptime 2>/dev/null | sed 's/.*load average[s]*: *//;s/,/ /g'; fi
echo "===MVB_CORES==="
nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 1
echo "===MVB_CPU==="
if [ -r /proc/stat ]; then
  read _ a1 b1 c1 d1 e1 f1 g1 h1 _ < /proc/stat
  sleep 0.25 2>/dev/null || sleep 1
  read _ a2 b2 c2 d2 e2 f2 g2 h2 _ < /proc/stat
  t1=$((a1+b1+c1+d1+e1+f1+g1+h1))
  t2=$((a2+b2+c2+d2+e2+f2+g2+h2))
  i1=$((d1+e1))
  i2=$((d2+e2))
  dt=$((t2-t1))
  di=$((i2-i1))
  if [ "$dt" -gt 0 ]; then awk -v dt="$dt" -v di="$di" 'BEGIN {printf "%.1f\n", (dt - di) * 100.0 / dt}'; fi
fi
echo "===MVB_MEM==="
if [ -r /proc/meminfo ]; then
  awk '/^(MemTotal|MemAvailable|MemFree|Buffers|Cached|SwapTotal|SwapFree):/ {print $1, $2}' /proc/meminfo
fi
echo "===MVB_DISK==="
df -P -k 2>/dev/null | tail -n +2
echo "===MVB_PROCS==="
(ps -eo pid=,user=,%cpu=,%mem=,args= --sort=-%cpu 2>/dev/null || ps -eo pid=,user=,%cpu=,%mem=,comm= 2>/dev/null) | head -n 10
echo "===MVB_DOCKER==="
if command -v docker >/dev/null 2>&1; then
  docker ps -a --format '{{.Names}}|{{.Image}}|{{.State}}|{{.Status}}' 2>/dev/null | head -n 30
else
  echo "NO_DOCKER"
fi
echo "===MVB_SYSTEMD==="
if command -v systemctl >/dev/null 2>&1; then
  systemctl --failed --no-legend --no-pager 2>/dev/null | wc -l
else
  echo "NO_SYSTEMD"
fi
echo "===MVB_NET==="
if [ -r /proc/net/dev ]; then
  awk -F'[: ]+' 'NR>2 {
    iface=$1; if (iface=="") { iface=$2; off=1 } else { off=0 }
    if (iface != "" && iface != "lo") {
      printf "%s|%s|%s|%s|%s|%s|%s|%s|%s\n", iface, $(2+off), $(3+off), $(4+off), $(5+off), $(10+off), $(11+off), $(12+off), $(13+off)
    }
  }' /proc/net/dev 2>/dev/null | head -n 16
fi
echo "===MVB_TCP==="
if command -v ss >/dev/null 2>&1; then
  est=$(ss -Htan state established 2>/dev/null | wc -l | tr -d ' ')
  syn=$(ss -Htan state syn-recv 2>/dev/null | wc -l | tr -d ' ')
  tw=$(ss -Htan state time-wait 2>/dev/null | wc -l | tr -d ' ')
  printf "COUNTS|%s|%s|%s\n" "${est:-0}" "${syn:-0}" "${tw:-0}"
  ss -Htan state established 2>/dev/null | awk '{
    ip=$4; sub(/^\[/, "", ip); sub(/\]:[0-9]+$/, "", ip); sub(/:[0-9]+$/, "", ip); sub(/^::ffff:/, "", ip);
    if (ip != "" && ip != "127.0.0.1" && ip != "::1" && ip != "*") c[ip]++
  } END { for (k in c) printf "%d|%s\n", c[k], k }' | sort -rn | head -n 8
fi
echo "===MVB_SEC==="
ssh_log=""
if command -v journalctl >/dev/null 2>&1; then
  ssh_log=$(journalctl -u ssh -u sshd --since "24 hours ago" --no-pager 2>/dev/null | grep -E "Failed password|Invalid user|authentication failure" | tail -n 2000)
fi
if [ -z "$ssh_log" ]; then
  for lf in /var/log/auth.log /var/log/secure; do
    if [ -r "$lf" ]; then
      ssh_log=$(tail -n 3000 "$lf" 2>/dev/null | grep -E "Failed password|Invalid user|authentication failure")
      break
    fi
  done
fi
if [ -n "$ssh_log" ]; then
  cnt=$(printf '%s\n' "$ssh_log" | wc -l | tr -d ' ')
  printf "SSH_FAIL_24H|%s\n" "${cnt:-0}"
  printf '%s\n' "$ssh_log" | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort | uniq -c | sort -rn | head -n 8 | awk '{printf "SSH_IP|%s|%s\n", $2, $1}'
else
  echo "SSH_FAIL_24H|0"
fi
who 2>/dev/null | head -n 8 | while IFS= read -r wl; do [ -n "$wl" ] && printf "WHO|%s\n" "$wl"; done
if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files fail2ban.service 2>/dev/null | grep -q fail2ban; then
  printf "FAIL2BAN|%s\n" "$(systemctl is-active fail2ban 2>/dev/null || echo inactive)"
else
  echo "FAIL2BAN|not_installed"
fi
"#;

/// Executes the read-only telemetry probe over an established SSH session and parses structured metrics.
pub async fn collect_server_metrics(
    conn: &ConnectedSftp,
    cancel: &CancellationToken,
) -> Result<ServerMetrics> {
    let start = Instant::now();
    let res = conn
        .exec_remote(
            "sh -s",
            Some(METRICS_PROBE_SCRIPT.as_bytes()),
            Duration::from_secs(20),
            cancel,
        )
        .await?;
    let latency_ms = start.elapsed().as_millis() as u64;
    let mut metrics = parse_server_metrics(&res.stdout);
    metrics.latency_ms = latency_ms;
    metrics.host_key = conn.host_key.clone();
    Ok(metrics)
}

pub fn parse_server_metrics(raw: &str) -> ServerMetrics {
    let mut sections: HashMap<String, Vec<String>> = HashMap::new();
    let mut current: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("===MVB_") && trimmed.ends_with("===") {
            let key = trimmed
                .trim_start_matches("===MVB_")
                .trim_end_matches("===")
                .to_string();
            current = Some(key);
            continue;
        }
        if let Some(ref key) = current {
            sections
                .entry(key.clone())
                .or_default()
                .push(line.to_string());
        }
    }

    let first_non_empty = |key: &str| -> String {
        sections
            .get(key)
            .and_then(|v| v.iter().find(|s| !s.trim().is_empty()))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };

    let hostname = {
        let h = first_non_empty("HOST");
        if h.is_empty() {
            "unknown".into()
        } else {
            h
        }
    };
    let os_pretty = {
        let o = first_non_empty("OS");
        if o.is_empty() {
            "Linux / Unix".into()
        } else {
            o
        }
    };
    let kernel = first_non_empty("KERNEL");
    let arch = first_non_empty("ARCH");

    let ip_addrs: Vec<String> = sections
        .get("IP")
        .map(|lines| {
            lines
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty() && !s.starts_with("127."))
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default();

    let uptime_raw = first_non_empty("UPTIME");
    let (uptime_secs, uptime_human) = if let Ok(secs) = uptime_raw.parse::<u64>() {
        (Some(secs), format_uptime_secs(secs))
    } else if !uptime_raw.is_empty() {
        (None, uptime_raw)
    } else {
        (None, "—".into())
    };

    let load_avg = {
        let l = first_non_empty("LOAD");
        let nums: Vec<f64> = l
            .split_whitespace()
            .filter_map(|t| t.trim_matches(',').parse::<f64>().ok())
            .collect();
        [
            nums.first().copied().unwrap_or(0.0),
            nums.get(1).copied().unwrap_or(0.0),
            nums.get(2).copied().unwrap_or(0.0),
        ]
    };

    let cpu_cores = first_non_empty("CORES")
        .parse::<u32>()
        .ok()
        .filter(|&c| c > 0)
        .unwrap_or(1);

    let cpu_usage_pct = first_non_empty("CPU")
        .parse::<f64>()
        .ok()
        .map(|v| (v.clamp(0.0, 100.0) * 10.0).round() / 10.0);

    // Parse /proc/meminfo (in KiB)
    let mut mem_kv: HashMap<String, u64> = HashMap::new();
    if let Some(lines) = sections.get("MEM") {
        for line in lines {
            let mut it = line.split_whitespace();
            if let (Some(k), Some(v)) = (it.next(), it.next()) {
                if let Ok(kb) = v.parse::<u64>() {
                    mem_kv.insert(k.trim_end_matches(':').to_string(), kb);
                }
            }
        }
    }
    let mem_total_kb = mem_kv.get("MemTotal").copied().unwrap_or(0);
    let mem_avail_kb = mem_kv.get("MemAvailable").copied().unwrap_or_else(|| {
        mem_kv.get("MemFree").copied().unwrap_or(0)
            + mem_kv.get("Buffers").copied().unwrap_or(0)
            + mem_kv.get("Cached").copied().unwrap_or(0)
    });
    let mem_used_kb = mem_total_kb.saturating_sub(mem_avail_kb);
    let mem_total_mb = mem_total_kb / 1024;
    let mem_used_mb = mem_used_kb / 1024;
    let mem_avail_mb = mem_avail_kb / 1024;
    let mem_usage_pct = if mem_total_kb > 0 {
        ((mem_used_kb as f64 * 100.0 / mem_total_kb as f64) * 10.0).round() / 10.0
    } else {
        0.0
    };

    let swap_total_kb = mem_kv.get("SwapTotal").copied().unwrap_or(0);
    let swap_free_kb = mem_kv.get("SwapFree").copied().unwrap_or(0);
    let swap_total_mb = swap_total_kb / 1024;
    let swap_used_mb = swap_total_kb.saturating_sub(swap_free_kb) / 1024;

    // Parse `df -P -k` (POSIX guaranteed 6 columns: Filesystem 1024-blocks Used Available Capacity Mounted on)
    let mut disks = Vec::new();
    if let Some(lines) = sections.get("DISK") {
        for line in lines {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 6 {
                continue;
            }
            let fs = parts[0];
            let mount = parts[5..].join(" ");
            // Filter pseudo / tiny virtual mounts to keep disk list clean
            if matches!(
                fs,
                "tmpfs" | "devtmpfs" | "udev" | "overlay" | "shm" | "devfs" | "map"
            ) || fs.starts_with("tmpfs")
                || mount.starts_with("/dev")
                || mount.starts_with("/run")
                || mount.starts_with("/sys")
                || mount.starts_with("/proc")
                || mount.starts_with("/snap")
                || mount.starts_with("/System/Volumes/VM")
            {
                continue;
            }
            let Ok(total_kb) = parts[1].parse::<u64>() else {
                continue;
            };
            if total_kb == 0 {
                continue;
            }
            let used_kb = parts[2].parse::<u64>().unwrap_or(0);
            let avail_kb = parts[3].parse::<u64>().unwrap_or(0);
            let use_pct = parts[4]
                .trim_end_matches('%')
                .parse::<u32>()
                .unwrap_or_else(|_| ((used_kb as f64 * 100.0) / total_kb as f64).round() as u32);
            disks.push(DiskUsage {
                filesystem: fs.to_string(),
                mount,
                total_kb,
                used_kb,
                avail_kb,
                use_pct: use_pct.min(100),
            });
        }
    }
    disks.sort_by(|a, b| {
        b.use_pct
            .cmp(&a.use_pct)
            .then_with(|| a.mount.cmp(&b.mount))
    });

    // Parse top processes
    let mut top_processes = Vec::new();
    if let Some(lines) = sections.get("PROCS") {
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.splitn(5, char::is_whitespace).collect();
            // split_whitespace handles multiple consecutive spaces better
            let mut toks = trimmed.split_whitespace();
            let (Some(pid), Some(user), Some(cpu_s), Some(mem_s)) =
                (toks.next(), toks.next(), toks.next(), toks.next())
            else {
                continue;
            };
            let cmd_rest: Vec<&str> = toks.collect();
            let command = if cmd_rest.is_empty() {
                parts.get(4).copied().unwrap_or("").trim().to_string()
            } else {
                cmd_rest.join(" ")
            };
            if pid.chars().all(|c| c.is_ascii_digit()) {
                top_processes.push(ProcessInfo {
                    pid: pid.to_string(),
                    user: user.to_string(),
                    cpu_pct: cpu_s.parse::<f64>().unwrap_or(0.0),
                    mem_pct: mem_s.parse::<f64>().unwrap_or(0.0),
                    command: truncate_str(&command, 120),
                });
            }
        }
    }

    // Parse Docker containers
    let mut docker_containers = Vec::new();
    let mut docker_available = false;
    if let Some(lines) = sections.get("DOCKER") {
        let has_no_docker = lines.iter().any(|l| l.trim() == "NO_DOCKER");
        if !has_no_docker {
            docker_available = true;
            for line in lines {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                let p: Vec<&str> = t.splitn(4, '|').collect();
                if p.len() == 4 {
                    docker_containers.push(DockerContainerInfo {
                        name: p[0].to_string(),
                        image: p[1].to_string(),
                        state: p[2].to_string(),
                        status: p[3].to_string(),
                    });
                }
            }
        }
    }
    let (docker_running, docker_total) = if docker_available {
        let running = docker_containers
            .iter()
            .filter(|c| c.state.eq_ignore_ascii_case("running"))
            .count();
        (Some(running), Some(docker_containers.len()))
    } else {
        (None, None)
    };

    let systemd_failed = sections
        .get("SYSTEMD")
        .and_then(|lines| lines.iter().find(|l| !l.trim().is_empty()))
        .and_then(|s| s.trim().parse::<usize>().ok());

    // Parse network interface byte/packet/drop counters from /proc/net/dev
    let mut net_ifaces = Vec::new();
    let mut net_total_rx_bytes = 0u64;
    let mut net_total_tx_bytes = 0u64;
    let mut total_net_drops = 0u64;
    if let Some(lines) = sections.get("NET") {
        for line in lines {
            let p: Vec<&str> = line.trim().split('|').collect();
            if p.len() < 9 {
                continue;
            }
            let iface = p[0].trim();
            if iface.is_empty() || iface == "lo" {
                continue;
            }
            let rx_bytes = p[1].trim().parse::<u64>().unwrap_or(0);
            let rx_packets = p[2].trim().parse::<u64>().unwrap_or(0);
            let rx_errors = p[3].trim().parse::<u64>().unwrap_or(0);
            let rx_drop = p[4].trim().parse::<u64>().unwrap_or(0);
            let tx_bytes = p[5].trim().parse::<u64>().unwrap_or(0);
            let tx_packets = p[6].trim().parse::<u64>().unwrap_or(0);
            let tx_errors = p[7].trim().parse::<u64>().unwrap_or(0);
            let tx_drop = p[8].trim().parse::<u64>().unwrap_or(0);
            // Skip inactive virtual docker/veth bridges with 0 traffic when summing display list
            if rx_bytes == 0
                && tx_bytes == 0
                && (iface.starts_with("veth") || iface.starts_with("br-"))
            {
                continue;
            }
            // Avoid double-counting container veth/docker0 traffic in host totals
            if !iface.starts_with("veth")
                && !iface.starts_with("docker")
                && !iface.starts_with("br-")
            {
                net_total_rx_bytes = net_total_rx_bytes.saturating_add(rx_bytes);
                net_total_tx_bytes = net_total_tx_bytes.saturating_add(tx_bytes);
            }
            total_net_drops = total_net_drops
                .saturating_add(rx_drop)
                .saturating_add(tx_drop);
            net_ifaces.push(NetIfaceMetric {
                iface: iface.to_string(),
                rx_bytes,
                tx_bytes,
                rx_packets,
                tx_packets,
                rx_errors,
                tx_errors,
                rx_drop,
                tx_drop,
            });
        }
    }
    if net_total_rx_bytes == 0 && net_total_tx_bytes == 0 {
        for ni in &net_ifaces {
            net_total_rx_bytes = net_total_rx_bytes.saturating_add(ni.rx_bytes);
            net_total_tx_bytes = net_total_tx_bytes.saturating_add(ni.tx_bytes);
        }
    }
    net_ifaces.sort_by_key(|a| std::cmp::Reverse(a.rx_bytes + a.tx_bytes));

    // Parse TCP state counts & top active remote connection IPs
    let mut tcp_established = 0u32;
    let mut tcp_syn_recv = 0u32;
    let mut tcp_time_wait = 0u32;
    let mut conn_top_ips = Vec::new();
    if let Some(lines) = sections.get("TCP") {
        for line in lines {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("COUNTS|") {
                let p: Vec<&str> = rest.split('|').collect();
                if p.len() >= 3 {
                    tcp_established = p[0].trim().parse::<u32>().unwrap_or(0);
                    tcp_syn_recv = p[1].trim().parse::<u32>().unwrap_or(0);
                    tcp_time_wait = p[2].trim().parse::<u32>().unwrap_or(0);
                }
            } else if let Some((cnt_s, ip)) = t.split_once('|') {
                if let Ok(count) = cnt_s.trim().parse::<u32>() {
                    let clean_ip = ip.trim();
                    if !clean_ip.is_empty() && count > 0 {
                        conn_top_ips.push(IpHit {
                            ip: clean_ip.to_string(),
                            count,
                        });
                    }
                }
            }
        }
    }

    // Parse lightweight intrusion / SSH brute-force / active session security pulse
    let mut security_pulse = ServerSecurityPulse {
        conn_top_ips,
        fail2ban_status: "unknown".into(),
        ..Default::default()
    };
    if let Some(lines) = sections.get("SEC") {
        for line in lines {
            let t = line.trim();
            if let Some(v) = t.strip_prefix("SSH_FAIL_24H|") {
                security_pulse.ssh_failed_24h = v.trim().parse::<u32>().unwrap_or(0);
            } else if let Some(rest) = t.strip_prefix("SSH_IP|") {
                if let Some((ip, cnt_s)) = rest.split_once('|') {
                    if let Ok(count) = cnt_s.trim().parse::<u32>() {
                        if !ip.trim().is_empty() && count > 0 {
                            security_pulse.ssh_fail_top_ips.push(IpHit {
                                ip: ip.trim().to_string(),
                                count,
                            });
                        }
                    }
                }
            } else if let Some(who_line) = t.strip_prefix("WHO|") {
                let clean = who_line.trim();
                if !clean.is_empty() {
                    security_pulse
                        .active_sessions
                        .push(truncate_str(clean, 100));
                }
            } else if let Some(f2b) = t.strip_prefix("FAIL2BAN|") {
                security_pulse.fail2ban_status = f2b.trim().to_string();
            }
        }
    }

    // Synthesize actionable server anomaly & anti-attack alerts
    let mut alerts = Vec::new();
    let max_ssh_ip = security_pulse.ssh_fail_top_ips.first();
    if security_pulse.ssh_failed_24h >= 200 || max_ssh_ip.map(|x| x.count >= 60).unwrap_or(false) {
        alerts.push(ServerAnomalyAlert {
            level: "err".into(),
            code: "ssh_bruteforce".into(),
            title: format!(
                "疑似 SSH 暴力破解攻击（24h 失败 {} 次）",
                security_pulse.ssh_failed_24h
            ),
            detail: max_ssh_ip
                .map(|x| format!("最高频来源 {} 尝试失败 {} 次", x.ip, x.count))
                .unwrap_or_else(|| "近 24 小时出现高频 SSH 认证失败".into()),
            suggestion:
                "建议立即开启 Fail2Ban、禁用 SSH 密码登录仅用私钥，并在防火墙封禁高频异常来源 IP"
                    .into(),
        });
    } else if security_pulse.ssh_failed_24h >= 40
        || max_ssh_ip.map(|x| x.count >= 15).unwrap_or(false)
    {
        alerts.push(ServerAnomalyAlert {
            level: "warn".into(),
            code: "ssh_bruteforce".into(),
            title: format!(
                "检测到 SSH 异常登录尝试（24h 失败 {} 次）",
                security_pulse.ssh_failed_24h
            ),
            detail: max_ssh_ip
                .map(|x| format!("主要来源 {} 失败 {} 次", x.ip, x.count))
                .unwrap_or_else(|| "存在持续 SSH 扫描或爆破探测".into()),
            suggestion: "建议检查防火墙放行策略、启用 Fail2Ban 或更改默认 SSH 端口".into(),
        });
    }
    if tcp_syn_recv >= 300 {
        alerts.push(ServerAnomalyAlert {
            level: "err".into(),
            code: "syn_flood".into(),
            title: format!("疑似 SYN Flood 攻击（SYN_RECV 半连接 {tcp_syn_recv}）"),
            detail: format!("当前半连接队列严重堆积（ESTABLISHED {tcp_established} / SYN_RECV {tcp_syn_recv}）"),
            suggestion: "建议立即确认 net.ipv4.tcp_syncookies=1，检查云安全组/高防清洗状态并排查入站攻击流量".into(),
        });
    } else if tcp_syn_recv >= 80 {
        alerts.push(ServerAnomalyAlert {
            level: "warn".into(),
            code: "syn_flood".into(),
            title: format!("TCP 半连接数偏高（SYN_RECV {tcp_syn_recv}）"),
            detail: "半连接数高于常态，可能存在端口扫描或低速 SYN 洪泛".into(),
            suggestion: "建议关注网络连接统计并核查入站端口暴露范围".into(),
        });
    }
    if let Some(top_conn) = security_pulse.conn_top_ips.first() {
        if top_conn.count >= 200 {
            alerts.push(ServerAnomalyAlert {
                level: "err".into(),
                code: "conn_flood".into(),
                title: format!("单 IP 并发连接激增（{} 条连接）", top_conn.count),
                detail: format!(
                    "来源 {} 当前保持 {} 条并发 TCP 连接，疑似 CC 攻击或异常爬虫",
                    top_conn.ip, top_conn.count
                ),
                suggestion: "建议核查 Web 访问日志，并在 Nginx/防火墙对该来源实施限流或临时封禁"
                    .into(),
            });
        } else if top_conn.count >= 80 {
            alerts.push(ServerAnomalyAlert {
                level: "warn".into(),
                code: "conn_flood".into(),
                title: format!("单 IP 并发连接偏高（{} 条连接）", top_conn.count),
                detail: format!(
                    "来源 {} 当前保持 {} 条并发连接",
                    top_conn.ip, top_conn.count
                ),
                suggestion: "若非内部代理/负载均衡节点，建议检查访问日志确认是否存在异常抓取"
                    .into(),
            });
        }
    }
    if let Some(max_d) = disks.first() {
        if max_d.use_pct >= 92 {
            alerts.push(ServerAnomalyAlert {
                level: "err".into(),
                code: "disk_critical".into(),
                title: format!("磁盘空间严重告急：{} 已用 {}%", max_d.mount, max_d.use_pct),
                detail: format!(
                    "分区 {} 剩余空间不足，可能导致数据库写入失败或服务崩溃",
                    max_d.mount
                ),
                suggestion: "立即使用「运维快检 → 大文件 >100M / 目录占用」定位膨胀日志或临时文件"
                    .into(),
            });
        } else if max_d.use_pct >= 85 {
            alerts.push(ServerAnomalyAlert {
                level: "warn".into(),
                code: "disk_warn".into(),
                title: format!("磁盘占用偏高：{} 已用 {}%", max_d.mount, max_d.use_pct),
                detail: "建议提前清理归档日志或扩容磁盘".into(),
                suggestion: "可在文件管理或运维快检中排查大文件占用".into(),
            });
        }
    }
    if let Some(cpu) = cpu_usage_pct {
        if cpu >= 90.0 {
            alerts.push(ServerAnomalyAlert {
                level: "err".into(),
                code: "cpu_high".into(),
                title: format!("CPU 使用率持续告警（{cpu:.1}%）"),
                detail: format!(
                    "1/5/15 分钟负载 {:.2} / {:.2} / {:.2}",
                    load_avg[0], load_avg[1], load_avg[2]
                ),
                suggestion: "检查下方 Top 进程列表，排除异常高耗能进程或恶意挖矿程序".into(),
            });
        }
    }
    if mem_usage_pct >= 92.0 {
        alerts.push(ServerAnomalyAlert {
            level: "err".into(),
            code: "mem_high".into(),
            title: format!("内存占用严重告警（{mem_usage_pct:.1}%）"),
            detail: format!("已用 {mem_used_mb} MB / 共 {mem_total_mb} MB，存在 OOM 风险"),
            suggestion: "点击「运维快检 → 内存排行」定位内存泄漏进程".into(),
        });
    }
    if let Some(failed) = systemd_failed {
        if failed > 0 {
            alerts.push(ServerAnomalyAlert {
                level: "warn".into(),
                code: "systemd_failed".into(),
                title: format!("存在 {failed} 个异常失败的系统服务"),
                detail: "部分 systemd 服务当前处于 failed 状态".into(),
                suggestion: "前往「服务与容器」标签页查看失败服务日志并按需重启".into(),
            });
        }
    }
    if total_net_drops >= 1000 {
        alerts.push(ServerAnomalyAlert {
            level: "warn".into(),
            code: "net_drops".into(),
            title: format!("网卡累计丢包较多（{total_net_drops} 包）"),
            detail: "网卡接口存在累计 RX/TX 丢包记录，可能受突发带宽打满或软中断瓶颈影响".into(),
            suggestion: "建议结合实时流量曲线排查是否存在突发大流量或 DDoS 冲击".into(),
        });
    }
    if let Some(alert) = detect_suspicious_process(&top_processes) {
        alerts.push(alert);
    }

    ServerMetrics {
        hostname,
        os_pretty,
        kernel,
        arch,
        ip_addrs,
        uptime_secs,
        uptime_human,
        load_avg,
        cpu_cores,
        cpu_usage_pct,
        mem_total_mb,
        mem_used_mb,
        mem_avail_mb,
        mem_usage_pct,
        swap_total_mb,
        swap_used_mb,
        disks,
        top_processes,
        docker_running,
        docker_total,
        docker_containers,
        systemd_failed,
        net_ifaces,
        net_total_rx_bytes,
        net_total_tx_bytes,
        tcp_established,
        tcp_syn_recv,
        tcp_time_wait,
        security_pulse,
        alerts,
        collected_at: Utc::now(),
        latency_ms: 0,
        host_key: None,
    }
}

const SUSPICIOUS_PROCESS_SIGNATURES: &[(&str, &str)] = &[
    ("xmrig", "疑似 XMRig 恶意挖矿木马"),
    ("kdevtmpfsi", "疑似 kdevtmpfsi / Kinsing 恶意挖矿木马"),
    ("kinsing", "疑似 Kinsing 恶意挖矿木马"),
    ("cpuminer", "疑似 cpuminer 恶意挖矿程序"),
    ("minerd", "疑似 minerd 恶意挖矿程序"),
    ("stratum+tcp://", "检测到矿池 Stratum 连接特征"),
    ("stratum+ssl://", "检测到矿池 Stratum TLS 连接特征"),
    ("ethminer", "疑似恶意挖矿程序"),
    ("nbminer", "疑似恶意挖矿程序"),
    ("bash -i >& /dev/tcp/", "检测到疑似交互式反弹 Shell"),
    ("sh -i >& /dev/tcp/", "检测到疑似交互式反弹 Shell"),
    ("nc -e /bin/", "检测到疑似 Netcat 反弹 Shell"),
];

pub fn detect_suspicious_process(procs: &[ProcessInfo]) -> Option<ServerAnomalyAlert> {
    for proc_info in procs {
        let cmd_lower = proc_info.command.to_ascii_lowercase();
        for (sig, desc) in SUSPICIOUS_PROCESS_SIGNATURES {
            if cmd_lower.contains(sig) {
                return Some(ServerAnomalyAlert {
                    level: "err".into(),
                    code: "suspicious_process".into(),
                    title: format!("发现高危可疑进程：{desc}（PID {}）", proc_info.pid),
                    detail: format!(
                        "用户 {} 运行高危特征进程（CPU {:.1}% / MEM {:.1}%）：{}",
                        proc_info.user,
                        proc_info.cpu_pct,
                        proc_info.mem_pct,
                        truncate_str(&proc_info.command, 90)
                    ),
                    suggestion:
                        "请立即隔离主机网络、核查定时任务/SSH授权密钥/恶意二进制并排查入侵入口"
                            .into(),
                });
            }
        }
    }
    None
}

/// Returns true if an alert code represents a security attack or intrusion indicator.
pub fn is_attack_alert_code(code: &str) -> bool {
    matches!(
        code,
        "ssh_bruteforce"
            | "ssh_bruteforce_burst"
            | "syn_flood"
            | "conn_flood"
            | "suspicious_process"
            | "host_key_mismatch"
            | "ddos_net_drop_spike"
    )
}

/// Sums total RX+TX dropped packets across all reported network interfaces.
pub fn total_net_drops(metrics: &ServerMetrics) -> u64 {
    metrics.net_ifaces.iter().fold(0u64, |acc, ni| {
        acc.saturating_add(ni.rx_drop).saturating_add(ni.tx_drop)
    })
}

/// Evaluates `ServerMetrics` against configurable `ServerMonitorConfig` thresholds and previous
/// patrol deltas (real-time SSH brute-force burst and DDoS packet-drop spike).
pub fn evaluate_monitor_alerts(
    metrics: &ServerMetrics,
    mon: &crate::config::ServerMonitorConfig,
    prev_ssh_failed_24h: Option<u32>,
    prev_net_drops: Option<u64>,
) -> Vec<ServerAnomalyAlert> {
    let mut alerts = Vec::new();
    let max_ssh_ip = metrics.security_pulse.ssh_fail_top_ips.first();

    // 1. SSH brute-force (24h volume or single-IP volume)
    let ssh_err_24h = mon.ssh_fail_24h_threshold.max(1);
    let ssh_err_ip = mon.ssh_fail_ip_threshold.max(1);
    if metrics.security_pulse.ssh_failed_24h >= ssh_err_24h
        || max_ssh_ip.map(|x| x.count >= ssh_err_ip).unwrap_or(false)
    {
        alerts.push(ServerAnomalyAlert {
            level: "err".into(),
            code: "ssh_bruteforce".into(),
            title: format!(
                "疑似 SSH 暴力破解攻击（24h 失败 {} 次）",
                metrics.security_pulse.ssh_failed_24h
            ),
            detail: max_ssh_ip
                .map(|x| format!("最高频来源 {} 尝试失败 {} 次", x.ip, x.count))
                .unwrap_or_else(|| "近 24 小时出现高频 SSH 认证失败".into()),
            suggestion:
                "建议立即开启 Fail2Ban、禁用 SSH 密码登录仅用私钥，并在防火墙封禁高频异常来源 IP"
                    .into(),
        });
    } else if mon.include_warn_alerts
        && (metrics.security_pulse.ssh_failed_24h >= (ssh_err_24h / 5).max(10)
            || max_ssh_ip
                .map(|x| x.count >= (ssh_err_ip / 4).max(5))
                .unwrap_or(false))
    {
        alerts.push(ServerAnomalyAlert {
            level: "warn".into(),
            code: "ssh_bruteforce".into(),
            title: format!(
                "检测到 SSH 异常登录尝试（24h 失败 {} 次）",
                metrics.security_pulse.ssh_failed_24h
            ),
            detail: max_ssh_ip
                .map(|x| format!("主要来源 {} 失败 {} 次", x.ip, x.count))
                .unwrap_or_else(|| "存在持续 SSH 扫描或爆破探测".into()),
            suggestion: "建议检查防火墙放行策略、启用 Fail2Ban 或更改默认 SSH 端口".into(),
        });
    }

    // 2. Real-time SSH brute-force burst between two consecutive patrol checks
    if mon.ssh_fail_delta_threshold > 0 {
        if let Some(prev) = prev_ssh_failed_24h {
            let delta = metrics.security_pulse.ssh_failed_24h.saturating_sub(prev);
            if delta >= mon.ssh_fail_delta_threshold {
                alerts.push(ServerAnomalyAlert {
                    level: "err".into(),
                    code: "ssh_bruteforce_burst".into(),
                    title: format!("实时检测到 SSH 暴力破解突发（本周期新增失败 {delta} 次）"),
                    detail: max_ssh_ip
                        .map(|x| {
                            format!(
                                "SSH 失败数由 {prev} 突增至 {}，最高频攻击源 {} ({} 次)",
                                metrics.security_pulse.ssh_failed_24h, x.ip, x.count
                            )
                        })
                        .unwrap_or_else(|| {
                            format!(
                                "单次巡检周期内 SSH 认证失败数由 {prev} 突增至 {}",
                                metrics.security_pulse.ssh_failed_24h
                            )
                        }),
                    suggestion: "当前正遭受高频 SSH 爆破，请立即核查 auth 日志并封禁攻击源 IP"
                        .into(),
                });
            }
        }
    }

    // 3. SYN Flood
    let syn_err = mon.syn_recv_threshold.max(1);
    if metrics.tcp_syn_recv >= syn_err {
        alerts.push(ServerAnomalyAlert {
            level: "err".into(),
            code: "syn_flood".into(),
            title: format!("疑似 SYN Flood 攻击（SYN_RECV 半连接 {}）", metrics.tcp_syn_recv),
            detail: format!(
                "当前半连接队列严重堆积（ESTABLISHED {} / SYN_RECV {}）",
                metrics.tcp_established, metrics.tcp_syn_recv
            ),
            suggestion: "建议立即确认 net.ipv4.tcp_syncookies=1，检查云安全组/高防清洗状态并排查入站攻击流量".into(),
        });
    } else if mon.include_warn_alerts && metrics.tcp_syn_recv >= (syn_err / 4).max(20) {
        alerts.push(ServerAnomalyAlert {
            level: "warn".into(),
            code: "syn_flood".into(),
            title: format!("TCP 半连接数偏高（SYN_RECV {}）", metrics.tcp_syn_recv),
            detail: "半连接数高于常态，可能存在端口扫描或低速 SYN 洪泛".into(),
            suggestion: "建议关注网络连接统计并核查入站端口暴露范围".into(),
        });
    }

    // 4. Single-IP CC / Connection Flood
    let conn_err = mon.conn_per_ip_threshold.max(1);
    if let Some(top_conn) = metrics.security_pulse.conn_top_ips.first() {
        if top_conn.count >= conn_err {
            alerts.push(ServerAnomalyAlert {
                level: "err".into(),
                code: "conn_flood".into(),
                title: format!("单 IP 并发连接激增（{} 条连接）", top_conn.count),
                detail: format!(
                    "来源 {} 当前保持 {} 条并发 TCP 连接，疑似 CC 攻击或异常爬虫",
                    top_conn.ip, top_conn.count
                ),
                suggestion: "建议核查 Web 访问日志，并在 Nginx/防火墙对该来源实施限流或临时封禁"
                    .into(),
            });
        } else if mon.include_warn_alerts && top_conn.count >= (conn_err * 2 / 5).max(30) {
            alerts.push(ServerAnomalyAlert {
                level: "warn".into(),
                code: "conn_flood".into(),
                title: format!("单 IP 并发连接偏高（{} 条连接）", top_conn.count),
                detail: format!(
                    "来源 {} 当前保持 {} 条并发连接",
                    top_conn.ip, top_conn.count
                ),
                suggestion: "若非内部代理/负载均衡节点，建议检查访问日志确认是否存在异常抓取"
                    .into(),
            });
        }
    }

    // 5. Suspicious malware / cryptominer / reverse-shell processes
    if let Some(alert) = detect_suspicious_process(&metrics.top_processes) {
        alerts.push(alert);
    }

    // 6. Sudden DDoS / packet-drop spike between two patrol cycles
    let cur_drops = total_net_drops(metrics);
    if let Some(prev) = prev_net_drops {
        let delta_drops = cur_drops.saturating_sub(prev);
        if delta_drops >= 500 {
            alerts.push(ServerAnomalyAlert {
                level: "err".into(),
                code: "ddos_net_drop_spike".into(),
                title: format!("疑似网络洪泛/DDoS 冲击（本周期网卡新增丢包 {delta_drops}）"),
                detail: format!(
                    "单次巡检周期内网卡 RX/TX 丢包由 {prev} 激增至 {cur_drops}（ESTABLISHED {} / SYN_RECV {}）",
                    metrics.tcp_established, metrics.tcp_syn_recv
                ),
                suggestion: "请立即检查带宽峰值、防火墙与云厂商 DDoS 防护日志".into(),
            });
        }
    } else if mon.include_warn_alerts && cur_drops >= 1000 {
        alerts.push(ServerAnomalyAlert {
            level: "warn".into(),
            code: "net_drops".into(),
            title: format!("网卡累计丢包较多（{cur_drops} 包）"),
            detail: "网卡接口存在累计 RX/TX 丢包记录，可能受突发带宽打满或软中断瓶颈影响".into(),
            suggestion: "建议结合实时流量曲线排查是否存在突发大流量或 DDoS 冲击".into(),
        });
    }

    // 7. Resource & service anomalies
    if let Some(max_d) = metrics.disks.first() {
        if max_d.use_pct >= mon.disk_threshold_pct {
            alerts.push(ServerAnomalyAlert {
                level: "err".into(),
                code: "disk_critical".into(),
                title: format!("磁盘空间严重告急：{} 已用 {}%", max_d.mount, max_d.use_pct),
                detail: format!(
                    "分区 {} 剩余空间不足，可能导致数据库写入失败或服务崩溃",
                    max_d.mount
                ),
                suggestion: "立即使用「运维快检 → 大文件 >100M / 目录占用」定位膨胀日志或临时文件"
                    .into(),
            });
        } else if mon.include_warn_alerts
            && max_d.use_pct >= mon.disk_threshold_pct.saturating_sub(7)
        {
            alerts.push(ServerAnomalyAlert {
                level: "warn".into(),
                code: "disk_warn".into(),
                title: format!("磁盘占用偏高：{} 已用 {}%", max_d.mount, max_d.use_pct),
                detail: "建议提前清理归档日志或扩容磁盘".into(),
                suggestion: "可在文件管理或运维快检中排查大文件占用".into(),
            });
        }
    }
    if let Some(cpu) = metrics.cpu_usage_pct {
        if cpu >= mon.cpu_threshold_pct {
            alerts.push(ServerAnomalyAlert {
                level: "err".into(),
                code: "cpu_high".into(),
                title: format!("CPU 使用率持续告警（{cpu:.1}%）"),
                detail: format!(
                    "1/5/15 分钟负载 {:.2} / {:.2} / {:.2}",
                    metrics.load_avg[0], metrics.load_avg[1], metrics.load_avg[2]
                ),
                suggestion: "检查 Top 进程列表，排除异常高耗能进程或恶意挖矿程序".into(),
            });
        }
    }
    if metrics.mem_usage_pct >= mon.mem_threshold_pct {
        alerts.push(ServerAnomalyAlert {
            level: "err".into(),
            code: "mem_high".into(),
            title: format!("内存占用严重告警（{:.1}%）", metrics.mem_usage_pct),
            detail: format!(
                "已用 {} MB / 共 {} MB，存在 OOM 风险",
                metrics.mem_used_mb, metrics.mem_total_mb
            ),
            suggestion: "点击「运维快检 → 内存排行」定位内存泄漏进程".into(),
        });
    }
    if mon.include_warn_alerts {
        if let Some(failed) = metrics.systemd_failed {
            if failed > 0 {
                alerts.push(ServerAnomalyAlert {
                    level: "warn".into(),
                    code: "systemd_failed".into(),
                    title: format!("存在 {failed} 个异常失败的系统服务"),
                    detail: "部分 systemd 服务当前处于 failed 状态".into(),
                    suggestion: "前往「服务与容器」标签页查看失败服务日志并按需重启".into(),
                });
            }
        }
    }

    alerts
}

pub fn format_uptime_secs(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3600;
    let mins = (secs % 3600) / 60;
    if days > 0 {
        format!("{days} 天 {hours} 小时 {mins} 分")
    } else if hours > 0 {
        format!("{hours} 小时 {mins} 分")
    } else {
        format!("{mins} 分钟")
    }
}
