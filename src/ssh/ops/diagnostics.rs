//! Allowlisted read-only server diagnostics, TCP net-probe, and audited custom exec.

use super::*;

/// Runs a predefined safe read-only ops diagnostic or an audited custom command (guarded by `exec_guard`).
pub async fn run_server_diagnostic(
    conn: &ConnectedSftp,
    action: &str,
    path: Option<&str>,
    custom_cmd: Option<&str>,
    sec: &SecurityConfig,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    let (title, cmd, stdin_payload): (&str, String, Option<Vec<u8>>) = match action {
        "disk_hogs" => {
            let clean = crate::ssh::sftp_ops::normalize_remote_path(path.unwrap_or("/"))?;
            let quoted = shell_single_quote(&clean);
            (
                "目录空间占用排行 (Top 25)",
                format!(
                    "(du -h --max-depth=1 {quoted} 2>/dev/null || du -h -d 1 {quoted} 2>/dev/null) | sort -hr 2>/dev/null | head -n 25"
                ),
                None,
            )
        }
        "listening_ports" => (
            "本机监听端口",
            "ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null || lsof -iTCP -sTCP:LISTEN -P -n 2>/dev/null | head -n 60".into(),
            None,
        ),
        "docker_ps" => (
            "Docker 容器运行状态",
            "if command -v docker >/dev/null 2>&1; then docker ps -a --format 'table {{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Ports}}' 2>&1; else echo '此服务器未安装 Docker 或当前用户无权限访问 docker.sock'; fi".into(),
            None,
        ),
        "systemd_failed" => (
            "异常系统服务检查",
            "if command -v systemctl >/dev/null 2>&1; then systemctl --failed --no-pager 2>&1; else echo '此服务器未使用 systemd'; fi".into(),
            None,
        ),
        "crontab_list" => (
            "定时任务 (Crontab)",
            "echo '=== 当前用户 Crontab ==='; crontab -l 2>&1 || true; echo ''; echo '=== /etc/cron.d ==='; ls -la /etc/cron.d 2>/dev/null || true".into(),
            None,
        ),
        "memory_detail" => (
            "内存与高占用进程",
            "(free -h 2>/dev/null || vm_stat 2>/dev/null); echo ''; echo '=== 内存占用 Top 15 ==='; (ps -eo pid,user,%mem,%cpu,rss,args --sort=-%mem 2>/dev/null || ps aux -m 2>/dev/null) | head -n 16".into(),
            None,
        ),
        "network_ifaces" => (
            "网络接口与路由",
            "(ip -br addr 2>/dev/null || ifconfig 2>/dev/null | head -n 50); echo ''; (ip route 2>/dev/null | head -n 20 || netstat -rn 2>/dev/null | head -n 20)".into(),
            None,
        ),
        "recent_logs" => (
            "近期系统日志 (最近 80 行)",
            "if command -v journalctl >/dev/null 2>&1; then journalctl -n 80 --no-pager 2>&1; elif [ -r /var/log/syslog ]; then tail -n 80 /var/log/syslog; elif [ -r /var/log/messages ]; then tail -n 80 /var/log/messages; else echo '无法读取系统日志（可能需要更高权限）'; fi".into(),
            None,
        ),
        "disk_inodes" => (
            "磁盘 Inode 使用情况 (df -ih)",
            "df -ih 2>/dev/null || df -i 2>/dev/null".into(),
            None,
        ),
        "df_h" => (
            "磁盘空间概览 (df -h)",
            "df -h 2>/dev/null || df -k 2>/dev/null".into(),
            None,
        ),
        "sys_info" => (
            "系统信息与运行时间 (uname / uptime / id / date)",
            "(uname -a 2>/dev/null || hostname 2>/dev/null); echo ''; (uptime 2>/dev/null || true); echo ''; (id 2>/dev/null || whoami 2>/dev/null || true); (date 2>/dev/null || true)".into(),
            None,
        ),
        "ps_list" => (
            "进程状态总览 (ps aux)",
            "(ps aux --sort=-%cpu 2>/dev/null || ps aux 2>/dev/null) | head -n 60".into(),
            None,
        ),
        "recent_logins" => (
            "近期 SSH 登录记录 (last -n 20)",
            "(last -n 20 2>/dev/null || who -a 2>/dev/null | head -n 30)".into(),
            None,
        ),
        "socket_summary" => (
            "网络连接统计 (ss -s)",
            "ss -s 2>/dev/null || netstat -an 2>/dev/null | awk '/^tcp/ {s[$6]++} END {for (k in s) print k, s[k]}'".into(),
            None,
        ),
        "common_services" => (
            "核心服务运行巡检",
            "for svc in sshd ssh nginx mysql mysqld mariadb postgresql redis redis-server docker cron crond; do if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files \"${svc}.service\" 2>/dev/null | grep -q \"^${svc}.service\"; then st=$(systemctl is-active \"${svc}\" 2>/dev/null || true); printf '%-16s %s\\n' \"$svc\" \"$st\"; fi; done".into(),
            None,
        ),
        "large_files" => {
            let clean = crate::ssh::sftp_ops::normalize_remote_path(path.unwrap_or("/"))?;
            let quoted = shell_single_quote(&clean);
            (
                "大文件排查 (>100MB Top 30)",
                format!(
                    "find {quoted} -xdev -type f -size +100M -exec ls -lh {{}} + 2>/dev/null | sort -k5 -hr | head -n 30 || true"
                ),
                None,
            )
        }
        "nginx_test" => (
            "Nginx / Caddy 配置校验",
            "if command -v nginx >/dev/null 2>&1; then nginx -t 2>&1; elif command -v caddy >/dev/null 2>&1; then caddy version 2>&1; else echo '未检测到 nginx 或 caddy'; fi".into(),
            None,
        ),
        "ssl_certs" => (
            "本机 SSL 证书有效期巡检",
            "if command -v openssl >/dev/null 2>&1; then found=0; for f in /etc/letsencrypt/live/*/fullchain.pem /etc/nginx/ssl/*.pem /etc/nginx/ssl/*.crt /etc/ssl/certs/local-*.crt; do [ -r \"$f\" ] || continue; found=1; printf '=== %s ===\\n' \"$f\"; openssl x509 -in \"$f\" -noout -subject -dates 2>&1; done; [ \"$found\" = 0 ] && echo '未在默认路径（/etc/letsencrypt/live、/etc/nginx/ssl）找到可读证书'; else echo '服务器未安装 openssl'; fi".into(),
            None,
        ),
        "firewall_status" => (
            "防火墙规则状态",
            "if command -v ufw >/dev/null 2>&1; then ufw status verbose 2>&1; elif command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --list-all 2>&1; elif command -v nft >/dev/null 2>&1; then nft list ruleset 2>&1 | head -n 80; else iptables -S 2>&1 | head -n 80; fi".into(),
            None,
        ),
        "recent_modified" => {
            let clean = crate::ssh::sftp_ops::normalize_remote_path(path.unwrap_or("/etc"))?;
            let quoted = shell_single_quote(&clean);
            (
                "近 7 天修改的文件 (Top 40)",
                format!(
                    "find {quoted} -maxdepth 3 -type f -mtime -7 -printf '%TY-%Tm-%Td %TH:%TM  %s  %p\\n' 2>/dev/null | sort -r | head -n 40 || find {quoted} -maxdepth 3 -type f -mtime -7 -exec ls -lt {{}} + 2>/dev/null | head -n 40"
                ),
                None,
            )
        }
        "security_audit" => (
            "安全异常与防攻击深度巡检",
            "echo '=== 1. 当前在线登录会话 (who) ==='; \
             (who 2>/dev/null | grep . || echo '(当前无活跃交互登录会话)'); \
             echo ''; echo '=== 2. 近期失败 SSH 登录来源 Top 12 ==='; \
             ssh_fail=$((journalctl -u ssh -u sshd --since '24 hours ago' --no-pager 2>/dev/null || tail -n 3000 /var/log/auth.log /var/log/secure 2>/dev/null) | grep -E 'Failed password|Invalid user|authentication failure' | grep -oE '([0-9]{1,3}\\.){3}[0-9]{1,3}' | sort | uniq -c | sort -rn | head -n 12 || true); \
             if [ -n \"$ssh_fail\" ]; then printf '%s\\n' \"$ssh_fail\"; else echo '(近 24 小时无 SSH 认证失败记录或无日志读取权限)'; fi; \
             echo ''; echo '=== 3. 当前 TCP 并发连接来源 Top 12 ==='; \
             tcp_top=$(ss -Htan state established 2>/dev/null | awk '{ip=$4; sub(/^\\[/,\"\",ip); sub(/\\]:[0-9]+$/,\"\",ip); sub(/:[0-9]+$/,\"\",ip); sub(/^::ffff:/,\"\",ip); if(ip!=\"\" && ip!=\"127.0.0.1\" && ip!=\"::1\") c[ip]++} END{for(k in c) printf \"%6d  %s\\n\", c[k], k}' | sort -rn | head -n 12 || true); \
             if [ -n \"$tcp_top\" ]; then printf '%s\\n' \"$tcp_top\"; else echo '(当前无外部 ESTABLISHED 连接)'; fi; \
             echo ''; echo '=== 4. 对外监听端口 (0.0.0.0 / :: / 非回环网卡，已排除 127.0.0.1 / ::1) ==='; \
             pub_ports=$(((ss -Htulpn 2>/dev/null || ss -tulpn 2>/dev/null) | awk '$1 ~ /^(tcp|udp)/ && $5 !~ /^(\\[?::1(%[^]:]*)?\\]?:|\\[?(::ffff:)?127\\.[0-9]+\\.[0-9]+\\.[0-9]+(%[^]:]*)?\\]?:)/ {print}' | head -n 40) || true); \
             if [ -n \"$pub_ports\" ]; then printf '%s\\n' \"$pub_ports\"; else echo '(未检测到对外或非回环监听端口)'; fi; \
             echo ''; echo '=== 5. 防火墙与 Fail2Ban ==='; \
             if command -v fail2ban-client >/dev/null 2>&1; then \
               f2b=$(fail2ban-client status 2>&1 || true); \
               printf 'Fail2Ban:\\n%s\\n' \"$f2b\"; \
               jails=$(printf '%s\\n' \"$f2b\" | awk -F'Jail list:' '/Jail list:/ {gsub(/^[ \\t]+|[ \\t]+$/,\"\",$2); gsub(/,/,\"\\n\",$2); print $2}'); \
               printf '%s\\n' \"$jails\" | while IFS= read -r j; do \
                 j=$(printf '%s' \"$j\" | tr -d ' \\t'); \
                 [ -n \"$j\" ] || continue; \
                 printf '  [jail: %s]\\n' \"$j\"; \
                 fail2ban-client status -- \"$j\" 2>&1 | grep -E 'Currently failed|Total failed|Currently banned|Total banned|Banned IP list' | sed 's/^/  /' || true; \
               done; \
             else echo 'Fail2Ban: 未安装或无权限'; fi; \
             echo ''; \
             if command -v ufw >/dev/null 2>&1; then echo 'UFW 防火墙:'; ufw status 2>&1 || true; \
             elif command -v firewall-cmd >/dev/null 2>&1; then \
               fw=$(firewall-cmd --state 2>&1 || true); \
               echo \"firewalld 防火墙: $fw\"; \
               if [ \"$fw\" = 'running' ]; then firewall-cmd --list-ports --list-services 2>&1 | sed 's/^/  /' || true; fi; \
             else echo '系统防火墙: 未检测到 ufw 或 firewalld'; fi; \
             if command -v iptables >/dev/null 2>&1; then \
               if ipt=$(iptables -S INPUT 2>/dev/null); then \
                 echo \"iptables INPUT 规则数: $(printf '%s\\n' \"$ipt\" | grep -c '^-' || true)\"; \
               else echo 'iptables INPUT: 无权限查看'; fi; \
             fi".into(),
            None,
        ),
        "java_ps" => (
            "Java 进程与堆内存配置总览",
            "echo '=== 运行中的 Java 进程 ==='; \
             ps -eo pid=,user=,%cpu=,%mem=,rss=,etime=,args= --sort=-rss 2>/dev/null | awk '$7 ~ /(^|\\/)java$/ {printf \"PID=%-6s USER=%-10s CPU=%5s%% MEM=%5s%% RSS=%6dMB UP=%-12s \", $1, $2, $3, $4, int($5/1024), $6; for(i=7;i<=NF;i++) printf \"%s \", $i; printf \"\\n\"}' | head -n 20 || true; \
             echo ''; echo '=== Java 进程监听端口 ==='; \
             (ss -Htulpn 2>/dev/null || ss -tulpn 2>/dev/null) | grep '\"java\"' | head -n 30 || echo '(未检测到 Java 监听端口)'".into(),
            None,
        ),
        "net_probe" => {
            let (host, port) = validate_net_probe_target(path.unwrap_or(""))?;
            let qh = shell_single_quote(&host);
            (
                "远端网络连通性拨测 (TCP)",
                format!(
                    "echo \"目标: {host}:{port}\"; \
                     if command -v nc >/dev/null 2>&1; then nc -zv -w 4 -- {qh} {port} 2>&1; rc=$?; \
                     elif command -v timeout >/dev/null 2>&1 && command -v bash >/dev/null 2>&1; then timeout 4 bash -c \"exec 3<>/dev/tcp/{host}/{port}\" 2>&1; rc=$?; \
                     elif command -v curl >/dev/null 2>&1; then curl -sS --connect-timeout 4 telnet://{host}:{port} </dev/null >/dev/null 2>&1; rc=$?; \
                     else echo '服务器缺少 nc/bash/curl 检测工具'; exit 1; fi; \
                     if [ \"$rc\" -eq 0 ]; then echo '结果: 连通正常 (TCP handshake OK)'; else echo \"结果: 无法连通 (exit $rc)\"; fi; exit $rc"
                ),
                None,
            )
        }
        "custom" => {
            if !sec.allow_remote_exec || !sec.allow_inline_scripts {
                return Err(MavltBackupError::Security(
                    "自定义运维命令已被安全策略禁用（security.allow_remote_exec / allow_inline_scripts = false）"
                        .into(),
                ));
            }
            let raw = custom_cmd.unwrap_or("").trim();
            if raw.is_empty() {
                return Err(MavltBackupError::Validation("请输入要执行的运维命令".into()));
            }
            if raw.len() > 2048 {
                return Err(MavltBackupError::Validation("自定义命令长度不能超过 2048 字节".into()));
            }
            if raw.bytes().any(|b| b == 0) {
                return Err(MavltBackupError::Security("命令不能包含 NUL 字节".into()));
            }
            audit_dangerous_ops_command_with_options(raw, sec.block_rm_wildcard_or_relative)?;
            let mut script_bytes = raw.as_bytes().to_vec();
            if !script_bytes.ends_with(b"\n") {
                script_bytes.push(b'\n');
            }
            (
                "安全运维命令执行",
                "if command -v bash >/dev/null 2>&1; then exec bash -s; else exec sh -s; fi".into(),
                Some(script_bytes),
            )
        }
        other => {
            return Err(MavltBackupError::Validation(format!(
                "unsupported diagnostic action '{other}'"
            )));
        }
    };

    let res = conn
        .exec_remote(
            &cmd,
            stdin_payload.as_deref(),
            Duration::from_secs(30),
            cancel,
        )
        .await?;

    Ok(DiagnosticResult {
        action: action.to_string(),
        title: title.to_string(),
        exit_code: res.exit_code,
        stdout: redact_exec_output(&res.stdout),
        stderr: redact_exec_output(&res.stderr),
        duration_ms: res.duration_ms,
        executed_at: Utc::now(),
        truncated: res.stdout_truncated || res.stderr_truncated,
    })
}

/// Validates a `host:port` target for remote TCP reachability probing (strict character allowlist, zero shell injection).
pub fn validate_net_probe_target(raw: &str) -> Result<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 260 {
        return Err(MavltBackupError::Validation(
            "请输入目标地址与端口，例如 127.0.0.1:3306 或 redis.internal:6379".into(),
        ));
    }
    let (host_part, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((h, p)) = rest.split_once("]:") else {
            return Err(MavltBackupError::Validation(
                "IPv6 格式需为 [host]:port".into(),
            ));
        };
        (h.trim(), p.trim())
    } else {
        let Some((h, p)) = trimmed.rsplit_once(':') else {
            return Err(MavltBackupError::Validation(
                "请以 主机:端口 格式填写，例如 192.0.2.10:3306".into(),
            ));
        };
        (h.trim(), p.trim())
    };
    if host_part.is_empty()
        || host_part.starts_with('-')
        || !host_part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err(MavltBackupError::Validation(
            "非法的拨测目标主机名或 IP".into(),
        ));
    }
    let port: u16 = port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p >= 1)
        .ok_or_else(|| MavltBackupError::Validation("端口必须为 1–65535 的整数".into()))?;
    Ok((host_part.to_string(), port))
}
