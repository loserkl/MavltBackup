//! Systemd unit and Docker container inspection and lifecycle actions.

use super::*;

/// Validates a systemd unit name strictly before passing it to `systemctl`.
pub fn validate_systemd_unit_name(raw: &str) -> Result<String> {
    let unit = raw.trim().trim_end_matches(".service");
    if unit.is_empty()
        || unit.len() > 128
        || unit.starts_with('-')
        || !unit
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':'))
    {
        return Err(MavltBackupError::Validation(
            "非法的 systemd 服务名称".into(),
        ));
    }
    Ok(unit.to_string())
}

/// Lists systemd services (failed + running + exited/inactive common units) read-only.
pub async fn list_systemd_services(
    conn: &ConnectedSftp,
    cancel: &CancellationToken,
) -> Result<Vec<SystemdServiceInfo>> {
    let cmd = "if command -v systemctl >/dev/null 2>&1; then \
        systemctl list-units --type=service --all --no-pager --no-legend 2>/dev/null | \
        awk '{u=$1; sub(/\\.service$/,\"\",u); l=$2; a=$3; s=$4; d=\"\"; for(i=5;i<=NF;i++) d=(d==\"\"?$i:d\" \"$i); if(u!=\"\") printf \"%s|%s|%s|%s|%s\\n\", u, l, a, s, d}' | head -n 160; \
        fi";
    let res = conn
        .exec_remote(cmd, None, Duration::from_secs(15), cancel)
        .await?;
    let mut list = Vec::new();
    for line in res.stdout.lines() {
        let p: Vec<&str> = line.splitn(5, '|').collect();
        if p.len() < 4 {
            continue;
        }
        let name = p[0].trim();
        if name.is_empty() || name.starts_with('●') {
            continue;
        }
        list.push(SystemdServiceInfo {
            name: name.to_string(),
            load_state: p[1].trim().to_string(),
            active_state: p[2].trim().to_string(),
            sub_state: p[3].trim().to_string(),
            description: p.get(4).copied().unwrap_or("").trim().to_string(),
        });
    }
    list.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "failed" => 0,
            "active" => 1,
            "activating" | "reloading" => 2,
            _ => 3,
        };
        rank(&a.active_state)
            .cmp(&rank(&b.active_state))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(list)
}

/// Executes a validated systemd service operation (`status`, `start`, `stop`, `restart`, `reload`).
pub async fn run_systemd_service_action(
    conn: &ConnectedSftp,
    unit: &str,
    action: &str,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    let clean = validate_systemd_unit_name(unit)?;
    let q = shell_single_quote(&format!("{clean}.service"));
    let (title, cmd) = match action {
        "status" => (
            format!("服务状态 · {clean}"),
            format!("systemctl status --no-pager -- {q} 2>&1"),
        ),
        "start" => (
            format!("启动服务 · {clean}"),
            format!("systemctl start -- {q} 2>&1 && systemctl is-active -- {q} 2>&1"),
        ),
        "stop" => {
            if matches!(
                clean.to_ascii_lowercase().as_str(),
                "ssh" | "sshd" | "openssh-server"
            ) {
                return Err(MavltBackupError::Security(format!(
                    "安全策略已拦截：禁止远程停止 SSH 服务 ({clean})，避免失联锁死"
                )));
            }
            (
                format!("停止服务 · {clean}"),
                format!("systemctl stop -- {q} 2>&1 && (systemctl is-active -- {q} 2>&1 || true)"),
            )
        }
        "restart" => (
            format!("重启服务 · {clean}"),
            format!("systemctl restart -- {q} 2>&1 && systemctl is-active -- {q} 2>&1"),
        ),
        "reload" => (
            format!("重载配置 · {clean}"),
            format!("systemctl reload -- {q} 2>&1 && systemctl is-active -- {q} 2>&1"),
        ),
        _ => {
            return Err(MavltBackupError::Validation(
                "unsupported service action (must be status, start, stop, restart, or reload)"
                    .into(),
            ));
        }
    };
    let res = conn
        .exec_remote(&cmd, None, Duration::from_secs(30), cancel)
        .await?;
    Ok(DiagnosticResult {
        action: format!("service_{action}"),
        title,
        exit_code: res.exit_code,
        stdout: redact_exec_output(&res.stdout),
        stderr: redact_exec_output(&res.stderr),
        duration_ms: res.duration_ms,
        executed_at: Utc::now(),
        truncated: res.stdout_truncated || res.stderr_truncated,
    })
}

/// Validates a Docker container name strictly before passing it to any remote command.
pub fn validate_docker_container_name(raw: &str) -> Result<String> {
    let cname = raw.trim();
    if cname.is_empty()
        || cname.len() > 128
        || cname.starts_with('-')
        || !cname
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(MavltBackupError::Validation(
            "invalid Docker container name".into(),
        ));
    }
    Ok(cname.to_string())
}

/// Read-only inspection of a Docker container (status, ports, mounts, networks, restart policy — omits env secret values).
pub async fn inspect_docker_container(
    conn: &ConnectedSftp,
    container: &str,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    let cname = validate_docker_container_name(container)?;
    let q = shell_single_quote(&cname);
    let fmt = r#"容器名称: {{.Name}}
镜像: {{.Config.Image}}
状态: {{.State.Status}} (PID={{.State.Pid}}, RestartCount={{.RestartCount}})
启动时间: {{.State.StartedAt}}
重启策略: {{.HostConfig.RestartPolicy.Name}}
挂载卷:
{{range .Mounts}}  - {{.Type}}: {{.Source}} -> {{.Destination}} ({{if .RW}}rw{{else}}ro{{end}})
{{end}}网络与端口:
{{range $k, $v := .NetworkSettings.Networks}}  - 网络 {{$k}}: {{$v.IPAddress}}
{{end}}{{range $p, $b := .NetworkSettings.Ports}}  - 端口 {{$p}} -> {{if $b}}{{range $b}}{{.HostIp}}:{{.HostPort}} {{end}}{{else}}未映射{{end}}
{{end}}"#;
    let cmd = format!(
        "docker inspect --format {} -- {} 2>&1",
        shell_single_quote(fmt),
        q
    );
    let res = conn
        .exec_remote(&cmd, None, Duration::from_secs(15), cancel)
        .await?;
    Ok(DiagnosticResult {
        action: "docker_inspect".into(),
        title: format!("容器详情 · {cname}"),
        exit_code: res.exit_code,
        stdout: redact_exec_output(&res.stdout),
        stderr: redact_exec_output(&res.stderr),
        duration_ms: res.duration_ms,
        executed_at: Utc::now(),
        truncated: res.stdout_truncated || res.stderr_truncated,
    })
}

/// OS-aware read-only Docker container inspection (Linux POSIX shell / Windows PowerShell).
pub async fn inspect_docker_container_for_os(
    conn: &ConnectedSftp,
    os: crate::common::remote_path::RemoteOs,
    container: &str,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    if !os.is_windows() {
        return inspect_docker_container(conn, container, cancel).await;
    }
    let cname = validate_docker_container_name(container)?;
    let fmt = r#"容器名称: {{.Name}}
镜像: {{.Config.Image}}
状态: {{.State.Status}} (PID={{.State.Pid}}, RestartCount={{.RestartCount}})
启动时间: {{.State.StartedAt}}
重启策略: {{.HostConfig.RestartPolicy.Name}}
挂载卷:
{{range .Mounts}}  - {{.Type}}: {{.Source}} -> {{.Destination}} ({{if .RW}}rw{{else}}ro{{end}})
{{end}}网络与端口:
{{range $k, $v := .NetworkSettings.Networks}}  - 网络 {{$k}}: {{$v.IPAddress}}
{{end}}{{range $p, $b := .NetworkSettings.Ports}}  - 端口 {{$p}} -> {{if $b}}{{range $b}}{{.HostIp}}:{{.HostPort}} {{end}}{{else}}未映射{{end}}
{{end}}"#;
    let ps = format!(
        "$fmt = {}; & docker inspect --format $fmt -- {} 2>&1; exit $LASTEXITCODE",
        crate::common::windows_path::powershell_single_quote(fmt),
        crate::common::windows_path::powershell_single_quote(&cname)
    );
    let (cmd, stdin) = crate::common::windows_path::build_powershell_invocation(&ps);
    let res = conn
        .exec_remote(&cmd, stdin.as_deref(), Duration::from_secs(15), cancel)
        .await?;
    Ok(DiagnosticResult {
        action: "docker_inspect".into(),
        title: format!("容器详情 · {cname}"),
        exit_code: res.exit_code,
        stdout: redact_exec_output(&res.stdout),
        stderr: redact_exec_output(&res.stderr),
        duration_ms: res.duration_ms,
        executed_at: Utc::now(),
        truncated: res.stdout_truncated || res.stderr_truncated,
    })
}

/// OS-aware Docker container lifecycle control (`start`, `stop`, `restart`).
pub async fn run_docker_lifecycle_action_for_os(
    conn: &ConnectedSftp,
    os: crate::common::remote_path::RemoteOs,
    container: &str,
    action: &str,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    if !os.is_windows() {
        return run_docker_lifecycle_action(conn, container, action, cancel).await;
    }
    let cname = validate_docker_container_name(container)?;
    let (verb, label) = match action {
        "start" => ("start", "启动容器"),
        "stop" => ("stop", "停止容器"),
        "restart" => ("restart", "重启容器"),
        _ => {
            return Err(MavltBackupError::Validation(
                "action must be start, stop, or restart".into(),
            ));
        }
    };
    let ps = format!(
        "& docker {verb} -- {} 2>&1; exit $LASTEXITCODE",
        crate::common::windows_path::powershell_single_quote(&cname)
    );
    let (cmd, stdin) = crate::common::windows_path::build_powershell_invocation(&ps);
    let res = conn
        .exec_remote(&cmd, stdin.as_deref(), Duration::from_secs(45), cancel)
        .await?;
    Ok(DiagnosticResult {
        action: format!("docker_{verb}"),
        title: format!("{label} · {cname}"),
        exit_code: res.exit_code,
        stdout: redact_exec_output(&res.stdout),
        stderr: redact_exec_output(&res.stderr),
        duration_ms: res.duration_ms,
        executed_at: Utc::now(),
        truncated: res.stdout_truncated || res.stderr_truncated,
    })
}

/// Runs a lifecycle command (`start`, `stop`, `restart`) on a Docker container (caller MUST enforce `OpsAction::RemoteExec` and step-up auth).
pub async fn run_docker_lifecycle_action(
    conn: &ConnectedSftp,
    container: &str,
    action: &str,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    let cname = validate_docker_container_name(container)?;
    let (verb, label) = match action {
        "start" => ("start", "启动容器"),
        "stop" => ("stop", "停止容器"),
        "restart" => ("restart", "重启容器"),
        _ => {
            return Err(MavltBackupError::Validation(
                "action must be start, stop, or restart".into(),
            ));
        }
    };
    let q = shell_single_quote(&cname);
    let cmd = format!("docker {verb} -- {q} 2>&1");
    let res = conn
        .exec_remote(&cmd, None, Duration::from_secs(45), cancel)
        .await?;
    Ok(DiagnosticResult {
        action: format!("docker_{verb}"),
        title: format!("{label} · {cname}"),
        exit_code: res.exit_code,
        stdout: redact_exec_output(&res.stdout),
        stderr: redact_exec_output(&res.stderr),
        duration_ms: res.duration_ms,
        executed_at: Utc::now(),
        truncated: res.stdout_truncated || res.stderr_truncated,
    })
}
