//! Running Java/JVM application discovery and read-only diagnostics.

use super::*;

const JAVA_APPS_PROBE_SCRIPT: &str = r#"
echo "===MVB_PORTS==="
(ss -Htlnp 2>/dev/null || ss -tlnp 2>/dev/null) | awk '
  /users:\(/ {
    loc=$4
    if ($1 == "tcp" || $1 == "tcp6") loc=$5
    sub(/^.*:/, "", loc)
    if (loc ~ /^[0-9]+$/) {
      s=$0
      while (match(s, /pid=[0-9]+/)) {
        p=substr(s, RSTART+4, RLENGTH-4)
        print p "|" loc
        s=substr(s, RSTART+RLENGTH)
      }
    }
  }
' | sort -u | head -n 200
echo "===MVB_JAVA==="
ps -eo pid=,user=,%cpu=,%mem=,rss=,etime=,args= --sort=-rss 2>/dev/null | awk '
  {
    exe=$7
    if (exe == "java" || exe ~ /\/java$/) {
      cmd=""
      for(i=7;i<=NF;i++) cmd=(cmd==""?$i:cmd" "$i)
      printf "%s|%s|%s|%s|%s|%s|%s\n", $1, $2, $3, $4, $5, $6, cmd
    }
  }
' | head -n 20 | while IFS= read -r row; do
  pid=$(printf '%s' "$row" | cut -d'|' -f1)
  [ -n "$pid" ] || continue
  cwd=$(readlink -f "/proc/$pid/cwd" 2>/dev/null || true)
  unit=$(awk -F/ '/\.service/ {for(i=1;i<=NF;i++) if($i ~ /\.service$/) {sub(/\.service$/,"",$i); print $i; exit}}' "/proc/$pid/cgroup" 2>/dev/null || true)
  printf 'PROC|%s|%s|%s\n' "$cwd" "$unit" "$row"
  if [ -d "/proc/$pid/fd" ]; then
    for fd in /proc/"$pid"/fd/*; do
      [ -e "$fd" ] || continue
      bn="${fd##*/}"
      tgt=$(readlink -f "$fd" 2>/dev/null || true)
      [ -n "$tgt" ] || continue
      case "$tgt" in
        /dev/*|/proc/*|/sys/*|*\(deleted\)|*.jar|*.war|*.class|*.so|*.so.*) continue ;;
      esac
      if [ -f "$tgt" ] && [ -r "$tgt" ]; then
        case "$tgt" in
          *.log|*.out|*/catalina.out|*/nohup.out)
            sz=$(stat -c '%s' "$tgt" 2>/dev/null || stat -f '%z' "$tgt" 2>/dev/null || echo 0)
            printf 'JLOG|%s|%s|%s\n' "$pid" "$tgt" "${sz:-0}"
            ;;
          *)
            if [ "$bn" = "1" ] || [ "$bn" = "2" ]; then
              sz=$(stat -c '%s' "$tgt" 2>/dev/null || stat -f '%z' "$tgt" 2>/dev/null || echo 0)
              printf 'JLOG|%s|%s|%s\n' "$pid" "$tgt" "${sz:-0}"
            fi
            ;;
        esac
      fi
    done
  fi
  jbase=$(printf '%s' "$row" | awk -F'|' '{
    n=split($7, a, /[ \t]+/)
    for(i=1;i<=n;i++) {
      if(a[i]=="-jar" && i<n && a[i+1] ~ /^\//) { d=a[i+1]; sub(/\/[^\/]+$/, "", d); print d }
      if(a[i] ~ /^-Dcatalina\.base=\//) { d=substr(a[i], 17); print d }
      if(a[i] ~ /^-Dlogging\.file\.path=\//) { d=substr(a[i], 21); print d }
    }
  }' | head -n 3)
  printf '%s\n%s\n' "$cwd" "$jbase" | awk 'NF && !seen[$0]++' | while IFS= read -r base; do
    [ -n "$base" ] && [ "$base" != "/" ] || continue
    for ldir in "$base" "$base/logs" "$base/log"; do
      [ -d "$ldir" ] || continue
      if [ "$ldir" = "$base" ]; then md=1; else md=2; fi
      find "$ldir" -maxdepth "$md" -type f \( -name '*.log' -o -name '*.out' \) -readable 2>/dev/null | head -n 6 | while IFS= read -r fp; do
        sz=$(stat -c '%s' "$fp" 2>/dev/null || stat -f '%z' "$fp" 2>/dev/null || echo 0)
        printf 'JLOG|%s|%s|%s\n' "$pid" "$fp" "${sz:-0}"
      done
    done
  done
done
"#;

/// Discovers running Java applications, their listening TCP ports, JVM heap args, systemd unit, and active log files.
pub async fn discover_java_apps(
    conn: &ConnectedSftp,
    cancel: &CancellationToken,
) -> Result<Vec<JavaAppInfo>> {
    let res = conn
        .exec_remote(
            "sh -s",
            Some(JAVA_APPS_PROBE_SCRIPT.as_bytes()),
            Duration::from_secs(15),
            cancel,
        )
        .await?;
    Ok(parse_java_apps(&res.stdout))
}

fn extract_java_app_name(cmd: &str, cwd: &str) -> String {
    let tokens: Vec<&str> = cmd.split_whitespace().collect();
    for tok in &tokens {
        if let Some(v) = tok
            .strip_prefix("--spring.application.name=")
            .or_else(|| tok.strip_prefix("-Dspring.application.name="))
            .or_else(|| tok.strip_prefix("-Dapp.name="))
            .or_else(|| tok.strip_prefix("-Dproject.name="))
        {
            let clean = v.trim_matches(|c| c == '"' || c == '\'');
            if !clean.is_empty() {
                return truncate_str(clean, 48);
            }
        }
    }
    for (i, tok) in tokens.iter().enumerate() {
        if *tok == "-jar" {
            if let Some(jar_path) = tokens.get(i + 1) {
                let base = jar_path.rsplit('/').next().unwrap_or(jar_path);
                if !base.is_empty() {
                    return truncate_str(base, 48);
                }
            }
        }
    }
    for tok in &tokens {
        if let Some(cb) = tok.strip_prefix("-Dcatalina.base=") {
            let base = cb
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or("tomcat");
            return format!("Tomcat ({})", truncate_str(base, 36));
        }
    }
    // Fallback: look for a main class token (skip flags & classpath arguments)
    let mut skip_next = false;
    for tok in tokens.iter().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(
            *tok,
            "-cp" | "-classpath" | "-p" | "--module-path" | "-m" | "--module"
        ) {
            skip_next = true;
            continue;
        }
        if tok.starts_with('-') {
            continue;
        }
        if tok.contains('.') && !tok.starts_with('/') {
            let short = tok.rsplit('.').next().unwrap_or(tok);
            return truncate_str(short, 48);
        }
    }
    let dir_name = cwd.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    if !dir_name.is_empty() {
        format!("java ({})", truncate_str(dir_name, 36))
    } else {
        "Java 应用".into()
    }
}

fn extract_java_heap_args(cmd: &str) -> String {
    let mut parts = Vec::new();
    for tok in cmd.split_whitespace() {
        if tok.starts_with("-Xms")
            || tok.starts_with("-Xmx")
            || tok.starts_with("-Xmn")
            || tok.starts_with("-XX:MaxMetaspaceSize=")
            || tok.starts_with("-XX:+UseG1GC")
            || tok.starts_with("-XX:+UseZGC")
        {
            parts.push(tok);
        }
    }
    parts.join(" ")
}

pub fn parse_java_apps(raw: &str) -> Vec<JavaAppInfo> {
    let mut section = "";
    let mut ports_by_pid: HashMap<u32, Vec<u16>> = HashMap::new();
    let mut logs_by_pid: HashMap<u32, Vec<DiscoveredLogFile>> = HashMap::new();
    let mut apps: Vec<JavaAppInfo> = Vec::new();

    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with("===MVB_") && t.ends_with("===") {
            section = t.trim_start_matches("===MVB_").trim_end_matches("===");
            continue;
        }
        match section {
            "PORTS" => {
                if let Some((pid_s, port_s)) = t.split_once('|') {
                    if let (Ok(pid), Ok(port)) =
                        (pid_s.trim().parse::<u32>(), port_s.trim().parse::<u16>())
                    {
                        let entry = ports_by_pid.entry(pid).or_default();
                        if !entry.contains(&port) {
                            entry.push(port);
                        }
                    }
                }
            }
            "JAVA" => {
                if let Some(rest) = t.strip_prefix("PROC|") {
                    let p: Vec<&str> = rest.splitn(9, '|').collect();
                    if p.len() < 9 {
                        continue;
                    }
                    let Ok(pid) = p[2].trim().parse::<u32>() else {
                        continue;
                    };
                    let cwd = p[0].trim().to_string();
                    let unit_raw = p[1].trim();
                    let systemd_unit = if !unit_raw.is_empty()
                        && unit_raw.chars().all(|c| {
                            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@' | ':')
                        }) {
                        Some(unit_raw.to_string())
                    } else {
                        None
                    };
                    let cmd_raw = p[8].trim();
                    let cmd_safe = redact_exec_output(cmd_raw);
                    let name = extract_java_app_name(&cmd_safe, &cwd);
                    let heap_args = extract_java_heap_args(&cmd_safe);
                    let rss_kb = p[6].trim().parse::<u64>().unwrap_or(0);
                    apps.push(JavaAppInfo {
                        pid,
                        name,
                        user: p[3].trim().to_string(),
                        cpu_pct: p[4].trim().parse::<f64>().unwrap_or(0.0),
                        mem_pct: p[5].trim().parse::<f64>().unwrap_or(0.0),
                        rss_mb: rss_kb / 1024,
                        uptime: p[7].trim().to_string(),
                        heap_args,
                        cwd,
                        ports: Vec::new(),
                        systemd_unit,
                        log_files: Vec::new(),
                        command_brief: truncate_str(&cmd_safe, 200),
                    });
                } else if let Some(rest) = t.strip_prefix("JLOG|") {
                    let p: Vec<&str> = rest.splitn(3, '|').collect();
                    if p.len() == 3 {
                        if let Ok(pid) = p[0].trim().parse::<u32>() {
                            let path = p[1].trim();
                            if path.starts_with('/')
                                && crate::ssh::sftp_ops::guard_sensitive_read_path(path).is_ok()
                            {
                                let entry = logs_by_pid.entry(pid).or_default();
                                if !entry.iter().any(|x| x.path == path) {
                                    entry.push(DiscoveredLogFile {
                                        path: path.to_string(),
                                        label: compact_log_label(path),
                                        size_bytes: p[2].trim().parse::<u64>().unwrap_or(0),
                                    });
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    for app in &mut apps {
        if let Some(mut ports) = ports_by_pid.remove(&app.pid) {
            ports.sort_unstable();
            app.ports = ports;
        }
        if let Some(logs) = logs_by_pid.remove(&app.pid) {
            app.log_files = logs;
        }
    }
    apps
}

/// OS-aware safe read-only JVM diagnostics (`summary`, `top_threads`, `gc`, `vm_flags`).
pub async fn inspect_java_process_for_os(
    conn: &ConnectedSftp,
    os: crate::common::remote_path::RemoteOs,
    pid: u32,
    action: &str,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    if !os.is_windows() {
        return inspect_java_process(conn, pid, action, cancel).await;
    }
    if pid == 0 {
        return Err(MavltBackupError::Validation("无效的 Java 进程 PID".into()));
    }
    let (title, section_ps) = match action {
        "summary" => (
            format!("JVM 综合体检 · PID {pid}"),
            "Write-Output '=== 1. 进程资源与句柄 ==='; \
             \"PID=$($p.Id) 进程=$($p.ProcessName) 内存=$([math]::Round($p.WorkingSet64/1MB,1))MB 线程数=$($p.Threads.Count) 句柄数=$($p.HandleCount) 启动时间=$($p.StartTime)\"; \
             Write-Output ''; Write-Output '=== 2. 监听端口 ==='; \
             $ports = Get-NetTCPConnection -OwningProcess $pidNum -State Listen -ErrorAction SilentlyContinue | ForEach-Object { \"$($_.LocalAddress):$($_.LocalPort)\" }; \
             if ($ports) { $ports -join \"`n\" } else { Write-Output '(无监听端口或无权限查看)' }; \
             Write-Output ''; Write-Output '=== 3. 启动参数 ==='; \
             if ($cim -and $cim.CommandLine) { Write-Output $cim.CommandLine } else { Write-Output '(无权限读取命令行)' }",
        ),
        "top_threads" => (
            format!("JVM 线程 CPU 排行 · PID {pid}"),
            "Write-Output '=== 线程 CPU 占用 Top 20 ==='; \
             $p.Threads | Sort-Object TotalProcessorTime -Descending | Select-Object -First 20 | ForEach-Object { \
               \"TID=$($_.Id) State=$($_.ThreadState) TotalCPU=$([math]::Round($_.TotalProcessorTime.TotalSeconds,2))s\" \
             }",
        ),
        "gc" => (
            format!("JVM GC 与堆统计 · PID {pid}"),
            "if ($jstat) { & $jstat -gcutil $pidNum 2>&1 } elseif ($jcmd) { & $jcmd $pidNum GC.heap_info 2>&1 } else { \
               Write-Output '未在 JDK 目录发现 jstat.exe / jcmd.exe，输出基础内存统计：'; \
               \"WorkingSet=$([math]::Round($p.WorkingSet64/1MB,1))MB PrivateMemory=$([math]::Round($p.PrivateMemorySize64/1MB,1))MB VirtualMemory=$([math]::Round($p.VirtualMemorySize64/1MB,1))MB\" \
             }",
        ),
        "vm_flags" => (
            format!("JVM 启动参数与配置 · PID {pid}"),
            "if ($jcmd) { & $jcmd $pidNum VM.flags 2>&1; Write-Output ''; & $jcmd $pidNum VM.uptime 2>&1 } \
             elseif ($cim -and $cim.CommandLine) { Write-Output $cim.CommandLine } else { Write-Output '(未找到 jcmd.exe 且无权限读取命令行)' }",
        ),
        _ => {
            return Err(MavltBackupError::Validation(format!(
                "不支持的 JVM 诊断动作 '{action}'"
            )));
        }
    };
    let ps = format!(
        "$pidNum = {pid}; \
         $p = Get-Process -Id $pidNum -ErrorAction SilentlyContinue; \
         if (-not $p) {{ Write-Output \"进程 PID=$pidNum 不存在或已退出\"; exit 1 }} \
         if ($p.ProcessName -notmatch '^(java|javaw)$') {{ Write-Output \"安全策略已拦截：PID=$pidNum 不是 Java 进程（$($p.ProcessName)）\"; exit 1 }} \
         $cim = Get-CimInstance Win32_Process -Filter \"ProcessId=$pidNum\" -ErrorAction SilentlyContinue; \
         $jbin = $null; try {{ if ($p.Path) {{ $jbin = Split-Path -Parent $p.Path }} }} catch {{}}; \
         $jcmd = if ($jbin -and (Test-Path -LiteralPath (Join-Path $jbin 'jcmd.exe'))) {{ Join-Path $jbin 'jcmd.exe' }} else {{ $null }}; \
         $jstat = if ($jbin -and (Test-Path -LiteralPath (Join-Path $jbin 'jstat.exe'))) {{ Join-Path $jbin 'jstat.exe' }} else {{ $null }}; \
         {section_ps}"
    );
    let (cmd, stdin) = crate::common::windows_path::build_powershell_invocation(&ps);
    let res = conn
        .exec_remote(&cmd, stdin.as_deref(), Duration::from_secs(20), cancel)
        .await?;
    Ok(DiagnosticResult {
        action: format!("java_{action}"),
        title,
        exit_code: res.exit_code,
        stdout: redact_exec_output(&res.stdout),
        stderr: redact_exec_output(&res.stderr),
        duration_ms: res.duration_ms,
        executed_at: Utc::now(),
        truncated: res.stdout_truncated || res.stderr_truncated,
    })
}

/// Safe read-only JVM diagnostics (`summary`, `top_threads`, `gc`, `vm_flags`) — never triggers STW Full GC or heap dumps.
pub async fn inspect_java_process(
    conn: &ConnectedSftp,
    pid: u32,
    action: &str,
    cancel: &CancellationToken,
) -> Result<DiagnosticResult> {
    if pid == 0 {
        return Err(MavltBackupError::Validation("无效的 Java 进程 PID".into()));
    }
    // Verify target PID is genuinely a Java process and never execute JDK tools from
    // untrusted/non-root or group/world-writable directories discovered via /proc/$PID/exe.
    let jbin_setup = format!(
        "PID={pid}; \
         if [ ! -d \"/proc/$PID\" ]; then echo \"进程 PID=$PID 不存在或已退出\"; exit 1; fi; \
         COMM=$(cat \"/proc/$PID/comm\" 2>/dev/null || true); \
         if [ \"$COMM\" != \"java\" ]; then echo \"安全策略已拦截：PID=$PID 不是 Java 进程（comm=$COMM）\"; exit 1; fi; \
         JEXE=$(readlink -f \"/proc/$PID/exe\" 2>/dev/null || true); \
         JBIN=$(dirname \"$JEXE\" 2>/dev/null || true); \
         SAFE_PATH='/usr/sbin:/usr/bin:/sbin:/bin'; \
         is_trusted_jdk_tool() {{ \
           t=\"$1\"; \
           [ -n \"$t\" ] && [ -f \"$t\" ] && [ -x \"$t\" ] || return 1; \
           d=$(dirname \"$t\"); \
           ok_t=$(find \"$t\" -maxdepth 0 -uid 0 ! -perm -002 ! -perm -020 2>/dev/null || true); \
           ok_d=$(find \"$d\" -maxdepth 0 -uid 0 ! -perm -002 ! -perm -020 2>/dev/null || true); \
           [ -n \"$ok_t\" ] && [ -n \"$ok_d\" ]; \
         }}; \
         find_tool() {{ \
           sys=$(PATH=\"$SAFE_PATH\" command -v \"$1\" 2>/dev/null || true); \
           if [ -n \"$sys\" ] && [ -x \"$sys\" ]; then echo \"$sys\"; \
           elif [ -n \"$JBIN\" ] && is_trusted_jdk_tool \"$JBIN/$1\"; then echo \"$JBIN/$1\"; fi; \
         }}; "
    );
    let (title, body) = match action {
        "summary" => (
            format!("JVM 综合体检 · PID {pid}"),
            "echo '=== 1. 进程资源与文件句柄 ==='; \
             ps -p \"$PID\" -o pid,user,%cpu,%mem,rss,vsz,nlwp,etime,comm 2>&1 || true; \
             fds=$(ls -1 \"/proc/$PID/fd\" 2>/dev/null | wc -l | tr -d ' '); \
             lim=$(awk '/Max open files/ {print $4 \" (hard \" $5 \")\"}' \"/proc/$PID/limits\" 2>/dev/null || true); \
             echo \"已打开文件句柄(FD): ${fds:-?} / 上限: ${lim:-未知}\"; \
             echo \"工作目录(cwd): $(readlink -f /proc/$PID/cwd 2>/dev/null || echo 未知)\"; \
             echo ''; echo '=== 2. 监听端口 ==='; \
             (ss -Htulpn 2>/dev/null || ss -tulpn 2>/dev/null) | grep \"pid=$PID,\" || echo '(无监听端口或无权限查看)'; \
             echo ''; echo '=== 3. JVM 堆与 GC 概况 (jstat -gcutil) ==='; \
             JSTAT=$(find_tool jstat); \
             if [ -n \"$JSTAT\" ]; then \"$JSTAT\" -gcutil \"$PID\" 1 1 2>&1 || true; else echo '(未找到 jstat 工具，可能仅安装了 JRE)'; fi; \
             echo ''; echo '=== 4. Top 8 高 CPU 线程 ==='; \
             ps -L -p \"$PID\" -o tid=,pcpu=,stat=,comm= --sort=-pcpu 2>/dev/null | head -n 8 || true"
        ),
        "top_threads" => (
            format!("高 CPU 线程堆栈与死锁排查 · PID {pid}"),
            "echo '=== Top 6 高 CPU 线程 (TID / 十六进制 nid) ==='; \
             TOPS=$(ps -L -p \"$PID\" -o tid=,pcpu=,stat= --sort=-pcpu 2>/dev/null | head -n 6 || true); \
             printf '%s\\n' \"$TOPS\" | awk '{if($1!=\"\") printf \"  TID=%-7s (nid=0x%x)  CPU=%s%%  STAT=%s\\n\", $1, $1, $2, $3}'; \
             JSTACK=$(find_tool jstack); JCMD=$(find_tool jcmd); \
             DUMP=''; \
             if [ -n \"$JSTACK\" ]; then DUMP=$(\"$JSTACK\" \"$PID\" 2>&1 || true); \
             elif [ -n \"$JCMD\" ]; then DUMP=$(\"$JCMD\" \"$PID\" Thread.print 2>&1 || true); \
             else echo ''; echo '(未找到 jstack / jcmd，无法导出线程堆栈，请确认服务器已安装 JDK)'; exit 0; fi; \
             echo ''; echo '=== 线程状态分布 ==='; \
             printf '%s\\n' \"$DUMP\" | awk '/java\\.lang\\.Thread\\.State:/ {c[$2]++} END {for(k in c) printf \"  %-16s %d\\n\", k, c[k]}' | sort -k2 -rn; \
             echo ''; echo '=== 死锁检测 ==='; \
             DL=$(printf '%s\\n' \"$DUMP\" | awk '/Found one Java-level deadlock/,0' | head -n 40); \
             if [ -n \"$DL\" ]; then printf '%s\\n' \"$DL\"; else echo '未检测到 Java 级死锁'; fi; \
             echo ''; echo '=== Top CPU 线程堆栈详情 ==='; \
             NIDS=$(printf '%s\\n' \"$TOPS\" | awk '{if($1!=\"\") printf \"0x%x \", $1}'); \
             for nid in $NIDS; do \
               echo \"--- nid=$nid ---\"; \
               printf '%s\\n' \"$DUMP\" | awk -v pat=\"nid=$nid \" 'index($0, pat) {p=1; n=0} p {print; n++; if(n>=22 || /^$/) p=0}' | head -n 25; \
             done"
        ),
        "gc" => (
            format!("JVM 堆内存与 GC 实时采样 · PID {pid}"),
            "JSTAT=$(find_tool jstat); JCMD=$(find_tool jcmd); \
             if [ -n \"$JSTAT\" ]; then \
               echo '=== jstat -gcutil (连续 3 秒采样) ==='; \
               \"$JSTAT\" -gcutil \"$PID\" 1000 3 2>&1 || true; \
               echo ''; echo '=== jstat -gccause (最近 GC 原因) ==='; \
               \"$JSTAT\" -gccause \"$PID\" 1 1 2>&1 || true; \
             else echo '(未找到 jstat 工具)'; fi; \
             if [ -n \"$JCMD\" ]; then \
               echo ''; echo '=== jcmd GC.heap_info ==='; \
               \"$JCMD\" \"$PID\" GC.heap_info 2>&1 | head -n 35 || true; \
             fi"
        ),
        "vm_flags" => (
            format!("JVM 启动参数与版本信息 · PID {pid}"),
            "echo '=== Java 进程命令行参数 ==='; \
             tr '\\0' '\\n' < \"/proc/$PID/cmdline\" 2>/dev/null | head -n 120 || true; \
             JCMD=$(find_tool jcmd); \
             if [ -n \"$JCMD\" ]; then \
               echo ''; echo '=== JVM 版本与运行时间 ==='; \
               \"$JCMD\" \"$PID\" VM.version 2>&1 || true; \
               \"$JCMD\" \"$PID\" VM.uptime 2>&1 || true; \
               echo ''; echo '=== 生效 VM Flags ==='; \
               \"$JCMD\" \"$PID\" VM.flags 2>&1 || true; \
             fi"
        ),
        _ => {
            return Err(MavltBackupError::Validation(
                "不支持的 JVM 诊断类型（仅支持 summary / top_threads / gc / vm_flags）".into(),
            ));
        }
    };
    let full_cmd = format!("{jbin_setup}{body}");
    let res = conn
        .exec_remote_with_cap(&full_cmd, None, Duration::from_secs(25), 512 * 1024, cancel)
        .await?;
    Ok(DiagnosticResult {
        action: format!("java_{action}"),
        title,
        exit_code: res.exit_code,
        stdout: redact_exec_output(&res.stdout),
        stderr: redact_exec_output(&res.stderr),
        duration_ms: res.duration_ms,
        executed_at: Utc::now(),
        truncated: res.stdout_truncated || res.stderr_truncated,
    })
}
