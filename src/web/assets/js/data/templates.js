/**
 * Built-in backup job scenario templates and interactive guided tour steps.
 */
export const TEMPLATE_CATEGORIES = [
  { key: 'all', label: '全部模板' },
  { key: 'windows', label: 'Windows 服务器' },
  { key: 'multi', label: '多租户' },
  { key: 'db', label: '数据库与缓存' },
  { key: 'app', label: '应用与容器' },
  { key: 'ops', label: '运维与系统' },
];

export const TEMPLATES = [
  {
    key: 'win-sqlserver',
    category: 'windows',
    badge: 'Windows',
    icon: 'database',
    os: 'windows',
    name: 'Windows SQL Server 备份 (.bak)',
    desc: '每天抓取最新 SQL Server .bak 备份并校验 SHA-256，保留 14 天',
    sched_mode: 'daily', sched_hour: '3', sched_min: '0',
    source_mode: 'latest', remote_path: 'D:\\SQLBackups', pattern: '*.bak', latest_count: 1,
    keep_days: 14, min_keep_count: 3,
  },
  {
    key: 'win-iis',
    category: 'windows',
    badge: 'Windows',
    icon: 'folder',
    os: 'windows',
    name: 'Windows IIS 站点与配置备份',
    desc: '每天增量拉取 IIS 站点目录与导出归档，自动跳过临时与日志目录',
    sched_mode: 'daily', sched_hour: '4', sched_min: '0',
    source_mode: 'directory', remote_path: 'C:\\inetpub\\backups', pattern: '*.zip',
    exclude_subdirs: ['logs', 'temp'],
    latest_count: 1, latest_per_subdir: 1,
    keep_days: 14, min_keep_count: 2,
  },
  {
    key: 'win-files',
    category: 'windows',
    badge: 'Windows',
    icon: 'archive',
    os: 'windows',
    name: 'Windows 业务数据目录增量同步',
    desc: '整目录拉取 Windows 数据盘业务文件，保留目录层级与修改时间',
    sched_mode: 'daily', sched_hour: '2', sched_min: '30',
    source_mode: 'directory', remote_path: 'D:\\BusinessData\\Backups', pattern: '',
    exclude_subdirs: ['Temp', 'Cache', '$RECYCLE.BIN'],
    latest_count: 1, latest_per_subdir: 0,
    keep_days: 30, min_keep_count: 3,
  },
  {
    key: 'win-mysql',
    category: 'windows',
    badge: 'Windows',
    icon: 'database',
    os: 'windows',
    name: 'Windows MySQL / MariaDB 备份',
    desc: '每天拉取 Windows 上导出的最新 .sql.zip / .sql.gz 备份包',
    sched_mode: 'daily', sched_hour: '3', sched_min: '30',
    source_mode: 'latest', remote_path: 'D:\\Backups\\MySQL', pattern: '*.sql.*', latest_count: 1,
    keep_days: 14, min_keep_count: 2,
  },
  {
    key: 'win-multi-tenant',
    category: 'windows',
    badge: 'Windows',
    icon: 'layers',
    os: 'windows',
    name: 'Windows 多租户分目录备份 (.ps1)',
    desc: '按子目录执行 backup.ps1 导出并各抓取最新 1 份 .zip/.bak 备份',
    sched_mode: 'daily', sched_hour: '2', sched_min: '0',
    source_mode: 'directory', remote_path: 'D:\\Tenants', pattern: '*.zip',
    latest_count: 1, latest_per_subdir: 1, max_age_days: 3,
    keep_days: 14, min_keep_count: 10,
    pre_exec_enabled: true, pre_exec_mode: 'per_subdir_script', pre_exec_trigger: 'manual_only',
    pre_exec_script_name: 'backup.ps1', pre_exec_continue_on_error: true,
  },
  {
    key: 'multi-tenant',
    category: 'multi',
    badge: '多租户',
    icon: 'layers',
    name: '多租户分目录备份',
    desc: '按子目录执行 .sh 导出并各抓最新 1 份 .sql.gz',
    sched_mode: 'custom_cron', raw_cron: '0 1,13 * * *',
    source_mode: 'directory', remote_path: '/var/backups/tenants', pattern: '*.sql.gz',
    latest_count: 1, latest_per_subdir: 1, max_age_days: 3,
    keep_days: 14, min_keep_count: 16,
    pre_exec_enabled: true, pre_exec_mode: 'per_subdir_script', pre_exec_trigger: 'manual_only',
    pre_exec_script_name: '*.sh', pre_exec_continue_on_error: true,
  },
  {
    key: 'multi-tenant-auto',
    category: 'multi',
    badge: '定时导出',
    icon: 'terminal',
    name: '多租户定时导出备份',
    desc: '每次抓取前逐目录运行 backup.sh，单目录失败不中断',
    sched_mode: 'daily', sched_hour: '2', sched_min: '0',
    source_mode: 'directory', remote_path: '/var/backups/tenants', pattern: '*.sql.gz',
    latest_count: 1, latest_per_subdir: 1, max_age_days: 2,
    keep_days: 30, min_keep_count: 20,
    pre_exec_enabled: true, pre_exec_mode: 'per_subdir_script', pre_exec_trigger: 'always',
    pre_exec_script_name: 'backup.sh', pre_exec_continue_on_error: true,
  },
  {
    key: 'mysql',
    category: 'db',
    badge: '数据库',
    icon: 'database',
    name: 'MySQL / MariaDB 备份',
    desc: '每天抓取最新 .sql.gz，校验 SHA-256，保留 14 天',
    sched_mode: 'daily', sched_hour: '3', sched_min: '30',
    source_mode: 'latest', remote_path: '/var/backups/mysql', pattern: '*.sql.gz', latest_count: 1,
    keep_days: 14, min_keep_count: 2,
  },
  {
    key: 'postgres',
    category: 'db',
    badge: '数据库',
    icon: 'database',
    name: 'PostgreSQL 备份',
    desc: '每天抓取最新 .dump 文件，保留 14 天',
    sched_mode: 'daily', sched_hour: '3', sched_min: '0',
    source_mode: 'latest', remote_path: '/var/backups/postgres', pattern: '*.dump', latest_count: 1,
    keep_days: 14, min_keep_count: 2,
  },
  {
    key: 'redis',
    category: 'db',
    badge: '缓存',
    icon: 'database',
    name: 'Redis RDB 快照',
    desc: '每 6 小时抓取最新 .rdb 快照，保留 7 天',
    sched_mode: 'interval', sched_interval: '6h',
    source_mode: 'latest', remote_path: '/var/backups/redis', pattern: '*.rdb', latest_count: 1,
    keep_days: 7, min_keep_count: 4,
  },
  {
    key: 'mongodb',
    category: 'db',
    badge: '数据库',
    icon: 'database',
    name: 'MongoDB 归档备份',
    desc: '每天抓取最新 .archive.gz 归档，保留 14 天',
    sched_mode: 'daily', sched_hour: '3', sched_min: '15',
    source_mode: 'latest', remote_path: '/var/backups/mongodb', pattern: '*.archive.gz', latest_count: 1,
    keep_days: 14, min_keep_count: 2,
  },
  {
    key: 'sqlite',
    category: 'db',
    badge: '数据库',
    icon: 'database',
    name: 'SQLite 数据库',
    desc: '每 6 小时抓取导出的 .db 文件，保留 14 天',
    sched_mode: 'interval', sched_interval: '6h',
    source_mode: 'glob', remote_path: '/var/backups/sqlite', pattern: '*.db', latest_count: 1,
    keep_days: 14, min_keep_count: 4,
  },
  {
    key: 'clickhouse',
    category: 'db',
    badge: '数据库',
    icon: 'database',
    name: 'ClickHouse 归档',
    desc: '每周日抓取打包归档，保留 60 天',
    sched_mode: 'weekly', sched_weekday: '0', sched_hour: '2', sched_min: '30',
    source_mode: 'latest', remote_path: '/var/backups/clickhouse', pattern: '*.tar.gz', latest_count: 1,
    keep_days: 60, min_keep_count: 3,
  },
  {
    key: 'site',
    category: 'app',
    badge: '目录',
    icon: 'folder',
    name: '网站与上传目录',
    desc: '整目录增量拉取，未变更文件自动跳过',
    sched_mode: 'daily', sched_hour: '4', sched_min: '0',
    source_mode: 'directory', remote_path: '/var/www/backups', pattern: '', latest_count: 1,
    keep_days: 7, min_keep_count: 2,
  },
  {
    key: 'docker',
    category: 'app',
    badge: '容器',
    icon: 'box',
    name: 'Docker 数据卷',
    desc: '每周日抓取数据卷归档，保留 60 天',
    sched_mode: 'weekly', sched_weekday: '0', sched_hour: '2', sched_min: '0',
    source_mode: 'latest', remote_path: '/srv/docker-backups', pattern: '*.tar.gz', latest_count: 1,
    keep_days: 60, min_keep_count: 3,
  },
  {
    key: 'gitlab',
    category: 'app',
    badge: '代码库',
    icon: 'box',
    name: 'GitLab / Gitea 备份',
    desc: '每天抓取最新仓库备份包，保留 30 天',
    sched_mode: 'daily', sched_hour: '2', sched_min: '30',
    source_mode: 'latest', remote_path: '/var/opt/gitlab/backups', pattern: '*_backup.tar*', latest_count: 1,
    keep_days: 30, min_keep_count: 3,
  },
  {
    key: 'minio',
    category: 'app',
    badge: '附件',
    icon: 'archive',
    name: 'MinIO / 静态资源',
    desc: '每日增量同步导出目录，支持断点续传',
    sched_mode: 'daily', sched_hour: '4', sched_min: '30',
    source_mode: 'directory', remote_path: '/data/minio/backups', pattern: '', latest_count: 1,
    keep_days: 14, min_keep_count: 2,
  },
  {
    key: 'logs',
    category: 'ops',
    badge: '日志',
    icon: 'cloud',
    name: 'Nginx / 应用日志归档',
    desc: '每 6 小时拉取切割后的日志包，保留 30 天',
    sched_mode: 'interval', sched_interval: '6h',
    source_mode: 'glob', remote_path: '/var/log/archives', pattern: '*.tar.gz', latest_count: 1,
    keep_days: 30, min_keep_count: 3,
  },
  {
    key: 'nginx-ssl',
    category: 'ops',
    badge: '配置',
    icon: 'shield',
    name: 'Nginx 与 SSL 证书',
    desc: '每周日抓取反代配置与证书包，保留 90 天',
    sched_mode: 'weekly', sched_weekday: '0', sched_hour: '1', sched_min: '30',
    source_mode: 'latest', remote_path: '/var/backups/nginx', pattern: '*.tar.gz', latest_count: 1,
    keep_days: 90, min_keep_count: 4,
  },
  {
    key: 'k8s-etcd',
    category: 'ops',
    badge: 'K8s',
    icon: 'server',
    name: 'Kubernetes etcd 快照',
    desc: '每天抓取最新 etcd 快照，保留 30 天',
    sched_mode: 'daily', sched_hour: '1', sched_min: '30',
    source_mode: 'latest', remote_path: '/var/backups/etcd', pattern: 'etcd-*.db*', latest_count: 1,
    keep_days: 30, min_keep_count: 5,
  },
  {
    key: 'config',
    category: 'ops',
    badge: '单文件',
    icon: 'lock',
    name: '单文件配置备份',
    desc: '抓取单个归档或配置文件，保留 90 天',
    sched_mode: 'daily', sched_hour: '2', sched_min: '30',
    source_mode: 'single_file', remote_path: '/etc/backup-bundle.tar.gz', pattern: '', latest_count: 1,
    keep_days: 90, min_keep_count: 5,
  },
];

export const TOUR_STEPS = [
  {
    title: '自动定时拉取备份',
    desc: '配置完成后由本机守护进程按计划自动拉取，锁屏或关闭页面不影响执行。',
    art: `
      <div class="art-grid">
        <div class="art-col"><div class="art-blk">官网数据库</div><div class="art-blk amber">每天 03:30</div><div class="art-blk">完整性核对</div></div>
        <div class="art-col"><div class="art-blk">网站目录</div><div class="art-blk amber">每天 04:00</div><div class="art-blk">按日期归档</div></div>
        <div class="art-col"><div class="art-blk">日志压缩包</div><div class="art-blk amber">每 6 小时</div><div class="art-blk">断网续传</div></div>
      </div>`,
  },
  {
    title: '从模板快速创建',
    desc: '在「常用模板」中选择场景，填写服务器连接和本地保存目录即可。',
    art: `
      <div class="art-blk white" style="width:270px">
        <div style="font-size:13px;font-weight:700;margin-bottom:4px">MySQL 备份</div>
        <div class="art-sub">每天 03:30 · 最新 1 份 · 留 14 天</div>
        <div style="text-align:right"><span class="art-mini-cta">使用模板</span></div>
      </div>`,
  },
  {
    title: '按周期自动清理',
    desc: '可设置保留天数与保底份数，仅在抓取成功时清理超期旧文件。',
    art: `
      <div class="art-grid">
        <div class="art-col"><div class="art-blk">今天备份</div><div class="art-blk amber">保底保留</div></div>
        <div class="art-col"><div class="art-blk">7 天前备份</div><div class="art-blk amber">保留期内</div></div>
        <div class="art-col"><div class="art-blk">超期旧备份</div><div class="art-blk dashed">自动释放</div></div>
      </div>`,
  },
  {
    title: '服务器运维与文件管理',
    desc: '在「服务器」和「文件管理」中查看监控、日志、配置文件并在线编辑。',
    art: `
      <div class="art-blk white" style="width:280px">
        <div class="art-sub" style="margin-bottom:5px">抓取周期</div>
        <div style="border:1.5px solid var(--indigo);border-radius:7px;padding:6px 10px;font-size:12px;display:flex;justify-content:space-between">
          <span>每天 03:30</span><span style="color:var(--indigo-text)">▾</span>
        </div>
        <div style="margin-top:6px;border:1px solid var(--line-2);border-radius:7px;padding:6px 10px;font-size:11.5px;background:var(--bg-subtle)">
          <div>每天定时</div>
          <div style="color:var(--indigo-text);font-weight:600;margin-top:3px">每周定时 · 每隔几小时</div>
        </div>
      </div>`,
  },
];

