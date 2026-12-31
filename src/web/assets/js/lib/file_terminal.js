/**
 * Pure, zero-DOM command engine for the Remote SFTP & Server Ops File Terminal:
 * - Shell-style tokenizer, chained commands (`&&`, `;`), built-in pipelines (`| grep/head/tail/wc/sort`)
 * - Current-directory glob wildcard expansion (`*`, `?`)
 * - Full multi-level context-aware Tab completion (commands, flags, octal modes, pipes, relative/absolute dirs)
 * - Fish-style inline ghost autosuggestions from history & current entries
 * - Structured command-help catalog covering SFTP file ops, Linux server diagnostics, and audited Shell
 */

export const FILE_TERMINAL_CATEGORIES = [
  { key: 'all', label: '全部命令', desc: '按分类浏览全部终端内置命令' },
  { key: 'recipes', label: '实战组合', desc: '常见排查与部署场景的多步命令模板，点一下直接填入或执行' },
  { key: 'nav', label: '浏览导航', desc: '目录切换、列表排序、目录树与收藏（纯 SFTP 只读）' },
  { key: 'inspect', label: '查看检索', desc: '读文件、看日志尾部、搜文件名/内容、查大文件与历史备份' },
  { key: 'write', label: '文件编辑', desc: '新建、在线编辑（含 Diff 对比与备份）、复制、移动与改权限' },
  { key: 'transfer', label: '打包传输', desc: '服务端压缩/安全解压、流式上传下载与审计脚本执行' },
  { key: 'server', label: '服务器运维', desc: '磁盘、内存、Java/进程、端口拨测、Docker、服务、证书与安全巡检' },
  { key: 'safety', label: '删除与终端', desc: '防误删清理、主机权限诊断、命令历史、清屏与视图切换' },
  { key: 'shell', label: '远程 Shell', desc: '在当前目录直接执行受高危审计与脱敏保护的 Linux 命令' },
];

export const FILE_TERMINAL_CHEATSHEET = {
  syntax: [
    { token: 'cmd1 && cmd2', desc: '前一条成功后再执行下一条（如 cd /var/log && ls -lt）' },
    { token: 'cmd1 ; cmd2', desc: '顺序依次执行多条命令' },
    { token: '| grep -i 词', desc: '按关键词过滤输出（-i 忽略大小写，-v 反向排除，-c 计数）' },
    { token: '| head / tail / wc / sort', desc: '截取前/后 N 行、统计行数（wc -l）、排序（sort -r）' },
    { token: '*.log / app?.conf', desc: '当前目录通配符批量匹配（ls / cp / mv / chmod / tar / download / rm）' },
  ],
  shortcuts: [
    { key: 'Tab', desc: '多级路径、命令、参数、权限与管道补全' },
    { key: '→', desc: '行尾采纳灰色智能历史建议' },
    { key: '↑ / ↓', desc: '翻阅历史命令或切换补全候选项' },
    { key: 'Ctrl+R', desc: '实时反向搜索历史命令' },
    { key: '⌘F / Ctrl+F', desc: '在终端输出中搜索高亮' },
    { key: 'Ctrl+L', desc: '快速清屏' },
    { key: 'Ctrl+U / Ctrl+W', desc: '清空光标前整行 / 删除前一个词' },
    { key: 'F1', desc: '打开/收起命令帮助手册' },
  ],
};

export const FILE_TERMINAL_RECIPES = [
  {
    id: 'disk-full',
    title: '磁盘爆满快速定位',
    desc: '先看分区与 Inode，再查当前目录占用排行与全盘 >100MB 大文件。',
    tags: ['磁盘', '空间', '爆满', '大文件', 'disk', 'inode', 'df', 'du'],
    steps: [
      { label: '1. 分区空间总览', cmd: 'df -h', runnable: true },
      { label: '2. Inode 耗尽检查', cmd: 'df -ih', runnable: true },
      { label: '3. 当前目录占用 Top 25', cmd: 'du --top', runnable: true },
      { label: '4. 查找 >100MB 大文件', cmd: 'bigfiles .', runnable: true },
    ],
  },
  {
    id: 'java-deploy',
    title: 'Java / SpringBoot 部署排障',
    desc: '上传 JAR 后快速检查 Java 进程、内存、监听端口与异常日志。',
    tags: ['java', 'jar', 'springboot', 'jvm', '端口', '异常', '日志', 'jps'],
    steps: [
      { label: '1. 查看 Java 进程与端口', cmd: 'jps', runnable: true },
      { label: '2. 内存与高占用排行', cmd: 'free -h', runnable: true },
      { label: '3. 筛选报错堆栈日志', cmd: 'tail -n 200 {{file}} | grep -i exception', runnable: false },
      { label: '4. 校验文件 SHA-256', cmd: 'sha256 {{file}}', runnable: false },
    ],
  },
  {
    id: 'nginx-config',
    title: '修改配置并安全校验回滚',
    desc: '改配置前先看历史备份，修改后立即语法检查并确认服务健康。',
    tags: ['nginx', '配置', '回滚', '备份', '校验', 'reload', 'edit'],
    steps: [
      { label: '1. 查看历史自动备份', cmd: 'backups {{file}}', runnable: false },
      { label: '2. 在线编辑（带 Diff）', cmd: 'edit {{file}}', runnable: false },
      { label: '3. Nginx 语法检查', cmd: 'nginx -t', runnable: true },
      { label: '4. 查看 Nginx 服务状态', cmd: 'systemctl status nginx', runnable: true },
    ],
  },
  {
    id: 'docker-debug',
    title: 'Docker 容器状态与错误日志',
    desc: '查看全部容器运行状态与端口映射，并过滤指定容器错误日志。',
    tags: ['docker', '容器', '日志', 'container'],
    steps: [
      { label: '1. 查看全部容器状态', cmd: 'docker ps', runnable: true },
      { label: '2. 查看容器近期日志', cmd: 'docker logs -n 120 <容器名>', runnable: false },
      { label: '3. 筛选容器错误行', cmd: 'docker logs -n 300 <容器名> | grep -i error', runnable: false },
    ],
  },
  {
    id: 'network-port',
    title: '端口占用与服务连通性排查',
    desc: '排查端口被谁占用、连接数是否暴涨、数据库/中间件 TCP 是否连通。',
    tags: ['端口', '网络', '连通', '防火墙', 'ss', 'nc', 'ip', 'tcp'],
    steps: [
      { label: '1. 本机监听端口列表', cmd: 'ss -tulpn', runnable: true },
      { label: '2. TCP 连接状态统计', cmd: 'ss -s', runnable: true },
      { label: '3. 拨测目标 TCP 端口', cmd: 'nc 127.0.0.1:3306', runnable: false },
      { label: '4. 查看网卡与路由', cmd: 'ip a', runnable: true },
    ],
  },
  {
    id: 'security-audit',
    title: '服务器安全异常与变更回溯',
    desc: '一键检查 SSH 爆破来源、异常外部连接、防火墙规则、登录记录与近期变更文件。',
    tags: ['安全', '攻击', '爆破', '防火墙', '登录', '变更', 'audit', 'last', 'ufw'],
    steps: [
      { label: '1. 安全深度巡检', cmd: 'audit', runnable: true },
      { label: '2. 近期 SSH 登录记录', cmd: 'last', runnable: true },
      { label: '3. 防火墙规则状态', cmd: 'ufw status', runnable: true },
      { label: '4. 近 7 天 /etc 变更文件', cmd: 'recent /etc', runnable: true },
    ],
  },
  {
    id: 'service-health',
    title: '基础服务与 SSL 证书巡检',
    desc: '批量巡检 MySQL/Redis/Nginx 等核心服务、异常服务、证书到期时间与系统日志。',
    tags: ['服务', '巡检', '证书', 'ssl', 'https', '到期', 'systemd', 'services'],
    steps: [
      { label: '1. 核心基础服务巡检', cmd: 'services', runnable: true },
      { label: '2. 异常 systemd 服务', cmd: 'systemctl --failed', runnable: true },
      { label: '3. SSL 证书有效期', cmd: 'ssl', runnable: true },
      { label: '4. 定时任务清单', cmd: 'crontab -l', runnable: true },
    ],
  },
  {
    id: 'file-batch',
    title: '批量文件整理、赋权与打包下载',
    desc: '善用通配符 * 与管道，一次完成筛选、赋权、服务端打包与流式下载。',
    tags: ['批量', '打包', '压缩', '下载', '上传', '权限', 'chmod', 'tar', '通配符'],
    steps: [
      { label: '1. 按体积从大到小列出', cmd: 'ls -lS', runnable: true },
      { label: '2. 批量给脚本加执行权限', cmd: 'chmod 0755 *.sh', runnable: false },
      { label: '3. 服务端打包全部日志', cmd: 'tar logs.tar.gz *.log', runnable: false },
      { label: '4. 流式打包下载到本地', cmd: 'download *.log', runnable: false },
    ],
  },
  {
    id: 'log-hunt',
    title: '大日志检索与实时追踪',
    desc: '无需下载几百 MB 日志，直接尾部过滤、全文搜索关键词或开启实时追踪。',
    tags: ['日志', '搜索', '检索', '追踪', 'grep', 'find', 'tail', 'error'],
    steps: [
      { label: '1. 当前目录全文检索 ERROR', cmd: 'grep ERROR', runnable: false },
      { label: '2. 统计日志报错行数', cmd: 'tail -n 500 {{file}} | grep -i error | wc -l', runnable: false },
      { label: '3. 开启实时追踪窗口', cmd: 'tail -f {{file}}', runnable: false },
      { label: '4. 查找所有 .log 文件', cmd: 'find .log', runnable: true },
    ],
  },
  {
    id: 'audited-shell',
    title: '远程 Shell 进阶只读统计',
    desc: '开启「远程 Shell」后，使用 ! 前缀可在当前目录直接运行受审计的 Linux 命令。',
    tags: ['shell', 'bash', 'git', 'awk', '排序', '统计', '!'],
    steps: [
      { label: '1. 当前子项体积排行', cmd: '! du -sh * 2>/dev/null | sort -hr | head -n 15', runnable: false },
      { label: '2. 最大 20 个文件', cmd: '! ls -lhS | head -n 20', runnable: false },
      { label: '3. 查看 Git 状态', cmd: '! git status -s', runnable: false },
      { label: '4. 查看压缩包目录结构', cmd: '! tar -tzf {{file}} | head -n 30', runnable: false },
    ],
  },
];

export const FILE_TERMINAL_COMMANDS = [
  // ---- 浏览导航 ----
  {
    name: 'ls',
    aliases: ['ll', 'la', 'dir'],
    category: 'nav',
    syntax: 'ls [-a] [-l] [-t] [-S] [-r] [-C] [路径或通配符]',
    summary: '列出当前或指定目录的文件与文件夹（支持排序与通配符）',
    details: '通过 SFTP 安全读取目录清单。支持 `-a` 显示隐藏文件、`-t` 按最新修改时间排序、`-S` 按体积从大到小排序、`-r` 倒序、`-C` 紧凑多列，并支持 `ls *.log` 通配符与 `| grep` 管道过滤。',
    permission: 'sftp_read',
    template: 'ls -la',
    quickRun: 'ls -la',
    flags: [
      { flag: '-la', desc: '详细列表，包含 . 开头的隐藏文件' },
      { flag: '-lt', desc: '按修改时间最新优先排序' },
      { flag: '-lS', desc: '按文件体积从大到小排序' },
      { flag: '-ltr', desc: '按时间升序（最新文件排最底部）' },
      { flag: '-a', desc: '显示隐藏文件与目录' },
      { flag: '-C', desc: '紧凑多列平铺显示' },
    ],
    keywords: ['列表', '查看目录', '文件列表', '隐藏文件', '排序', 'list', 'll', 'la'],
    examples: [
      { cmd: 'ls -la', desc: '详细列出含隐藏文件', runnable: true },
      { cmd: 'ls -lt', desc: '按最新修改时间排序', runnable: true },
      { cmd: 'ls -lS', desc: '按文件体积从大到小排序', runnable: true },
      { cmd: 'ls *.log', desc: '通配符列出当前目录全部 .log 文件' },
      { cmd: 'ls -la | grep conf', desc: '管道筛选名称含 conf 的条目', runnable: true },
    ],
  },
  {
    name: 'cd',
    aliases: [],
    category: 'nav',
    syntax: 'cd [路径 | .. | ~ | -]',
    summary: '切换当前工作目录（支持 Tab 多级补全与 && 连写）',
    details: '支持绝对路径、相对路径、`..` 返回上一级、`~` 返回默认目录、`cd -` 切回上一个目录，并支持 `cd /var/log && ls -lt` 连写。输入部分路径后按 Tab 可实时拉取远端多级子目录补全。',
    permission: 'sftp_read',
    template: 'cd ',
    pathMode: 'dir',
    flags: [
      { flag: '..', desc: '返回上一级父目录' },
      { flag: '~', desc: '返回当前服务器默认目录' },
      { flag: '-', desc: '切回切换前所在的目录' },
    ],
    keywords: ['进入目录', '切换路径', '上一级', '目录', 'chdir'],
    examples: [
      { cmd: 'cd ..', desc: '返回上一级目录', runnable: true },
      { cmd: 'cd -', desc: '切回刚才所在的目录', runnable: true },
      { cmd: 'cd ~', desc: '返回服务器默认目录', runnable: true },
      { cmd: 'cd /var/log && ls -lt', desc: '进入 /var/log 并按最新时间列出' },
    ],
  },
  {
    name: 'pwd',
    aliases: [],
    category: 'nav',
    syntax: 'pwd',
    summary: '显示当前所在远端目录的完整绝对路径',
    details: '输出当前工作目录绝对路径，点击输出结果可直接复制到剪贴板。',
    permission: 'sftp_read',
    template: 'pwd',
    quickRun: 'pwd',
    keywords: ['当前路径', '工作目录', 'path'],
    examples: [
      { cmd: 'pwd', desc: '打印当前远端目录完整路径', runnable: true },
    ],
  },
  {
    name: 'tree',
    aliases: [],
    category: 'nav',
    syntax: 'tree [目录路径]',
    summary: '以树状层级展示当前或指定目录结构（最多展开 2 层）',
    details: '通过 SFTP 展开目录树，点击任意目录名可直接 `cd` 进入，点击文件名可直接打开在线编辑器。',
    permission: 'sftp_read',
    template: 'tree',
    quickRun: 'tree',
    pathMode: 'dir',
    keywords: ['目录树', '层级', '结构', '子目录'],
    examples: [
      { cmd: 'tree', desc: '查看当前目录树结构', runnable: true },
      { cmd: 'tree {{dir}}', desc: '查看指定子目录结构' },
    ],
  },
  {
    name: 'pin',
    aliases: ['unpin'],
    category: 'nav',
    syntax: 'pin [路径]  /  unpin [路径]',
    summary: '固定或取消固定常用目录到左侧「我的收藏」',
    details: '省略路径时收藏/取消收藏当前所在目录，适合把高频部署或日志目录固定到侧栏一键直达。',
    permission: 'local',
    template: 'pin',
    quickRun: 'pin',
    pathMode: 'dir',
    keywords: ['收藏', '固定', '书签', '快速访问', 'bookmark'],
    examples: [
      { cmd: 'pin', desc: '收藏/取消收藏当前目录', runnable: true },
      { cmd: 'pin /var/log/nginx', desc: '收藏指定目录到侧栏' },
    ],
  },
  {
    name: 'refresh',
    aliases: ['reload'],
    category: 'nav',
    syntax: 'refresh',
    summary: '重新从服务器刷新当前目录清单并清空路径补全缓存',
    details: '当远端文件被其他进程更新、或刚在外部部署新文件时，执行 `refresh` 立即同步最新文件列表与 Tab 补全缓存。',
    permission: 'sftp_read',
    template: 'refresh',
    quickRun: 'refresh',
    keywords: ['刷新', '同步', '重载', '缓存', 'sync'],
    examples: [
      { cmd: 'refresh', desc: '刷新当前目录文件列表', runnable: true },
    ],
  },

  // ---- 查看检索 ----
  {
    name: 'cat',
    aliases: ['type', 'less', 'more'],
    category: 'inspect',
    syntax: 'cat <文件路径> [| grep / head / tail / wc]',
    summary: '在终端输出远端文本文件内容（支持管道筛选与计数）',
    details: '纯 SFTP 安全读取（单文件上限 2 MB，终端内展示前 500 行），自动拦截 `/etc/shadow` 等敏感凭据文件。超过 2 MB 的大日志请改用 `tail`。',
    permission: 'sftp_read',
    template: 'cat ',
    needsTarget: 'file',
    pathMode: 'file',
    keywords: ['查看文件', '读取', '文本', '内容', 'read', 'view'],
    examples: [
      { cmd: 'cat {{file}}', desc: '在终端查看文件内容' },
      { cmd: 'cat {{file}} | grep -i error', desc: '读取并忽略大小写过滤 error 行' },
      { cmd: 'cat {{file}} | grep -v "^#" | head -n 40', desc: '过滤注释行并看前 40 行' },
      { cmd: 'cat {{file}} | wc -l', desc: '统计文件总行数' },
    ],
  },
  {
    name: 'head',
    aliases: [],
    category: 'inspect',
    syntax: 'head [-n 行数] <文件路径>',
    summary: '查看文本文件开头前 N 行（默认 20 行）',
    details: '快速预览配置文件或日志开头，支持 1–500 行；也可作为管道末端（如 `ls -lS | head -n 10`）使用。',
    permission: 'sftp_read',
    template: 'head -n 30 ',
    needsTarget: 'file',
    pathMode: 'file',
    flags: [
      { flag: '-n 20', desc: '查看前 20 行（默认）' },
      { flag: '-n 50', desc: '查看前 50 行' },
      { flag: '-n 100', desc: '查看前 100 行' },
    ],
    keywords: ['开头', '前几行', '预览', 'preview'],
    examples: [
      { cmd: 'head {{file}}', desc: '查看文件前 20 行' },
      { cmd: 'head -n 50 {{file}}', desc: '查看文件前 50 行' },
    ],
  },
  {
    name: 'tail',
    aliases: [],
    category: 'inspect',
    syntax: 'tail [-n 行数] [-f] <文件路径> [| grep 关键词]',
    summary: '查看大文件/日志末尾 N 行（-f 开启实时追踪，支持 | grep）',
    details: '在服务端直接读取文件尾部 10–1000 行，无需下载全文件；加 `-f` 会弹出实时追踪窗口（每 3 秒自动刷新）；可组合 `| grep` 过滤异常行。',
    permission: 'diagnostics',
    template: 'tail -n 100 ',
    needsTarget: 'file',
    pathMode: 'file',
    flags: [
      { flag: '-n 100', desc: '查看末尾 100 行' },
      { flag: '-n 200', desc: '查看末尾 200 行' },
      { flag: '-n 500', desc: '查看末尾 500 行' },
      { flag: '-f', desc: '打开实时追踪窗口（每 3 秒刷新）' },
    ],
    keywords: ['日志', '末尾', '追踪', '实时日志', 'log', 'follow'],
    examples: [
      { cmd: 'tail -n 100 {{file}}', desc: '查看文件最后 100 行' },
      { cmd: 'tail -n 200 {{file}} | grep -i error', desc: '查看尾部 200 行并筛选 error' },
      { cmd: 'tail -f {{file}}', desc: '打开实时日志追踪窗口' },
    ],
  },
  {
    name: 'stat',
    aliases: [],
    category: 'inspect',
    syntax: 'stat [-e] <路径>',
    summary: '查看文件或目录的权限、大小、所有者、修改时间与软链接目标',
    details: '默认纯 SFTP 读取元数据；附加 `-e` 参数（需诊断权限）额外在远端计算文件 SHA-256 或目录总占用（du -sh）。',
    permission: 'sftp_read',
    template: 'stat ',
    needsTarget: 'any',
    flags: [
      { flag: '-e', desc: '附加计算文件 SHA-256 或目录磁盘总占用' },
    ],
    keywords: ['属性', '详情', '权限', '元数据', 'inode', '软链接'],
    examples: [
      { cmd: 'stat {{target}}', desc: '查看基本文件/目录元数据' },
      { cmd: 'stat -e {{target}}', desc: '查看元数据并计算 SHA-256 / 目录大小' },
    ],
  },
  {
    name: 'du',
    aliases: [],
    category: 'inspect',
    syntax: 'du [-sh | --top] [目录路径]',
    summary: '统计目录总空间占用，或按子目录体积排行 Top 25',
    details: '直接运行 `du .` 统计当前目录总大小；使用 `du --top [目录]` 运行 `du -h -d 1 | sort -hr | head -n 25`，快速找出最占空间的子目录。',
    permission: 'diagnostics',
    template: 'du --top',
    quickRun: 'du --top',
    pathMode: 'dir',
    flags: [
      { flag: '-sh', desc: '仅汇总统计目标目录总占用' },
      { flag: '--top', desc: '展开一级子目录空间占用排行 Top 25' },
    ],
    keywords: ['空间', '占用', '磁盘', '大小', '容量', 'size', '排行'],
    examples: [
      { cmd: 'du --top', desc: '查看当前目录各子目录空间占用 Top 25', runnable: true },
      { cmd: 'du .', desc: '统计当前目录总占用空间', runnable: true },
      { cmd: 'du --top /var', desc: '排查 /var 下哪个子目录最占空间', runnable: true },
    ],
  },
  {
    name: 'bigfiles',
    aliases: ['large'],
    category: 'inspect',
    syntax: 'bigfiles [起始目录]',
    summary: '排查当前或指定目录下超过 100 MB 的大文件 Top 30',
    details: '只读诊断命令，在同文件系统内查找所有大于 100 MB 的文件并按体积从大到小排列，清理磁盘爆满必备（省略目录默认检查当前目录）。',
    permission: 'diagnostics',
    template: 'bigfiles .',
    quickRun: 'bigfiles .',
    pathMode: 'dir',
    keywords: ['大文件', '磁盘满', '清理', '100mb', '空间占用', 'large', 'find'],
    examples: [
      { cmd: 'bigfiles .', desc: '查找当前目录下 >100MB 的大文件', runnable: true },
      { cmd: 'bigfiles /', desc: '扫描全盘 >100MB 的大文件 Top 30', runnable: true },
      { cmd: 'bigfiles /var/log', desc: '排查 /var/log 下的超大日志文件', runnable: true },
    ],
  },
  {
    name: 'recent',
    aliases: ['changed'],
    category: 'inspect',
    syntax: 'recent [起始目录]',
    summary: '查看当前或指定目录下近 7 天修改过的文件 Top 40',
    details: '只读诊断命令，递归 3 层按修改时间倒序列出近 7 天发生变更的文件，适合线上变更回溯与排查配置误改（省略目录默认查当前目录）。',
    permission: 'diagnostics',
    template: 'recent .',
    quickRun: 'recent .',
    pathMode: 'dir',
    keywords: ['最近修改', '变更', '7天', '回溯', '审计', 'mtime', 'changed'],
    examples: [
      { cmd: 'recent .', desc: '查看当前目录近 7 天修改过的文件', runnable: true },
      { cmd: 'recent /etc', desc: '回溯 /etc 近 7 天变更的配置文件', runnable: true },
    ],
  },
  {
    name: 'sha256',
    aliases: ['sha256sum'],
    category: 'inspect',
    syntax: 'sha256 <文件路径>',
    summary: '在远端直接计算文件的 SHA-256 哈希校验值',
    details: '无需把大包（如 JAR / tar.gz）下载到本地即可核对一致性，计算结果支持点击一键复制。',
    permission: 'diagnostics',
    template: 'sha256 ',
    needsTarget: 'file',
    pathMode: 'file',
    keywords: ['哈希', '校验', '摘要', 'hash', 'checksum', '完整性'],
    examples: [
      { cmd: 'sha256 {{file}}', desc: '计算文件 SHA-256 指纹' },
    ],
  },
  {
    name: 'wc',
    aliases: [],
    category: 'inspect',
    syntax: 'wc [-l | -w | -c] <文件路径>',
    summary: '统计文本文件的行数（-l）、词数（-w）与字节数（-c）',
    details: '支持直接统计远端文件，也支持放在管道末端（如 `cat app.log | grep ERROR | wc -l`）。',
    permission: 'sftp_read',
    template: 'wc -l ',
    needsTarget: 'file',
    pathMode: 'file',
    flags: [
      { flag: '-l', desc: '仅统计总行数' },
      { flag: '-w', desc: '仅统计词数' },
      { flag: '-c', desc: '仅统计字节数' },
    ],
    keywords: ['行数', '统计', '字数', 'count'],
    examples: [
      { cmd: 'wc -l {{file}}', desc: '统计文件总行数' },
      { cmd: 'wc {{file}}', desc: '同时统计行数、词数与字节数' },
    ],
  },
  {
    name: 'find',
    aliases: [],
    category: 'inspect',
    syntax: 'find <文件名关键词> [起始目录]',
    summary: '按文件名递归查找匹配的文件与文件夹（最多 5 层）',
    details: '在当前或指定目录下不区分大小写模糊匹配文件名（最多返回 120 条），命中结果可直接点击定位、编辑或下载，也支持 `| grep` 二次过滤。',
    permission: 'diagnostics',
    template: 'find ',
    keywords: ['查找', '搜索文件', '搜名', '递归', 'search'],
    examples: [
      { cmd: 'find .conf', desc: '在当前目录递归查找所有 .conf 文件', runnable: true },
      { cmd: 'find .jar', desc: '在当前目录查找所有 JAR 包', runnable: true },
      { cmd: 'find backup /var/backups', desc: '在指定目录下查找含 backup 的文件' },
    ],
  },
  {
    name: 'grep',
    aliases: [],
    category: 'inspect',
    syntax: 'grep <内容关键词> [起始目录]',
    summary: '在文本文件中全文检索关键词（也支持作为管道 | grep 使用）',
    details: '以固定字符串安全检索，自动跳过二进制文件、`.git`/`node_modules` 及敏感系统凭据，输出自动脱敏，最多返回 100 处命中。',
    permission: 'diagnostics',
    template: 'grep ',
    flags: [
      { flag: '-i', desc: '（管道模式）忽略大小写匹配' },
      { flag: '-v', desc: '（管道模式）反向筛选，排除匹配行' },
      { flag: '-c', desc: '（管道模式）仅输出匹配行数' },
    ],
    keywords: ['内容搜索', '搜内容', '全文检索', '关键字', '日志检索'],
    examples: [
      { cmd: 'grep ERROR', desc: '在当前目录所有文本文件中搜索 ERROR' },
      { cmd: 'grep "server_name" /etc/nginx', desc: '在 /etc/nginx 中搜索配置项' },
      { cmd: 'cat {{file}} | grep -i timeout', desc: '配合管道忽略大小写过滤内容' },
    ],
  },
  {
    name: 'backups',
    aliases: ['versions', 'bak'],
    category: 'inspect',
    syntax: 'backups <配置文件路径>',
    summary: '列出通过在线编辑器保存时自动生成的历史备份快照（.mavlt.bak.*）',
    details: '使用 `edit` 勾选「保存前自动备份」后，同目录会保留带时间戳的备份副本。执行 `backups <文件>` 可列出全部历史版本并一键查看、下载或载入编辑器回滚。',
    permission: 'sftp_read',
    template: 'backups ',
    needsTarget: 'file',
    pathMode: 'file',
    keywords: ['备份', '快照', '历史版本', '回滚', '还原', 'rollback'],
    examples: [
      { cmd: 'backups {{file}}', desc: '查询该文件的所有自动备份快照' },
    ],
  },
  {
    name: 'props',
    aliases: ['attr'],
    category: 'inspect',
    syntax: 'props <文件或目录路径>',
    summary: '打开可视化属性与权限检查弹窗（含 SHA-256、目录占用与 chmod）',
    details: '以弹窗形式直观展示权限位勾选、所有者、符号链接目标与哈希校验，适合不想手写八进制权限时使用。',
    permission: 'sftp_read',
    template: 'props ',
    needsTarget: 'any',
    keywords: ['属性弹窗', '详情窗口', '权限面板', 'properties'],
    examples: [
      { cmd: 'props {{target}}', desc: '打开目标的可视化属性弹窗' },
    ],
  },
  {
    name: 'preview',
    aliases: ['img'],
    category: 'inspect',
    syntax: 'preview <图片路径>',
    summary: '在线弹窗预览远端图片文件（PNG / JPG / WebP / SVG 等）',
    details: '无需下载即可在线弹窗预览远端图片并查看尺寸信息。',
    permission: 'sftp_read',
    template: 'preview ',
    needsTarget: 'file',
    pathMode: 'image',
    keywords: ['图片', '看图', '预览', 'image'],
    examples: [
      { cmd: 'preview logo.png', desc: '打开远端图片预览弹窗' },
    ],
  },

  // ---- 文件编辑 ----
  {
    name: 'edit',
    aliases: ['vi', 'vim', 'nano'],
    category: 'write',
    syntax: 'edit <文件路径>  (支持 vi / vim / nano 别名)',
    summary: '在在线代码编辑器中打开或新建远端文件（含 Diff 对比与自动备份）',
    details: '比传统终端 vi 更顺手：内置行号、查找替换、保存前自动备份、修改前后 Diff 对比及 Nginx/SSH/JSON/YAML 语法校验；文件不存在时自动以新建模式打开。',
    permission: 'sftp_read',
    template: 'edit ',
    needsTarget: 'file',
    pathMode: 'file',
    keywords: ['编辑', '修改', '新建文件', '脚本', '配置', 'editor', 'vi', 'vim', 'nano'],
    examples: [
      { cmd: 'edit {{file}}', desc: '打开在线代码编辑器修改文件' },
      { cmd: 'vim backup.sh', desc: '新建或编辑 Shell 脚本（兼容 vim 习惯）' },
    ],
  },
  {
    name: 'mkdir',
    aliases: ['md'],
    category: 'write',
    syntax: 'mkdir <目录名1> [目录名2...]',
    summary: '在当前或指定路径下新建一个或多个文件夹',
    details: '支持一次创建多个目录，也可与 `cd` 连写（如 `mkdir release && cd release`）。',
    permission: 'file_write',
    template: 'mkdir ',
    keywords: ['新建文件夹', '创建目录', '文件夹'],
    examples: [
      { cmd: 'mkdir backups', desc: '在当前目录创建 backups 文件夹' },
      { cmd: 'mkdir logs tmp cache', desc: '一次创建多个子目录' },
      { cmd: 'mkdir release && cd release', desc: '创建目录并立即进入' },
    ],
  },
  {
    name: 'touch',
    aliases: [],
    category: 'write',
    syntax: 'touch <新文件名>',
    summary: '创建一个新的空文本文件（防误清空：不会覆盖已有文件）',
    details: '若目标文件已存在会安全拒绝并提示改用 `edit`，防止误操作覆盖生产配置。',
    permission: 'file_write',
    template: 'touch ',
    keywords: ['新建文件', '空文件', '创建'],
    examples: [
      { cmd: 'touch notes.txt', desc: '新建空文本文件 notes.txt' },
    ],
  },
  {
    name: 'cp',
    aliases: ['copy'],
    category: 'write',
    syntax: 'cp <源路径或通配符...> <目标目录>',
    summary: '在服务端直接复制文件或目录到目标目录（零下载流量，支持通配符）',
    details: '全程服务端本地复制；支持 `cp *.conf ./backup` 批量通配；目标同名时自动追加 `_copy` 防止覆盖原文件。',
    permission: 'file_write',
    template: 'cp ',
    needsTarget: 'any',
    keywords: ['复制', '拷贝', '备份文件'],
    examples: [
      { cmd: 'cp {{target}} /tmp', desc: '复制到 /tmp 目录' },
      { cmd: 'cp *.conf ./backup', desc: '通配符批量复制所有 .conf 到子目录' },
    ],
  },
  {
    name: 'mv',
    aliases: ['move'],
    category: 'write',
    syntax: 'mv <源路径或通配符...> <目标路径或目录>',
    summary: '移动文件/文件夹到目标目录，或对单个项目重命名',
    details: '目标为已存在目录时移入该目录（同名防覆盖）；单个源且目标非目录时执行重命名。系统关键目录受硬保护。',
    permission: 'file_write',
    template: 'mv ',
    needsTarget: 'any',
    keywords: ['移动', '重命名', '剪切', '改名'],
    examples: [
      { cmd: 'mv old.conf new.conf', desc: '重命名单个文件' },
      { cmd: 'mv {{target}} ./archive', desc: '移动到 archive 子目录' },
      { cmd: 'mv *.bak ./archive', desc: '通配符批量移动备份文件' },
    ],
  },
  {
    name: 'rename',
    aliases: ['ren'],
    category: 'write',
    syntax: 'rename <原名称或路径> <新名称>',
    summary: '安全重命名同目录下的单个文件或文件夹',
    details: '严格限定同目录改名（禁止跨目录路径分隔符），避免误把文件移走。',
    permission: 'file_write',
    template: 'rename ',
    needsTarget: 'any',
    keywords: ['重命名', '改名'],
    examples: [
      { cmd: 'rename {{target}} new_name', desc: '将目标重命名为 new_name' },
    ],
  },
  {
    name: 'chmod',
    aliases: [],
    category: 'write',
    syntax: 'chmod <八进制权限> <路径或通配符...>',
    summary: '修改单个或多个文件/目录权限（按 Tab 推荐常用权限）',
    details: '输入 `chmod ` 后按 Tab 可直接挑选常用权限位（`0755` / `0644` / `0600` / `0700` / `0750`），支持 `chmod 0755 *.sh` 批量赋权。',
    permission: 'file_write',
    template: 'chmod 0755 ',
    needsTarget: 'any',
    flags: [
      { flag: '0755', desc: '脚本 / 目录（所有者读写执行，其他人可读执行）' },
      { flag: '0644', desc: '普通配置/文本（所有者读写，其他人只读）' },
      { flag: '0600', desc: '私密密钥/环境文件（仅所有者读写）' },
      { flag: '0700', desc: '私有目录（仅所有者可进入与读写）' },
    ],
    keywords: ['权限', '模式', '可执行', 'mode', 'rwx', '0755', '0644', '0600'],
    examples: [
      { cmd: 'chmod 0755 {{target}}', desc: '赋予脚本或目录可执行权限' },
      { cmd: 'chmod 0755 *.sh', desc: '批量给当前目录全部 .sh 脚本加执行权限' },
      { cmd: 'chmod 0600 .env', desc: '保护私密配置文件为仅所有者可读写' },
    ],
  },

  // ---- 打包传输 ----
  {
    name: 'tar',
    aliases: ['archive', 'pack'],
    category: 'transfer',
    syntax: 'tar <归档名.tar.gz> <文件或目录1> [更多项或通配符...]',
    summary: '在服务端将文件/目录打包压缩为 .tar.gz（零下载流量）',
    details: '直接在远端当前目录生成 `.tar.gz`，支持通配符（如 `tar logs.tar.gz *.log`），不会覆盖已有同名压缩包。',
    permission: 'file_write',
    template: 'tar archive.tar.gz ',
    needsTarget: 'any',
    keywords: ['压缩', '打包', '归档', 'gzip', 'tgz'],
    examples: [
      { cmd: 'tar backup.tar.gz {{target}}', desc: '将目标打包为 backup.tar.gz' },
      { cmd: 'tar logs.tar.gz *.log', desc: '通配符打包当前目录全部日志' },
    ],
  },
  {
    name: 'extract',
    aliases: ['untar', 'unzip'],
    category: 'transfer',
    syntax: 'extract <压缩包路径> [目标目录]',
    summary: '安全校验并在线解压 .tar.gz / .tgz / .tar / .zip',
    details: '解压前在服务端执行 Zip-Slip / Tar-Slip 路径越界与符号链接安全校验；省略目标目录时自动解压到不冲突的同名子目录。',
    permission: 'file_write',
    template: 'extract ',
    needsTarget: 'file',
    pathMode: 'archive',
    keywords: ['解压', '解包', '压缩包', 'zip', 'tar'],
    examples: [
      { cmd: 'extract app.tar.gz', desc: '安全校验并解压到同名子目录' },
      { cmd: 'extract app.zip ./unpacked', desc: '安全解压到指定子目录' },
    ],
  },
  {
    name: 'download',
    aliases: ['get'],
    category: 'transfer',
    syntax: 'download <路径或通配符...>',
    summary: '流式下载单个文件，或将目录/多项直接流式打包下载到本地',
    details: '无需在远端产生临时压缩包：选中目录或多个文件时直接边压缩边流式下载到浏览器，右下角实时展示速度与进度。',
    permission: 'sftp_read',
    template: 'download ',
    needsTarget: 'any',
    keywords: ['下载', '拉取', '导出', '流式下载'],
    examples: [
      { cmd: 'download {{target}}', desc: '下载单个文件或流式打包下载目录' },
      { cmd: 'download *.log', desc: '流式打包下载当前目录所有 .log 文件' },
    ],
  },
  {
    name: 'upload',
    aliases: ['put'],
    category: 'transfer',
    syntax: 'upload [-d]',
    summary: '上传本机文件或整个文件夹（-d）到当前目录（亦支持直接拖入终端）',
    details: '也可直接将桌面文件/文件夹拖拽到终端窗口上传，默认不限制单文件大小（可在「安全 → 存储与并发」自定义上限），支持流式上传、实时进度与断点取消。',
    permission: 'file_write',
    template: 'upload',
    quickRun: 'upload',
    flags: [
      { flag: '-d', desc: '选择整个本地文件夹递归上传（保留目录层级）' },
    ],
    keywords: ['上传', '发送', '推文件', '文件夹上传', '大文件', 'jar'],
    examples: [
      { cmd: 'upload', desc: '选择本机文件上传到当前目录', runnable: true },
      { cmd: 'upload -d', desc: '选择整个本地文件夹上传', runnable: true },
    ],
  },
  {
    name: 'run',
    aliases: ['./'],
    category: 'transfer',
    syntax: 'run <脚本路径> [参数...]  (或 ./script.sh)',
    summary: '安全审计并执行指定的远端 Shell 脚本（自动 cd 到脚本目录）',
    details: '执行前自动做静态高危语句审计、密码/密钥输出脱敏并要求二次身份验证，适合一键执行上线或备份脚本。',
    permission: 'remote_exec',
    template: 'run ',
    needsTarget: 'file',
    pathMode: 'script',
    keywords: ['执行脚本', '运行', 'bash', 'shell', 'script', '部署'],
    examples: [
      { cmd: 'run deploy.sh', desc: '安全审计并执行 deploy.sh' },
      { cmd: './backup.sh --dry-run', desc: '带参数执行当前目录脚本' },
    ],
  },

  // ---- 服务器运维（全部为只读诊断，开箱即用，无需开启自由 Shell） ----
  {
    name: 'df',
    aliases: [],
    category: 'server',
    syntax: 'df [-h | -ih]',
    summary: '查看各磁盘分区空间使用率（-h）或 Inode 使用率（-ih）',
    details: '只读诊断命令，像真实 Linux 终端一样开箱即用。磁盘空间明明够却报 `No space left on device` 时，用 `df -ih` 查 Inode。',
    permission: 'diagnostics',
    template: 'df -h',
    quickRun: 'df -h',
    flags: [
      { flag: '-h', desc: '以 GB/MB 显示各分区磁盘容量使用率（默认）' },
      { flag: '-ih', desc: '查看各分区 Inode 文件数量使用率' },
    ],
    keywords: ['磁盘', '分区', '空间', '容量', 'inode', 'disk'],
    examples: [
      { cmd: 'df -h', desc: '查看全部挂载分区磁盘使用率', runnable: true },
      { cmd: 'df -ih', desc: '检查磁盘 Inode 是否耗尽', runnable: true },
    ],
  },
  {
    name: 'free',
    aliases: ['top', 'mem'],
    category: 'server',
    syntax: 'free -h',
    summary: '查看内存/Swap 概况与内存占用最高的 Top 15 进程',
    details: '只读诊断命令，同时输出 `free -h` 内存统计与按 RSS 降序排列的前 15 个高内存进程，可配合 `| grep` 筛选。',
    permission: 'diagnostics',
    template: 'free -h',
    quickRun: 'free -h',
    keywords: ['内存', 'mem', 'ram', 'swap', 'oom', 'top'],
    examples: [
      { cmd: 'free -h', desc: '查看内存与 Top 15 高内存进程', runnable: true },
      { cmd: 'free -h | grep java', desc: '快速筛选 Java 进程内存占用', runnable: true },
    ],
  },
  {
    name: 'ps',
    aliases: [],
    category: 'server',
    syntax: 'ps [aux] [| grep 进程名]',
    summary: '查看按 CPU 占用排序的前 60 个运行进程（支持 | grep 过滤）',
    details: '只读安全查询进程列表。若专门排查 Java/SpringBoot 应用，推荐直接用 `jps` 命令。',
    permission: 'diagnostics',
    template: 'ps aux',
    quickRun: 'ps aux',
    flags: [
      { flag: 'aux', desc: '按 CPU 占用降序列出前 60 个进程' },
    ],
    keywords: ['进程', 'cpu', 'pid', 'process'],
    examples: [
      { cmd: 'ps aux', desc: '查看高 CPU 进程总览', runnable: true },
      { cmd: 'ps aux | grep nginx', desc: '筛选 nginx 相关进程', runnable: true },
      { cmd: 'ps aux | head -n 15', desc: '只看 CPU 最高的前 15 行', runnable: true },
    ],
  },
  {
    name: 'jps',
    aliases: ['java'],
    category: 'server',
    syntax: 'jps [| grep 应用名]',
    summary: '查看全部运行中的 Java 进程（PID / CPU / RSS 内存 / 运行时长 / 监听端口）',
    details: '只读诊断命令，专为 Java / SpringBoot / 微服务运维打造：一次输出全部 Java 进程的启动参数、真实 RSS 占用与绑定的 TCP 监听端口。',
    permission: 'diagnostics',
    template: 'jps',
    quickRun: 'jps',
    keywords: ['java', 'jar', 'jvm', 'springboot', 'tomcat', '微服务', '进程'],
    examples: [
      { cmd: 'jps', desc: '查看全部 Java 进程与监听端口', runnable: true },
      { cmd: 'jps | grep scm', desc: '筛选指定 JAR / 应用进程' },
    ],
  },
  {
    name: 'ss',
    aliases: ['netstat', 'lsof'],
    category: 'server',
    syntax: 'ss [-tulpn | -s] [| grep 端口或进程]',
    summary: '查看本机监听端口与对应进程（-tulpn）或 TCP 连接统计（-s）',
    details: '排查端口冲突、服务是否成功监听或连接数（TIME_WAIT / ESTAB）飙升的首选命令。',
    permission: 'diagnostics',
    template: 'ss -tulpn',
    quickRun: 'ss -tulpn',
    flags: [
      { flag: '-tulpn', desc: '列出所有 TCP/UDP 监听端口与所属进程（默认）' },
      { flag: '-s', desc: '输出全机 Socket / TCP 状态汇总统计' },
    ],
    keywords: ['端口', '监听', '网络', '连接', 'tcp', 'port', 'time_wait'],
    examples: [
      { cmd: 'ss -tulpn', desc: '查看本机所有监听端口', runnable: true },
      { cmd: 'ss -s', desc: '查看 TCP 连接状态汇总', runnable: true },
      { cmd: 'ss -tulpn | grep 8080', desc: '检查 8080 端口被哪个进程占用' },
    ],
  },
  {
    name: 'nc',
    aliases: ['telnet', 'probe'],
    category: 'server',
    syntax: 'nc <主机:端口>  (或 nc <主机> <端口>)',
    summary: '从远端服务器发起 TCP 端口连通性拨测（4 秒超时）',
    details: '验证远端服务器能否连通数据库、Redis、内网微服务或外部 API 端口（如 `nc 127.0.0.1:3306` 或 `nc redis.internal 6379`），自动兼容 nc / bash /dev/tcp / curl。',
    permission: 'diagnostics',
    template: 'nc 127.0.0.1:',
    keywords: ['拨测', '连通性', '网络测试', '端口测试', 'telnet', 'ping', 'tcp'],
    examples: [
      { cmd: 'nc 127.0.0.1:3306', desc: '测试本机 MySQL 3306 端口连通性' },
      { cmd: 'nc 127.0.0.1 6379', desc: '空格分隔格式测试 Redis 6379 端口' },
      { cmd: 'nc api.example.com:443', desc: '测试远端对外访问 443 端口' },
    ],
  },
  {
    name: 'ip',
    aliases: ['ifconfig'],
    category: 'server',
    syntax: 'ip a',
    summary: '查看服务器全部网卡 IP 地址与系统路由表',
    details: '只读查看 `ip -br addr` 与 `ip route`（隐私模式下自动对 IP 地址脱敏）。',
    permission: 'diagnostics',
    template: 'ip a',
    quickRun: 'ip a',
    keywords: ['网卡', '路由', '网络接口', 'network', 'addr'],
    examples: [
      { cmd: 'ip a', desc: '查看网卡地址与路由表', runnable: true },
    ],
  },
  {
    name: 'uptime',
    aliases: ['uname', 'date', 'id'],
    category: 'server',
    syntax: 'uptime',
    summary: '查看内核版本、系统平均负载、运行时长、当前用户与服务器时间',
    details: '一次输出 `uname -a`、`uptime`、`id` 与 `date`，快速确认目标主机身份、时区与系统负载。',
    permission: 'diagnostics',
    template: 'uptime',
    quickRun: 'uptime',
    keywords: ['负载', '内核', '系统时间', '用户', 'load', 'kernel', '时区'],
    examples: [
      { cmd: 'uptime', desc: '查看内核、负载、用户与服务器时间', runnable: true },
    ],
  },
  {
    name: 'services',
    aliases: ['svcs'],
    category: 'server',
    syntax: 'services',
    summary: '一键巡检常见基础服务状态（sshd / nginx / mysql / redis / docker 等）',
    details: '自动检测服务器已安装的常见核心中间件服务并列出 active/inactive 状态，无需逐个输入 `systemctl status`。',
    permission: 'diagnostics',
    template: 'services',
    quickRun: 'services',
    keywords: ['服务巡检', '核心服务', 'mysql', 'redis', 'nginx', 'sshd', '中间件'],
    examples: [
      { cmd: 'services', desc: '一键巡检本机核心基础服务状态', runnable: true },
    ],
  },
  {
    name: 'systemctl',
    aliases: ['service'],
    category: 'server',
    syntax: 'systemctl [status <服务名> | --failed | list]',
    summary: '检查指定 systemd 服务状态、异常失败服务或全部服务列表',
    details: '只读服务状态查询：支持 `systemctl status <服务名>`、`systemctl --failed` 和 `systemctl list`（支持 `| grep` 过滤）。',
    permission: 'diagnostics',
    template: 'systemctl --failed',
    quickRun: 'systemctl --failed',
    flags: [
      { flag: 'status', desc: '查看指定服务详细运行状态与近期日志' },
      { flag: '--failed', desc: '列出所有启动失败或异常的 systemd 服务' },
      { flag: 'list', desc: '列出当前主机全部 systemd 服务清单' },
    ],
    keywords: ['服务', '守护进程', 'systemd', 'nginx', 'mysql', 'redis', '状态'],
    examples: [
      { cmd: 'systemctl --failed', desc: '检查所有异常系统服务', runnable: true },
      { cmd: 'systemctl status nginx', desc: '查看 nginx 服务详细状态' },
      { cmd: 'systemctl list | grep active', desc: '列出全部运行中的服务', runnable: true },
    ],
  },
  {
    name: 'docker',
    aliases: [],
    category: 'server',
    syntax: 'docker ps  |  docker logs [-n 行数] <容器名>',
    summary: '查看全部 Docker 容器运行状态与端口，或拉取指定容器日志',
    details: '只读容器巡检：`docker ps` 列出所有容器（含已停止）镜像/状态/端口；`docker logs` 支持 `-n` 指定行数与 `| grep` 过滤异常日志。',
    permission: 'diagnostics',
    template: 'docker ps',
    quickRun: 'docker ps',
    flags: [
      { flag: 'ps', desc: '列出全部 Docker 容器状态、镜像与端口映射' },
      { flag: 'logs', desc: '查看指定容器最近日志（可用 -n 行数）' },
    ],
    keywords: ['容器', '镜像', 'docker日志', 'container'],
    examples: [
      { cmd: 'docker ps', desc: '查看全部 Docker 容器状态', runnable: true },
      { cmd: 'docker logs app-web', desc: '查看容器最近 120 行日志' },
      { cmd: 'docker logs -n 200 app-web | grep -i error', desc: '检索容器错误日志' },
    ],
  },
  {
    name: 'nginx',
    aliases: [],
    category: 'server',
    syntax: 'nginx -t',
    summary: '校验服务器 Nginx / Caddy 配置文件语法是否正确',
    details: '修改完 Nginx 虚拟主机或反代配置后，直接输入 `nginx -t` 验证语法，确保 reload 前零报错。',
    permission: 'diagnostics',
    template: 'nginx -t',
    quickRun: 'nginx -t',
    flags: [
      { flag: '-t', desc: '测试 Nginx 配置文件语法与引用路径' },
    ],
    keywords: ['配置校验', '语法检查', 'caddy', 'web', '反向代理'],
    examples: [
      { cmd: 'nginx -t', desc: '执行 Nginx 配置语法校验', runnable: true },
    ],
  },
  {
    name: 'ssl',
    aliases: ['certs'],
    category: 'server',
    syntax: 'ssl',
    summary: '巡检本机 SSL/TLS 证书主体与到期时间（Let\'s Encrypt / Nginx）',
    details: '只读扫描 `/etc/letsencrypt/live`、`/etc/nginx/ssl` 等常见路径证书，使用 `openssl x509` 输出颁发对象与生效/过期时间。',
    permission: 'diagnostics',
    template: 'ssl',
    quickRun: 'ssl',
    keywords: ['证书', 'https', '到期', '有效期', 'tls', 'openssl', 'letsencrypt'],
    examples: [
      { cmd: 'ssl', desc: '检查本机 SSL 证书有效期', runnable: true },
    ],
  },
  {
    name: 'journalctl',
    aliases: ['syslog'],
    category: 'server',
    syntax: 'journalctl [| grep 关键词]',
    summary: '查看服务器近期系统日志（最后 80 行，自动回退 syslog/messages）',
    details: '只读读取最近 80 行系统日志，可配合 `| grep -i err` 或 `| grep oom` 快速定位内核与服务故障。',
    permission: 'diagnostics',
    template: 'journalctl',
    quickRun: 'journalctl',
    keywords: ['系统日志', '内核日志', 'syslog', 'messages', 'oom', '故障'],
    examples: [
      { cmd: 'journalctl', desc: '查看最近 80 行系统日志', runnable: true },
      { cmd: 'journalctl | grep -i err', desc: '筛选系统日志中的错误记录', runnable: true },
    ],
  },
  {
    name: 'crontab',
    aliases: ['cron'],
    category: 'server',
    syntax: 'crontab -l',
    summary: '查看当前用户定时任务（Crontab）与 /etc/cron.d 清单',
    details: '只读核对服务器上的定时脚本与计划任务，排查定时备份或异常挖矿任务。',
    permission: 'diagnostics',
    template: 'crontab -l',
    quickRun: 'crontab -l',
    flags: [
      { flag: '-l', desc: '列出当前用户定时任务与 /etc/cron.d 目录' },
    ],
    keywords: ['定时任务', '计划任务', 'cron', '调度'],
    examples: [
      { cmd: 'crontab -l', desc: '查看当前用户与系统定时任务', runnable: true },
    ],
  },
  {
    name: 'last',
    aliases: ['logins'],
    category: 'server',
    syntax: 'last',
    summary: '查看近期 SSH 登录记录与在线会话（last -n 20）',
    details: '只读审计最近 20 条登录来源 IP、时间与持续时长，快速发现陌生登录。',
    permission: 'diagnostics',
    template: 'last',
    quickRun: 'last',
    keywords: ['登录记录', 'ssh登录', '审计', 'who', '安全'],
    examples: [
      { cmd: 'last', desc: '查看最近 20 条 SSH 登录记录', runnable: true },
    ],
  },
  {
    name: 'ufw',
    aliases: ['firewall', 'iptables'],
    category: 'server',
    syntax: 'ufw status',
    summary: '查看服务器防火墙放行规则（自动适配 UFW / firewalld / nft / iptables）',
    details: '只读查看本机入站放行端口与规则状态，无需记住不同 Linux 发行版的防火墙命令。',
    permission: 'diagnostics',
    template: 'ufw status',
    quickRun: 'ufw status',
    keywords: ['防火墙', '安全组', '放行端口', 'firewalld', 'iptables', 'nft'],
    examples: [
      { cmd: 'ufw status', desc: '查看当前防火墙规则状态', runnable: true },
    ],
  },
  {
    name: 'audit',
    aliases: ['sec'],
    category: 'server',
    syntax: 'audit',
    summary: '一键执行服务器安全异常与防攻击深度巡检',
    details: '汇总检查 5 项安全指标：① 当前在线会话 `who`；② 近 24h 失败 SSH 爆破来源 Top 12；③ 当前外部 TCP 并发来源 Top 12；④ 对外暴露监听端口；⑤ Fail2Ban 与防火墙状态。',
    permission: 'diagnostics',
    template: 'audit',
    quickRun: 'audit',
    keywords: ['安全巡检', '防攻击', '爆破', 'fail2ban', '入侵', '异常连接', 'security'],
    examples: [
      { cmd: 'audit', desc: '运行完整服务器安全异常巡检', runnable: true },
    ],
  },

  // ---- 删除与终端 ----
  {
    name: 'rm',
    aliases: ['del', 'delete'],
    category: 'safety',
    syntax: 'rm [-r] <路径或通配符...>',
    summary: '删除远端文件或目录（双重防误删开关 + 鼠标确认保护）',
    details: '需同时解锁顶部「允许删除」总开关与当前主机删除权限；确认弹窗禁用回车防误触；`/`、`/etc`、`/usr` 等系统关键目录受永久硬保护。删除文件夹需加 `-r`。',
    permission: 'file_delete',
    template: 'rm ',
    needsTarget: 'any',
    flags: [
      { flag: '-r', desc: '递归删除文件夹及其全部子内容' },
      { flag: '-rf', desc: '递归删除（仍强制弹窗鼠标确认与密码验证）' },
    ],
    keywords: ['删除', '移除', '清理', '防误删'],
    examples: [
      { cmd: 'rm old.log', desc: '删除单个文件（需确认与验证）' },
      { cmd: 'rm -r temp_dir', desc: '递归删除目录（需确认与验证）' },
      { cmd: 'rm *.tmp', desc: '通配符批量删除当前目录临时文件' },
    ],
  },
  {
    name: 'info',
    aliases: ['whoami', 'env', 'status'],
    category: 'safety',
    syntax: 'info',
    summary: '查看当前主机连接信息、允许目录边界与各项权限开关矩阵',
    details: '当你不确定某条命令为何被拦截时，执行 `info` 一眼看清 SFTP、诊断、写入、删除与远程 Shell 权限状态，并可一键跳转到主机权限设置。',
    permission: 'local',
    template: 'info',
    quickRun: 'info',
    keywords: ['权限', '状态', '服务器信息', '连接', 'capabilities', '排查'],
    examples: [
      { cmd: 'info', desc: '显示当前主机与完整权限矩阵', runnable: true },
    ],
  },
  {
    name: 'history',
    aliases: [],
    category: 'safety',
    syntax: 'history [关键词]',
    summary: '列出或按关键词过滤本次会话命令历史（按 Ctrl+R 实时反搜）',
    details: '命令历史仅存内存，锁屏或退出自动清除（S2 安全策略）。每条历史均支持点击「填入」或「重跑」。',
    permission: 'local',
    template: 'history',
    quickRun: 'history',
    keywords: ['历史', '记录', '最近命令', 'ctrl+r'],
    examples: [
      { cmd: 'history', desc: '列出当前主机全部命令历史', runnable: true },
      { cmd: 'history docker', desc: '搜索含 docker 的历史命令', runnable: true },
    ],
  },
  {
    name: 'clear',
    aliases: ['cls'],
    category: 'safety',
    syntax: 'clear',
    summary: '清空当前终端屏幕输出（快捷键 Ctrl+L）',
    details: '仅清理终端输出滚动区，不影响当前目录与命令历史。',
    permission: 'local',
    template: 'clear',
    quickRun: 'clear',
    keywords: ['清屏', '清空', '重置'],
    examples: [
      { cmd: 'clear', desc: '清空终端输出区域', runnable: true },
    ],
  },
  {
    name: 'view',
    aliases: ['list', 'grid', 'gui'],
    category: 'safety',
    syntax: 'view <list | grid>  (或直接输入 list / grid)',
    summary: '保留当前目录，瞬间切回可视化列表视图或图标视图',
    details: '切回图形资源管理器继续右键菜单、多选拖拽等操作，随时可再切回终端模式。',
    permission: 'local',
    template: 'view list',
    flags: [
      { flag: 'list', desc: '切换到详细列表视图' },
      { flag: 'grid', desc: '切换到大图标视图' },
    ],
    keywords: ['视图', '切换', '列表', '图标', '界面', '图形'],
    examples: [
      { cmd: 'list', desc: '切换到详细列表视图', runnable: true },
      { cmd: 'grid', desc: '切换到大图标视图', runnable: true },
    ],
  },
  {
    name: 'help',
    aliases: ['?', 'man'],
    category: 'safety',
    syntax: 'help [命令名 | 分类 | 中文关键词]',
    summary: '查看全部命令总览、指定命令详细手册，或按中文关键词检索命令',
    details: '支持 `help` 查看全部分类、`help chmod` 查看完整参数与示例、`help 磁盘` 或 `help server` 筛选相关命令；按 `F1` 可展开可视化交互手册。',
    permission: 'local',
    template: 'help',
    quickRun: 'help',
    keywords: ['帮助', '手册', '命令列表', '用法', '指南'],
    examples: [
      { cmd: 'help', desc: '显示全部分类命令速查表', runnable: true },
      { cmd: 'help chmod', desc: '查看 chmod 的参数与实战示例', runnable: true },
      { cmd: 'help 磁盘', desc: '按中文关键词搜索相关命令', runnable: true },
    ],
  },

  // ---- 远程 Shell ----
  {
    name: '!',
    aliases: ['sh'],
    category: 'shell',
    syntax: '! <Linux 命令>  (按 Tab 查看高频模板)',
    summary: '在当前工作目录执行受审计与脱敏保护的任意远端 Linux Shell 命令',
    details: '自动 `cd` 到当前目录执行，经过严格高危命令审计（拦截 rm -rf / 重定向覆写 / 反弹 Shell / 管道 curl|sh 等）与敏感信息脱敏。需在「安全」开启「允许远程执行 + 允许自定义脚本」并在本主机开启「远程执行」。',
    permission: 'remote_exec',
    template: '! ',
    keywords: ['shell', 'bash', 'linux', '自定义命令', '直通', 'awk', 'sed', 'git', 'curl'],
    examples: [
      { cmd: '! du -sh * 2>/dev/null | sort -hr | head -n 15', desc: '统计当前目录下各子项体积排行' },
      { cmd: '! ls -lhS | head -n 20', desc: '按文件体积从大到小查看前 20 项' },
      { cmd: '! git status -s', desc: '查看当前目录 Git 变更状态' },
      { cmd: '! tar -tzf {{file}} | head -n 30', desc: '不解压预览压缩包内前 30 个文件' },
      { cmd: '! cat /etc/os-release', desc: '查看服务器 Linux 发行版信息' },
      { cmd: '! curl -I --max-time 5 http://127.0.0.1:8080', desc: '探测本机 HTTP 服务响应头' },
    ],
  },
];

const CHMOD_PRESETS = [
  { value: '0755', desc: '脚本 / 目录 (rwxr-xr-x)' },
  { value: '0644', desc: '普通文件 (rw-r--r--)' },
  { value: '0600', desc: '私密配置 / 密钥 (rw-------)' },
  { value: '0700', desc: '私有目录 (rwx------)' },
  { value: '0750', desc: '同组可读执行 (rwxr-x---)' },
];

const PIPE_COMMANDS = [
  { value: 'grep', desc: '按关键词过滤输出行 (grep [-i] [-v] [-c] 关键词)' },
  { value: 'head', desc: '只保留前 N 行 (head -n 20)' },
  { value: 'tail', desc: '只保留最后 N 行 (tail -n 20)' },
  { value: 'wc', desc: '统计行数/词数/字节 (wc -l)' },
  { value: 'sort', desc: '对输出行排序 (sort [-r])' },
];

const SHELL_SUGGESTIONS = [
  { value: 'du -sh * 2>/dev/null | sort -hr | head -n 15', desc: '子目录占用排行' },
  { value: 'ls -lhS | head -n 20', desc: '按体积排序当前文件' },
  { value: 'ps aux --sort=-%cpu | head -n 20', desc: '高 CPU 进程排行' },
  { value: 'git status -s', desc: '查看 Git 变更状态' },
  { value: 'git log -n 10 --oneline', desc: '查看最近 10 条 Git 提交' },
  { value: 'tar -tzf app.tar.gz | head -n 30', desc: '预览压缩包内部文件列表' },
  { value: 'cat /etc/os-release', desc: '查看操作系统发行版' },
  { value: 'lscpu | head -n 20', desc: '查看 CPU 核心数与架构' },
  { value: 'curl -I --max-time 5 http://127.0.0.1:8080', desc: '测试本机 HTTP 服务响应头' },
  { value: 'df -h', desc: '查看磁盘分区使用率' },
  { value: 'free -h', desc: '查看内存与 Swap' },
];

const COMMAND_BY_NAME = new Map();
for (const def of FILE_TERMINAL_COMMANDS) {
  COMMAND_BY_NAME.set(def.name, def);
  for (const alias of def.aliases || []) {
    if (!COMMAND_BY_NAME.has(alias)) COMMAND_BY_NAME.set(alias, def);
  }
}

export function findTerminalCommand(nameOrAlias) {
  const key = String(nameOrAlias || '').trim().toLowerCase();
  if (!key) return null;
  if (key.startsWith('./') && key.length > 2) return COMMAND_BY_NAME.get('run') || null;
  return COMMAND_BY_NAME.get(key) || null;
}

/**
 * Splits a shell-style command line respecting single quotes, double quotes, and backslash escapes.
 * Returns `{ tokens, error }`.
 */
export function tokenizeCommandLine(input) {
  const src = String(input || '');
  const tokens = [];
  let cur = '';
  let inSingle = false;
  let inDouble = false;
  let hasToken = false;

  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i];
    if (inSingle) {
      if (ch === '\'') inSingle = false;
      else cur += ch;
      hasToken = true;
      continue;
    }
    if (inDouble) {
      if (ch === '"') inDouble = false;
      else if (ch === '\\' && i + 1 < src.length && ['"', '\\', '$', '`'].includes(src[i + 1])) {
        i += 1;
        cur += src[i];
      } else {
        cur += ch;
      }
      hasToken = true;
      continue;
    }
    if (ch === '\'') {
      inSingle = true;
      hasToken = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      hasToken = true;
      continue;
    }
    if (ch === '\\' && i + 1 < src.length) {
      i += 1;
      cur += src[i];
      hasToken = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(cur);
        cur = '';
        hasToken = false;
      }
      continue;
    }
    cur += ch;
    hasToken = true;
  }

  if (inSingle || inDouble) {
    return { tokens: [], error: '引号未闭合，请检查单引号或双引号' };
  }
  if (hasToken) tokens.push(cur);
  return { tokens, error: null };
}

/**
 * Splits a line on top-level `&&` and `;` operators (respecting quotes/escapes).
 * Explicit `! <raw>` or `sh <raw>` passthrough is NOT split so remote bash handles it natively.
 */
export function splitCommandChain(rawInput) {
  const raw = String(rawInput || '').trim();
  if (!raw) return [];
  if (raw.startsWith('!') || /^sh(?:\s+|$)/i.test(raw)) {
    return [{ segment: raw, op: null }];
  }

  const out = [];
  let start = 0;
  let inSingle = false;
  let inDouble = false;
  let pendingOp = null;

  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (inSingle) {
      if (ch === '\'') inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '\\') { i += 1; continue; }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === '\\') { i += 1; continue; }
    if (ch === '\'') { inSingle = true; continue; }
    if (ch === '"') { inDouble = true; continue; }

    if (ch === '&' && raw[i + 1] === '&') {
      const seg = raw.slice(start, i).trim();
      if (seg) out.push({ segment: seg, op: pendingOp });
      pendingOp = '&&';
      start = i + 2;
      i += 1;
      continue;
    }
    if (ch === ';') {
      const seg = raw.slice(start, i).trim();
      if (seg) out.push({ segment: seg, op: pendingOp });
      pendingOp = ';';
      start = i + 1;
    }
  }
  const tail = raw.slice(start).trim();
  if (tail) out.push({ segment: tail, op: pendingOp });
  return out;
}

/**
 * Splits a single command segment on top-level `|` (never splitting `||` or inside quotes).
 */
export function splitCommandPipeline(segment) {
  const src = String(segment || '').trim();
  if (!src || src.startsWith('!') || /^sh(?:\s+|$)/i.test(src)) return [src];
  const parts = [];
  let start = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i];
    if (inSingle) {
      if (ch === '\'') inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '\\') { i += 1; continue; }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === '\\') { i += 1; continue; }
    if (ch === '\'') { inSingle = true; continue; }
    if (ch === '"') { inDouble = true; continue; }
    if (ch === '|') {
      if (src[i + 1] === '|') { i += 1; continue; }
      parts.push(src.slice(start, i).trim());
      start = i + 1;
    }
  }
  parts.push(src.slice(start).trim());
  return parts.filter(Boolean);
}

/**
 * Applies built-in client-side pipe stages (`grep`, `head`, `tail`, `wc`, `sort`) to stdout text.
 */
export function applyPipeStages(inputText, rawStages = []) {
  let text = String(inputText ?? '');
  let highlight = '';
  for (const stageRaw of rawStages) {
    const { tokens, error } = tokenizeCommandLine(stageRaw);
    if (error) return { text, highlight, error };
    if (!tokens.length) continue;
    const cmd = tokens[0].toLowerCase();
    const args = tokens.slice(1);
    const lines = text ? text.split('\n') : [];

    if (cmd === 'grep') {
      let ignoreCase = false;
      let invert = false;
      let countOnly = false;
      const pos = [];
      for (const a of args) {
        if (a.startsWith('-') && a.length > 1) {
          if (a.includes('i')) ignoreCase = true;
          if (a.includes('v')) invert = true;
          if (a.includes('c')) countOnly = true;
        } else {
          pos.push(a);
        }
      }
      if (!pos.length) return { text, highlight, error: '管道 grep 缺少关键词，如 `| grep ERROR`' };
      const pat = pos[0];
      let re = null;
      try {
        re = new RegExp(pat, ignoreCase ? 'i' : '');
      } catch {
        re = null;
      }
      const needle = ignoreCase ? pat.toLowerCase() : pat;
      const matched = lines.filter((l) => {
        const hit = re ? re.test(l) : (ignoreCase ? l.toLowerCase() : l).includes(needle);
        return invert ? !hit : hit;
      });
      if (!invert && !countOnly) highlight = pat;
      text = countOnly ? String(matched.length) : matched.join('\n');
    } else if (cmd === 'head') {
      let n = 20;
      for (let i = 0; i < args.length; i += 1) {
        if (args[i] === '-n' && args[i + 1]) { n = Math.max(1, Number(args[i + 1]) || 20); i += 1; }
        else if (/^-\d+$/.test(args[i])) n = Math.max(1, Number(args[i].slice(1)));
        else if (/^-n\d+$/.test(args[i])) n = Math.max(1, Number(args[i].slice(2)));
      }
      text = lines.slice(0, n).join('\n');
    } else if (cmd === 'tail') {
      let n = 20;
      for (let i = 0; i < args.length; i += 1) {
        if (args[i] === '-n' && args[i + 1]) { n = Math.max(1, Number(args[i + 1]) || 20); i += 1; }
        else if (/^-\d+$/.test(args[i])) n = Math.max(1, Number(args[i].slice(1)));
        else if (/^-n\d+$/.test(args[i])) n = Math.max(1, Number(args[i].slice(2)));
      }
      text = lines.slice(-n).join('\n');
    } else if (cmd === 'wc') {
      const lineCount = text ? lines.length : 0;
      const wordCount = text.trim() ? text.trim().split(/\s+/).length : 0;
      const byteCount = new TextEncoder().encode(text).length;
      if (args.includes('-l')) text = String(lineCount);
      else if (args.includes('-w')) text = String(wordCount);
      else if (args.includes('-c')) text = String(byteCount);
      else text = `行数: ${lineCount}  词数: ${wordCount}  字节: ${byteCount}`;
      highlight = '';
    } else if (cmd === 'sort') {
      const rev = args.includes('-r');
      const sorted = [...lines].sort((a, b) => a.localeCompare(b, 'zh', { numeric: true }));
      if (rev) sorted.reverse();
      text = sorted.join('\n');
    } else {
      return {
        text,
        highlight,
        error: `内置管道暂不支持 \`| ${cmd}\`（内置支持 grep / head / tail / wc / sort；完整 Shell 管道请使用 \`! 命令\`）`,
      };
    }
  }
  return { text, highlight, error: null };
}

/**
 * Matches a simple POSIX filename glob pattern (`*` and `?`) against an entry name.
 */
export function matchGlobName(pattern, name) {
  const pat = String(pattern || '');
  const str = String(name || '');
  if (!pat.startsWith('.') && str.startsWith('.')) return false;
  const escaped = pat.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`).test(str);
}

/**
 * Expands current-directory wildcards (`*`, `?`) in argument tokens using `entries`.
 */
export function expandGlobArgs(args, entries = []) {
  const out = [];
  for (const arg of args || []) {
    if ((arg.includes('*') || arg.includes('?')) && !arg.includes('/')) {
      const matched = (entries || [])
        .filter((e) => e?.name && matchGlobName(arg, e.name))
        .map((e) => e.name);
      if (matched.length) out.push(...matched);
      else out.push(arg);
    } else {
      out.push(arg);
    }
  }
  return out;
}

/**
 * Parses a single terminal command segment (possibly containing built-in pipes) into a structured invocation.
 */
export function parseTerminalCommandLine(rawInput) {
  const raw = String(rawInput || '').trim();
  if (!raw) return { kind: 'empty', raw: '' };

  // Explicit remote shell passthrough: `! <cmd>` or `sh <cmd>`
  if (raw.startsWith('!')) {
    const shellCmd = raw.slice(1).trim();
    return {
      kind: 'shell',
      raw,
      command: '!',
      shellCommand: shellCmd,
      args: shellCmd ? [shellCmd] : [],
      pipes: [],
    };
  }
  if (/^sh(?:\s+|$)/i.test(raw)) {
    const shellCmd = raw.replace(/^sh\s*/i, '').trim();
    return {
      kind: 'shell',
      raw,
      command: '!',
      shellCommand: shellCmd,
      args: shellCmd ? [shellCmd] : [],
      pipes: [],
    };
  }

  const pipeParts = splitCommandPipeline(raw);
  const headSegment = pipeParts[0] || '';
  const pipes = pipeParts.slice(1);

  const { tokens, error } = tokenizeCommandLine(headSegment);
  if (error) {
    return { kind: 'error', raw, error };
  }
  if (!tokens.length) return { kind: 'empty', raw: '' };

  const first = tokens[0];
  const rest = tokens.slice(1);

  if (first.startsWith('./') && first.length > 2) {
    return {
      kind: 'builtin',
      raw,
      invoked: first,
      command: 'run',
      args: [first.slice(2), ...rest],
      pipes,
    };
  }

  const lower = first.toLowerCase();
  const def = COMMAND_BY_NAME.get(lower);
  if (def && def.name !== '!') {
    return {
      kind: 'builtin',
      raw,
      invoked: lower,
      command: def.name,
      args: rest,
      pipes,
    };
  }

  return {
    kind: 'unknown',
    raw,
    invoked: first,
    command: lower,
    args: rest,
    pipes,
  };
}

/**
 * Resolves a POSIX or Windows path relative to `cwd`, normalizing `.` and `..` segments cleanly.
 * When `os === 'windows'` (or `rawTarget` explicitly uses a Windows drive letter like `D:\...`),
 * returns canonical Win32-OpenSSH SFTP paths (`/`, `/C:/`, `/C:/Backups`).
 */
export function resolveTerminalPath(cwd, rawTarget, homePath = '.', prevPath = null, os = 'linux') {
  const base = String(cwd || '/').trim() || '/';
  const raw = String(rawTarget ?? '').trim();
  const isWin = String(os || '').toLowerCase() === 'windows' || /^\/?[a-zA-Z]:(?:[\\/]|$)/.test(raw) || /^\/[a-zA-Z]:\//.test(base);

  if (!raw || raw === '~' || raw === '~/' || raw === '~\\') {
    return homePath && homePath !== '.' ? homePath : (isWin ? '/' : '.');
  }
  if (raw === '-') {
    return prevPath || base;
  }
  if (raw.startsWith('~/') || raw.startsWith('~\\')) {
    const rest = raw.slice(2);
    const resolvedHome = homePath && homePath !== '.' ? homePath : (isWin ? (base.startsWith('/') ? base : '/') : '/');
    return resolveTerminalPath(resolvedHome, rest, resolvedHome, prevPath, isWin ? 'windows' : os);
  }
  if (isWin) {
    if (raw === '/' || raw === '\\') return '/';
    let target = raw.replace(/\\/g, '/');
    if (/^\/?[a-zA-Z]:$/.test(target)) {
      const drive = target.replace(/^\//, '')[0].toUpperCase();
      return `/${drive}:/`;
    }
    if (/^\/?[a-zA-Z]:\//.test(target)) {
      const stripped = target.startsWith('/') ? target.slice(1) : target;
      const drive = stripped[0].toUpperCase();
      const parts = stripped.slice(2).split('/');
      const stack = [];
      for (const part of parts) {
        if (!part || part === '.') continue;
        if (part === '..') {
          if (stack.length) stack.pop();
        } else {
          stack.push(part);
        }
      }
      return stack.length ? `/${drive}:/${stack.join('/')}` : `/${drive}:/`;
    }
    // Relative path against Windows base (`/C:/...` or `/`)
    const normBase = base.replace(/\\/g, '/');
    if (/^\/[a-zA-Z]:(?:\/|$)/.test(normBase)) {
      const drive = normBase[1].toUpperCase();
      const baseParts = normBase.slice(3).split('/').filter(Boolean);
      const relParts = target.split('/');
      let escapedRoot = false;
      for (const part of relParts) {
        if (!part || part === '.') continue;
        if (part === '..') {
          if (baseParts.length) baseParts.pop();
          else escapedRoot = true;
        } else {
          escapedRoot = false;
          baseParts.push(part);
        }
      }
      if (escapedRoot && !baseParts.length) return '/';
      return baseParts.length ? `/${drive}:/${baseParts.join('/')}` : `/${drive}:/`;
    }
  }
  if (raw.startsWith('/')) {
    return normalizePosixPath(raw);
  }
  const combined = base === '/' ? `/${raw}` : `${base.replace(/\/+$/, '')}/${raw}`;
  return normalizePosixPath(combined);
}

export function normalizePosixPath(rawPath) {
  const s = String(rawPath || '/').trim();
  if (!s || s === '.') return '.';
  const isAbs = s.startsWith('/');
  const parts = s.split('/');
  const stack = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') {
      if (stack.length) stack.pop();
    } else {
      stack.push(part);
    }
  }
  if (isAbs) return stack.length ? `/${stack.join('/')}` : '/';
  return stack.join('/') || '.';
}

/**
 * Quotes a filename/path whenever it contains whitespace, quote/escape characters, or
 * command-chain/pipeline/glob metacharacters (`; & | < > $ ` ( ) { } [ ] * ? ! # ~`).
 * Prevents remote filenames from injecting extra commands via `splitCommandChain`.
 */
export function quoteTerminalArg(arg) {
  const s = String(arg || '');
  if (!s) return '""';
  if (/[\s"'\\;&|<>()$`*?[\]{}!#~]/.test(s)) {
    return `"${s.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  }
  return s;
}

function longestCommonPrefix(list) {
  if (!list.length) return '';
  let prefix = list[0];
  for (let i = 1; i < list.length; i += 1) {
    const item = list[i];
    let j = 0;
    const max = Math.min(prefix.length, item.length);
    while (j < max && prefix[j] === item[j]) j += 1;
    prefix = prefix.slice(0, j);
    if (!prefix) break;
  }
  return prefix;
}

/**
 * Analyzes what sits at the end of `input` (supporting chained `&&`, `;`, `|`, flags, modes,
 * and multi-level relative/absolute remote paths) so Tab completion knows whether to query a remote subdir.
 */
export function analyzeCompletionContext(input, cwd = '/', homePath = '.', prevPath = null) {
  const raw = String(input ?? '');
  // Locate the start of the active command segment after the last unquoted `&&`, `;`, or `|`
  let segStart = 0;
  let afterPipe = false;
  let inS = false;
  let inD = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (inS) { if (ch === '\'') inS = false; continue; }
    if (inD) { if (ch === '\\') { i += 1; continue; } if (ch === '"') inD = false; continue; }
    if (ch === '\\') { i += 1; continue; }
    if (ch === '\'') { inS = true; continue; }
    if (ch === '"') { inD = true; continue; }
    if (ch === '&' && raw[i + 1] === '&') {
      segStart = i + 2;
      afterPipe = false;
      i += 1;
    } else if (ch === ';') {
      segStart = i + 1;
      afterPipe = false;
    } else if (ch === '|' && raw[i + 1] !== '|') {
      segStart = i + 1;
      afterPipe = true;
    }
  }

function splitLastQuotedToken(str) {
  let inS = false;
  let inD = false;
  let lastSplit = -1;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (inS) {
      if (ch === '\'') inS = false;
      continue;
    }
    if (inD) {
      if (ch === '\\') { i += 1; continue; }
      if (ch === '"') inD = false;
      continue;
    }
    if (ch === '\\') { i += 1; continue; }
    if (ch === '\'') { inS = true; continue; }
    if (ch === '"') { inD = true; continue; }
    if (/\s/.test(ch)) lastSplit = i;
  }
  if (lastSplit < 0) return null;
  return { head: str.slice(0, lastSplit + 1), token: str.slice(lastSplit + 1) };
}

function unquoteCompletionToken(tok) {
  let s = String(tok || '');
  if (s.startsWith('"')) {
    s = s.slice(1);
    if (s.endsWith('"') && !s.endsWith('\\"')) s = s.slice(0, -1);
    return s.replace(/\\(["\\])/g, '$1');
  }
  if (s.startsWith('\'')) {
    s = s.slice(1);
    if (s.endsWith('\'')) s = s.slice(0, -1);
    return s;
  }
  return s.replace(/\\(.)/g, '$1');
}

  const segPrefix = raw.slice(0, segStart);
  const seg = raw.slice(segStart);
  const leadingWsMatch = seg.match(/^(\s*)/);
  const leadingWs = leadingWsMatch ? leadingWsMatch[1] : '';
  const body = seg.slice(leadingWs.length);

  // Explicit `! <shell>`
  if (body.startsWith('!')) {
    const afterBang = body.slice(1);
    const wsAfterBang = afterBang.match(/^(\s*)/)?.[1] || '';
    const inner = afterBang.slice(wsAfterBang.length);
    const splitInner = splitLastQuotedToken(inner);
    if (!inner || !splitInner) {
      return {
        kind: 'shell_cmd',
        head: `${segPrefix}${leadingWs}!${wsAfterBang || ' '}`,
        prefix: inner,
        lookupDir: null,
        dirPart: '',
        leafPrefix: inner,
      };
    }
    const head = `${segPrefix}${leadingWs}!${wsAfterBang}${splitInner.head}`;
    const unquoted = unquoteCompletionToken(splitInner.token);
    const slashIdx = unquoted.lastIndexOf('/');
    const dirPart = slashIdx >= 0 ? unquoted.slice(0, slashIdx + 1) : '';
    const leafPrefix = slashIdx >= 0 ? unquoted.slice(slashIdx + 1) : unquoted;
    const lookupDir = dirPart ? resolveTerminalPath(cwd, dirPart, homePath, prevPath) : cwd;
    return { kind: 'path', command: '!', head, prefix: unquoted, dirPart, leafPrefix, lookupDir, pathMode: 'any' };
  }

  // Empty or first token of segment
  const splitArg = splitLastQuotedToken(body);
  if (!body || !splitArg) {
    return {
      kind: afterPipe ? 'pipe_cmd' : 'command',
      head: `${segPrefix}${leadingWs}`,
      prefix: body,
      lookupDir: null,
      dirPart: '',
      leafPrefix: body,
    };
  }

  // Argument completion within segment (quote-aware so spaces inside `"my folder/"` work cleanly)
  const argHead = splitArg.head;
  const rawToken = splitArg.token;
  const fullHead = `${segPrefix}${leadingWs}${argHead}`;

  const prior = tokenizeCommandLine(argHead.trim()).tokens;
  const cmdName = (prior[0] || '').toLowerCase();
  const def = findTerminalCommand(cmdName);
  const argIndex = prior.length; // 1 = first arg after command

  if (afterPipe) {
    if (cmdName === 'grep' && rawToken.startsWith('-')) {
      return { kind: 'flag', command: 'grep', head: fullHead, prefix: rawToken, lookupDir: null };
    }
    return { kind: 'none', head: fullHead, prefix: rawToken, lookupDir: null };
  }

  if (def?.name === 'help' && argIndex === 1) {
    return { kind: 'help_arg', head: fullHead, prefix: rawToken, lookupDir: null };
  }
  if (def?.name === 'chmod' && argIndex === 1) {
    return { kind: 'chmod_mode', head: fullHead, prefix: rawToken, lookupDir: null };
  }
  if (def?.name === 'view' && argIndex === 1) {
    return { kind: 'view_arg', head: fullHead, prefix: rawToken, lookupDir: null };
  }
  if (def?.name === 'docker' && argIndex === 1) {
    return { kind: 'subcmd', command: 'docker', head: fullHead, prefix: rawToken, lookupDir: null };
  }
  if (def?.name === 'systemctl' && argIndex === 1) {
    return { kind: 'subcmd', command: 'systemctl', head: fullHead, prefix: rawToken, lookupDir: null };
  }
  if (rawToken.startsWith('-') && def?.flags?.length) {
    return { kind: 'flag', command: def.name, def, head: fullHead, prefix: rawToken, lookupDir: null };
  }

  // Multi-level remote path completion!
  const unquoted = unquoteCompletionToken(rawToken);
  const slashIdx = unquoted.lastIndexOf('/');
  const dirPart = slashIdx >= 0 ? unquoted.slice(0, slashIdx + 1) : '';
  const leafPrefix = slashIdx >= 0 ? unquoted.slice(slashIdx + 1) : unquoted;
  const lookupDir = dirPart ? resolveTerminalPath(cwd, dirPart, homePath, prevPath) : cwd;

  return {
    kind: 'path',
    command: def?.name || cmdName,
    pathMode: def?.pathMode || 'any',
    head: fullHead,
    prefix: unquoted,
    dirPart,
    leafPrefix,
    lookupDir,
  };
}

function formatPathCompletionToken(dirPart, name, isDir) {
  const joined = `${dirPart}${name}`;
  const quoted = quoteTerminalArg(joined);
  if (isDir) {
    return quoted.endsWith('"') ? `${quoted.slice(0, -1)}/"` : `${quoted}/`;
  }
  return `${quoted} `;
}

function isArchiveExt(name) {
  const l = String(name || '').toLowerCase();
  return ['.tar.gz', '.tgz', '.tar', '.zip'].some((ext) => l.endsWith(ext));
}

function isImageExt(name) {
  const l = String(name || '').toLowerCase();
  return ['.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.bmp', '.ico'].some((ext) => l.endsWith(ext));
}

/**
 * Builds rich completion candidates and longest-common-prefix replacement for an analyzed context.
 */
export function buildCompletionsForContext(ctx, entries = [], showHidden = false) {
  if (!ctx || ctx.kind === 'none') {
    return { replacement: null, candidates: [], ctx };
  }

  const lowerPref = String(ctx.prefix || '').toLowerCase();

  if (ctx.kind === 'command' || ctx.kind === 'help_arg') {
    const items = [];
    for (const def of FILE_TERMINAL_COMMANDS) {
      if (def.name === '!' && ctx.kind === 'command' && lowerPref) continue;
      if (def.name.startsWith(lowerPref)) {
        items.push({
          value: def.name,
          display: def.name,
          desc: def.summary,
          kind: 'command',
          insert: `${ctx.head}${def.name} `,
        });
      }
      if (ctx.kind === 'command' && lowerPref) {
        for (const al of def.aliases || []) {
          if (al !== './' && al !== '?' && al.startsWith(lowerPref) && !items.some((x) => x.value === al)) {
            items.push({
              value: al,
              display: al,
              desc: `${def.name} 别名 · ${def.summary}`,
              kind: 'command',
              insert: `${ctx.head}${al} `,
            });
          }
        }
      }
    }
    items.sort((a, b) => a.value.localeCompare(b.value));
    if (!items.length) return { replacement: null, candidates: [], ctx };
    if (items.length === 1) return { replacement: items[0].insert, candidates: items, ctx };
    const lcp = longestCommonPrefix(items.map((x) => x.value));
    const replacement = lcp.length > lowerPref.length ? `${ctx.head}${lcp}` : null;
    return { replacement, candidates: items, ctx };
  }

  if (ctx.kind === 'pipe_cmd') {
    const items = PIPE_COMMANDS
      .filter((p) => p.value.startsWith(lowerPref))
      .map((p) => ({
        value: p.value,
        display: p.value,
        desc: p.desc,
        kind: 'pipe',
        insert: `${ctx.head}${p.value} `,
      }));
    if (!items.length) return { replacement: null, candidates: [], ctx };
    if (items.length === 1) return { replacement: items[0].insert, candidates: items, ctx };
    const lcp = longestCommonPrefix(items.map((x) => x.value));
    return { replacement: lcp.length > lowerPref.length ? `${ctx.head}${lcp}` : null, candidates: items, ctx };
  }

  if (ctx.kind === 'shell_cmd') {
    const items = SHELL_SUGGESTIONS
      .filter((s) => s.value.toLowerCase().startsWith(lowerPref))
      .map((s) => ({
        value: s.value,
        display: s.value,
        desc: s.desc,
        kind: 'shell',
        insert: `${ctx.head}${s.value}`,
      }));
    if (!items.length) return { replacement: null, candidates: [], ctx };
    if (items.length === 1) return { replacement: items[0].insert, candidates: items, ctx };
    return { replacement: null, candidates: items, ctx };
  }

  if (ctx.kind === 'chmod_mode') {
    const items = CHMOD_PRESETS
      .filter((p) => p.value.startsWith(lowerPref) || p.value.replace(/^0/, '').startsWith(lowerPref))
      .map((p) => ({
        value: p.value,
        display: p.value,
        desc: p.desc,
        kind: 'mode',
        insert: `${ctx.head}${p.value} `,
      }));
    if (!items.length) return { replacement: null, candidates: [], ctx };
    if (items.length === 1) return { replacement: items[0].insert, candidates: items, ctx };
    return { replacement: null, candidates: items, ctx };
  }

  if (ctx.kind === 'view_arg') {
    const items = [
      { value: 'list', display: 'list', desc: '切换到详细列表视图', kind: 'mode', insert: `${ctx.head}list` },
      { value: 'grid', display: 'grid', desc: '切换到大图标视图', kind: 'mode', insert: `${ctx.head}grid` },
    ].filter((x) => x.value.startsWith(lowerPref));
    if (!items.length) return { replacement: null, candidates: [], ctx };
    if (items.length === 1) return { replacement: items[0].insert, candidates: items, ctx };
    return { replacement: null, candidates: items, ctx };
  }

  if (ctx.kind === 'subcmd') {
    const subs = ctx.command === 'docker'
      ? [
          { value: 'ps', desc: '列出全部 Docker 容器' },
          { value: 'logs', desc: '查看指定容器日志 (docker logs <容器名>)' },
        ]
      : [
          { value: 'status', desc: '查看指定服务状态 (systemctl status <unit>)' },
          { value: '--failed', desc: '检查异常服务' },
          { value: 'list', desc: '列出所有系统服务' },
        ];
    const items = subs
      .filter((s) => s.value.startsWith(lowerPref))
      .map((s) => ({
        value: s.value,
        display: s.value,
        desc: s.desc,
        kind: 'subcmd',
        insert: `${ctx.head}${s.value} `,
      }));
    if (!items.length) return { replacement: null, candidates: [], ctx };
    if (items.length === 1) return { replacement: items[0].insert, candidates: items, ctx };
    return { replacement: null, candidates: items, ctx };
  }

  if (ctx.kind === 'flag') {
    const flagDefs = ctx.command === 'grep'
      ? [
          { flag: '-i', desc: '不区分大小写匹配' },
          { flag: '-v', desc: '反向筛选（排除匹配行）' },
          { flag: '-c', desc: '仅统计匹配行数' },
        ]
      : (ctx.def?.flags || []);
    const items = flagDefs
      .filter((f) => f.flag.toLowerCase().startsWith(lowerPref))
      .map((f) => ({
        value: f.flag,
        display: f.flag,
        desc: f.desc,
        kind: 'flag',
        insert: `${ctx.head}${f.flag} `,
      }));
    if (!items.length) return { replacement: null, candidates: [], ctx };
    if (items.length === 1) return { replacement: items[0].insert, candidates: items, ctx };
    return { replacement: null, candidates: items, ctx };
  }

  // Multi-level remote path completion
  if (ctx.kind === 'path') {
    const leaf = String(ctx.leafPrefix || '');
    const lowerLeaf = leaf.toLowerCase();
    const includeHidden = showHidden || leaf.startsWith('.');
    let matched = (entries || []).filter((e) => {
      if (!e?.name) return false;
      if (!includeHidden && e.name.startsWith('.')) return false;
      return e.name.toLowerCase().startsWith(lowerLeaf);
    });

    if (ctx.pathMode === 'dir') {
      const dirsOnly = matched.filter((e) => e.is_dir);
      if (dirsOnly.length) matched = dirsOnly;
    } else if (ctx.pathMode === 'archive') {
      const pref = matched.filter((e) => e.is_dir || isArchiveExt(e.name));
      if (pref.length) matched = pref;
    } else if (ctx.pathMode === 'image') {
      const pref = matched.filter((e) => e.is_dir || isImageExt(e.name));
      if (pref.length) matched = pref;
    } else if (ctx.pathMode === 'script') {
      const pref = matched.filter((e) => e.is_dir || e.is_script || e.name.endsWith('.sh'));
      if (pref.length) matched = pref;
    }

    matched.sort((a, b) => {
      // Exact case prefix first, then directories before files, then natural name order
      const aExact = a.name.startsWith(leaf) ? 0 : 1;
      const bExact = b.name.startsWith(leaf) ? 0 : 1;
      if (aExact !== bExact) return aExact - bExact;
      if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
      return a.name.localeCompare(b.name, 'zh', { numeric: true, sensitivity: 'base' });
    });

    const items = matched.map((e) => ({
      value: e.is_dir ? `${ctx.dirPart}${e.name}/` : `${ctx.dirPart}${e.name}`,
      display: e.is_dir ? `${e.name}/` : e.name,
      desc: e.is_dir ? '文件夹' : (e.is_script ? '脚本' : `${e.mode_octal || ''} ${e.size != null ? `${e.size} B` : ''}`).trim(),
      kind: e.is_dir ? 'dir' : e.is_script ? 'script' : 'file',
      isDir: Boolean(e.is_dir),
      size: e.size,
      modeOctal: e.mode_octal,
      insert: `${ctx.head}${formatPathCompletionToken(ctx.dirPart, e.name, Boolean(e.is_dir))}`,
    }));

    if (!items.length) return { replacement: null, candidates: [], ctx };
    if (items.length === 1) return { replacement: items[0].insert, candidates: items, ctx };
    const lcp = longestCommonPrefix(matched.map((e) => e.name));
    const replacement = lcp.length > leaf.length
      ? `${ctx.head}${quoteTerminalArg(`${ctx.dirPart}${lcp}`)}`
      : null;
    return { replacement, candidates: items, ctx };
  }

  return { replacement: null, candidates: [], ctx };
}

/**
 * Convenience synchronous wrapper preserving backwards compatibility for simple single-dir completions.
 */
export function completeTerminalInput(input, entries = [], cwd = '/') {
  const ctx = analyzeCompletionContext(input, cwd);
  const res = buildCompletionsForContext(ctx, entries, false);
  return {
    replacement: res.replacement ?? String(input ?? ''),
    candidates: res.candidates.map((c) => c.display),
    items: res.candidates,
    kind: ctx.kind,
  };
}

/**
 * Fish-style inline ghost autosuggestion (checks recent history first, then single command/entry prefix).
 * Returns the full suggested string if it strictly extends `input`, otherwise `''`.
 */
export function computeGhostSuggestion(input, history = [], entries = [], cwd = '/') {
  const raw = String(input ?? '');
  if (!raw || raw.trim().length < 1) return '';

  // 1. Recent history match (most recent first)
  for (let i = history.length - 1; i >= 0; i -= 1) {
    const h = history[i];
    if (h && h.length > raw.length && h.startsWith(raw)) {
      return h;
    }
  }

  // 2. Top Tab completion candidate (only if it cleanly starts with raw)
  const ctx = analyzeCompletionContext(raw, cwd);
  if (ctx.kind === 'path' && ctx.lookupDir !== cwd) return '';
  const { candidates } = buildCompletionsForContext(ctx, entries, false);
  if (candidates.length) {
    const best = candidates[0].insert.trimEnd();
    if (best.length > raw.length && best.startsWith(raw)) {
      return best;
    }
  }
  return '';
}

/**
 * Evaluates whether a command is currently permitted on the active server + global security posture.
 */
export function getCommandPermissionState(cmdDef, srv, securitySettings = {}) {
  if (!cmdDef) return { allowed: true, tone: 'neutral', label: '内置' };
  const caps = srv?.capabilities || {};
  switch (cmdDef.permission) {
    case 'local':
      return { allowed: true, tone: 'neutral', label: '本地终端' };
    case 'sftp_read':
      return { allowed: true, tone: 'ok', label: '只读可用' };
    case 'diagnostics':
      return caps.allow_diagnostics
        ? { allowed: true, tone: 'ok', label: '诊断已开' }
        : {
            allowed: false,
            tone: 'warn',
            label: '需诊断权限',
            reason: '当前主机未开启「监控/日志/检索」权限（allow_diagnostics）',
          };
    case 'file_write':
      return caps.allow_file_write
        ? { allowed: true, tone: 'ok', label: '写入已开' }
        : {
            allowed: false,
            tone: 'warn',
            label: '需写入权限',
            reason: '当前主机处于只读模式，未开启「文件写入」权限（allow_file_write）',
          };
    case 'file_delete': {
      const globalDel = Boolean(securitySettings?.allow_remote_delete);
      const srvDel = Boolean(caps.allow_file_delete);
      if (globalDel && srvDel) {
        return { allowed: true, tone: 'err', label: '允许删除' };
      }
      if (!globalDel) {
        return {
          allowed: false,
          tone: 'warn',
          label: '删除已锁',
          reason: '远端删除总开关已关闭（点击顶部「删除已锁」可解锁）',
        };
      }
      return {
        allowed: false,
        tone: 'warn',
        label: '主机禁删',
        reason: '当前主机未开启「远端删除」权限（allow_file_delete）',
      };
    }
    case 'remote_exec': {
      const gExec = Boolean(securitySettings?.allow_remote_exec);
      const gInline = Boolean(securitySettings?.allow_inline_scripts);
      const sExec = Boolean(caps.allow_remote_exec);
      const needsInline = cmdDef.name === '!';
      if (gExec && sExec && (!needsInline || gInline)) {
        return { allowed: true, tone: 'ok', label: '执行已开' };
      }
      if (!gExec) {
        return {
          allowed: false,
          tone: 'warn',
          label: '全局禁执',
          reason: '需先在「安全」开启全局「允许远程脚本与命令执行」',
        };
      }
      if (needsInline && !gInline) {
        return {
          allowed: false,
          tone: 'warn',
          label: '禁用自由Shell',
          reason: '需先在「安全」开启「允许自定义动态脚本」',
        };
      }
      return {
        allowed: false,
        tone: 'warn',
        label: '需执行权限',
        reason: '当前主机未开启「远程脚本/命令执行」权限（allow_remote_exec）',
      };
    }
    default:
      return { allowed: true, tone: 'neutral', label: '可用' };
  }
}

/**
 * Filters command catalog by category and multi-term search query (Chinese + English).
 */
export function filterTerminalCommands(category = 'all', query = '') {
  const cat = category || 'all';
  const terms = String(query || '')
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);

  return FILE_TERMINAL_COMMANDS.filter((def) => {
    if (cat !== 'all' && cat !== 'recipes' && def.category !== cat) return false;
    if (!terms.length) return true;
    const haystack = [
      def.name,
      ...(def.aliases || []),
      def.syntax,
      def.summary,
      def.details,
      ...(def.flags || []).map((f) => `${f.flag} ${f.desc}`),
      ...(def.keywords || []),
      ...(def.examples || []).map((ex) => `${ex.cmd} ${ex.desc}`),
    ]
      .join(' ')
      .toLowerCase();
    return terms.every((t) => haystack.includes(t));
  });
}

/**
 * Filters practical scenario recipes by multi-term Chinese/English search query.
 */
export function filterTerminalRecipes(query = '') {
  const terms = String(query || '')
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  if (!terms.length) return FILE_TERMINAL_RECIPES;
  return FILE_TERMINAL_RECIPES.filter((r) => {
    const haystack = [
      r.title,
      r.desc,
      ...(r.tags || []),
      ...(r.steps || []).map((s) => `${s.label} ${s.cmd}`),
    ]
      .join(' ')
      .toLowerCase();
    return terms.every((t) => haystack.includes(t));
  });
}

/**
 * Returns live inline hint metadata for the user's active command segment.
 */
export function getInlineCommandHint(rawInput) {
  const chain = splitCommandChain(rawInput);
  const activeSeg = chain.length ? chain[chain.length - 1].segment : String(rawInput || '').trim();
  if (!activeSeg) return null;
  if (activeSeg.startsWith('!') || /^sh(?:\s+|$)/i.test(activeSeg)) {
    return { def: COMMAND_BY_NAME.get('!'), matches: [] };
  }
  const firstToken = activeSeg.split(/\s+/)[0].toLowerCase();
  const exact = findTerminalCommand(firstToken);
  if (exact) return { def: exact, matches: [] };
  if (!/\s/.test(activeSeg)) {
    const matches = FILE_TERMINAL_COMMANDS.filter(
      (c) =>
        c.name !== '!'
        && (c.name.startsWith(firstToken)
          || (c.aliases || []).some((a) => a !== './' && a.startsWith(firstToken))),
    ).slice(0, 6);
    if (matches.length) return { def: matches[0], matches };
  }
  return null;
}

/**
 * Materializes dynamic placeholders (`{{file}}`, `{{dir}}`, `{{target}}`) in command examples.
 */
export function resolveExampleCommand(cmdTemplate, context = {}) {
  const sampleFile = quoteTerminalArg(context.fileName || 'app.conf');
  const sampleDir = quoteTerminalArg(context.dirName || 'logs');
  const sampleTarget = quoteTerminalArg(context.targetName || context.fileName || context.dirName || 'app.conf');
  return String(cmdTemplate || '')
    .replaceAll('{{file}}', sampleFile)
    .replaceAll('{{dir}}', sampleDir)
    .replaceAll('{{target}}', sampleTarget);
}

/**
 * Suggests closest built-in command(s) for an unrecognized command name.
 */
export function suggestClosestCommands(unknownCmd) {
  const q = String(unknownCmd || '').trim().toLowerCase();
  if (!q) return [];
  const quickMap = {
    ll: 'ls',
    la: 'ls',
    dir: 'ls',
    cls: 'clear',
    del: 'rm',
    erase: 'rm',
    rd: 'rm',
    rmdir: 'rm',
    md: 'mkdir',
    copy: 'cp',
    move: 'mv',
    ren: 'rename',
    type: 'cat',
    more: 'cat',
    less: 'cat',
    open: 'edit',
    code: 'edit',
    search: 'find',
    rg: 'grep',
    zip: 'tar',
    gzip: 'tar',
    permissions: 'chmod',
    perm: 'chmod',
    hash: 'sha256',
    md5: 'sha256',
    ping: 'nc',
    telnet: 'nc',
    htop: 'free',
    net: 'ss',
    ports: 'ss',
    disk: 'df',
    mem: 'free',
    java: 'jps',
    jvm: 'jps',
    cron: 'crontab',
    cert: 'ssl',
    certs: 'ssl',
    https: 'ssl',
    firewall: 'ufw',
    iptables: 'ufw',
    big: 'bigfiles',
    large: 'bigfiles',
    bak: 'backups',
    backup: 'backups',
    version: 'backups',
    versions: 'backups',
    sec: 'audit',
    security: 'audit',
    svc: 'services',
    svcs: 'services',
    service: 'systemctl',
    syslog: 'journalctl',
    dmesg: 'journalctl',
    reload: 'refresh',
    attr: 'props',
    exit: 'list',
    quit: 'list',
  };
  if (quickMap[q]) {
    const hit = COMMAND_BY_NAME.get(quickMap[q]);
    return hit ? [hit] : [];
  }
  return FILE_TERMINAL_COMMANDS.filter(
    (c) =>
      c.name !== '!'
      && (c.name.includes(q)
        || q.includes(c.name)
        || (c.keywords || []).some((k) => k.toLowerCase().includes(q))),
  ).slice(0, 3);
}
