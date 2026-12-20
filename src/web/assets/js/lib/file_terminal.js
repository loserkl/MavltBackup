/**
 * Pure, zero-DOM command engine for the Remote SFTP & Server Ops File Terminal:
 * - Shell-style tokenizer, chained commands (`&&`, `;`), built-in pipelines (`| grep/head/tail/wc/sort`)
 * - Current-directory glob wildcard expansion (`*`, `?`)
 * - Full multi-level context-aware Tab completion (commands, flags, octal modes, pipes, relative/absolute dirs)
 * - Fish-style inline ghost autosuggestions from history & current entries
 * - Structured command-help catalog covering SFTP file ops, Linux server diagnostics, and audited Shell
 */

export const FILE_TERMINAL_CATEGORIES = [
  { key: 'all', label: '全部命令' },
  { key: 'nav', label: '浏览导航' },
  { key: 'inspect', label: '查看检索' },
  { key: 'write', label: '文件编辑' },
  { key: 'transfer', label: '打包传输' },
  { key: 'server', label: '服务器运维' },
  { key: 'safety', label: '删除与终端' },
  { key: 'shell', label: '远程 Shell' },
];

export const FILE_TERMINAL_COMMANDS = [
  // ---- 浏览导航 ----
  {
    name: 'ls',
    aliases: ['ll', 'la', 'dir'],
    category: 'nav',
    syntax: 'ls [-a] [-l] [-t] [-S] [-r] [路径或通配符]',
    summary: '列出当前或指定目录的文件与文件夹（支持 -lt/-lS/通配符）',
    details: '通过 SFTP 安全读取目录清单。支持 `-a` 显示隐藏文件、`-t` 按修改时间排序、`-S` 按大小排序、`-r` 倒序、`-C` 紧凑多列，并支持 `ls *.log` 通配符与 `| grep` 管道过滤。',
    permission: 'sftp_read',
    template: 'ls -la',
    quickRun: 'ls -la',
    flags: [
      { flag: '-la', desc: '详细列表含隐藏文件' },
      { flag: '-lt', desc: '按修改时间最新优先' },
      { flag: '-lS', desc: '按文件体积从大到小' },
      { flag: '-ltr', desc: '按时间升序（最新在最下）' },
      { flag: '-a', desc: '包含以 . 开头的隐藏项' },
      { flag: '-C', desc: '紧凑多列显示' },
    ],
    keywords: ['列表', '查看目录', '文件列表', '隐藏文件', '排序', 'list', 'll', 'la'],
    examples: [
      { cmd: 'ls -la', desc: '详细列出含隐藏文件', runnable: true },
      { cmd: 'ls -lt', desc: '按最新修改时间排序', runnable: true },
      { cmd: 'ls -lS', desc: '按体积从大到小排序', runnable: true },
      { cmd: 'ls *.log', desc: '通配符列出当前目录日志文件' },
    ],
  },
  {
    name: 'cd',
    aliases: [],
    category: 'nav',
    syntax: 'cd [路径 | .. | ~ | -]',
    summary: '切换当前工作目录（支持 Tab 多级路径补全与 && 连写）',
    details: '支持绝对路径、相对路径、`..` 返回上一级、`~` 返回默认目录、`cd -` 切回上一个目录，且支持 `cd /var/log && ls -lt` 连写。按 Tab 可实时补全远端多级子目录。',
    permission: 'sftp_read',
    template: 'cd ',
    pathMode: 'dir',
    keywords: ['进入目录', '切换路径', '上一级', '目录', 'chdir'],
    examples: [
      { cmd: 'cd ..', desc: '返回上一级目录', runnable: true },
      { cmd: 'cd -', desc: '切回刚才所在的目录', runnable: true },
      { cmd: 'cd ~', desc: '返回服务器默认目录', runnable: true },
      { cmd: 'cd /var/log && ls -lt', desc: '切换目录并按时间列出' },
    ],
  },
  {
    name: 'pwd',
    aliases: [],
    category: 'nav',
    syntax: 'pwd',
    summary: '显示当前所在远端目录的完整绝对路径',
    details: '输出当前工作目录路径，点击可直接复制。',
    permission: 'sftp_read',
    template: 'pwd',
    quickRun: 'pwd',
    keywords: ['当前路径', '工作目录', 'path'],
    examples: [
      { cmd: 'pwd', desc: '打印当前远端目录路径', runnable: true },
    ],
  },
  {
    name: 'tree',
    aliases: [],
    category: 'nav',
    syntax: 'tree [路径]',
    summary: '以树状层级展示目录结构',
    details: '按树状结构展示当前或指定目录下的子目录与文件，点击目录可直接进入。',
    permission: 'sftp_read',
    template: 'tree',
    quickRun: 'tree',
    pathMode: 'dir',
    keywords: ['目录树', '层级', '结构'],
    examples: [
      { cmd: 'tree', desc: '查看当前目录树结构', runnable: true },
      { cmd: 'tree {{dir}}', desc: '查看指定子目录结构' },
    ],
  },
  {
    name: 'pin',
    aliases: ['unpin'],
    category: 'nav',
    syntax: 'pin [路径] / unpin [路径]',
    summary: '固定或取消固定目录到左侧「我的收藏」',
    details: '省略路径时操作当前目录，方便高频目录一键直达。',
    permission: 'local',
    template: 'pin',
    quickRun: 'pin',
    pathMode: 'dir',
    keywords: ['收藏', '固定', '书签', '快速访问', 'bookmark'],
    examples: [
      { cmd: 'pin', desc: '收藏/取消收藏当前目录', runnable: true },
      { cmd: 'pin /var/log/nginx', desc: '收藏指定目录' },
    ],
  },

  // ---- 查看检索 ----
  {
    name: 'cat',
    aliases: ['type'],
    category: 'inspect',
    syntax: 'cat <文件路径> [| grep/head/tail/wc]',
    summary: '在终端查看远端文本文件（支持管道过滤）',
    details: '纯 SFTP 读取（上限 2 MB），支持 `cat app.conf | grep port` 或 `cat app.log | wc -l`。自动拦截 `/etc/shadow` 等敏感文件，大日志请用 `tail`。',
    permission: 'sftp_read',
    template: 'cat ',
    needsTarget: 'file',
    pathMode: 'file',
    keywords: ['查看文件', '读取', '文本', '内容', 'read', 'view'],
    examples: [
      { cmd: 'cat {{file}}', desc: '查看文件内容' },
      { cmd: 'cat {{file}} | grep -i error', desc: '读取并过滤包含 error 的行' },
      { cmd: 'cat {{file}} | wc -l', desc: '统计文件总行数' },
    ],
  },
  {
    name: 'head',
    aliases: [],
    category: 'inspect',
    syntax: 'head [-n 行数] <文件路径>',
    summary: '查看文本文件的前 N 行（默认 20 行）',
    details: '快速预览配置文件或日志开头，行数支持 1–500 行，也可作为管道末端 `... | head -n 20` 使用。',
    permission: 'sftp_read',
    template: 'head -n 30 ',
    needsTarget: 'file',
    pathMode: 'file',
    flags: [
      { flag: '-n 20', desc: '前 20 行' },
      { flag: '-n 50', desc: '前 50 行' },
      { flag: '-n 100', desc: '前 100 行' },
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
    summary: '查看大文件或日志尾部（-f 开启实时追踪，支持 | grep）',
    details: '无需下载全文件即可读取最后 10–1000 行；附带 `-f` 会打开实时追踪窗口（每 3 秒自动刷新）；也支持 `tail -n 200 app.log | grep ERROR`。',
    permission: 'diagnostics',
    template: 'tail -n 100 ',
    needsTarget: 'file',
    pathMode: 'file',
    flags: [
      { flag: '-n 100', desc: '最后 100 行' },
      { flag: '-n 200', desc: '最后 200 行' },
      { flag: '-n 500', desc: '最后 500 行' },
      { flag: '-f', desc: '打开实时追踪窗口' },
    ],
    keywords: ['日志', '末尾', '追踪', '实时日志', 'log'],
    examples: [
      { cmd: 'tail -n 100 {{file}}', desc: '查看文件最后 100 行' },
      { cmd: 'tail -n 200 {{file}} | grep -i error', desc: '尾部日志过滤异常行' },
      { cmd: 'tail -f {{file}}', desc: '打开实时追踪窗口（每 3 秒刷新）' },
    ],
  },
  {
    name: 'stat',
    aliases: [],
    category: 'inspect',
    syntax: 'stat [-e] <路径>',
    summary: '查看文件或目录的详细属性（权限、大小、时间、链接）',
    details: '默认纯 SFTP 读取；加 `-e`（需诊断权限）额外计算文件 SHA-256 或目录总占用（du -sh）。',
    permission: 'sftp_read',
    template: 'stat ',
    needsTarget: 'any',
    flags: [{ flag: '-e', desc: '附加计算 SHA-256 或目录总占用' }],
    keywords: ['属性', '详情', '权限', '元数据', 'inode'],
    examples: [
      { cmd: 'stat {{target}}', desc: '查看基本属性元数据' },
      { cmd: 'stat -e {{target}}', desc: '查看属性并计算 SHA-256 / 目录占用' },
    ],
  },
  {
    name: 'du',
    aliases: [],
    category: 'inspect',
    syntax: 'du [-h] [目录路径]',
    summary: '统计当前或指定目录的磁盘占用（du -sh / 子目录排行）',
    details: '省略路径统计当前目录总占用；带 `-d` 或 `--top` 会运行子目录空间占用 Top 25 排行。',
    permission: 'diagnostics',
    template: 'du .',
    quickRun: 'du .',
    pathMode: 'dir',
    flags: [
      { flag: '-sh', desc: '统计目录总占用' },
      { flag: '--top', desc: '子目录空间占用排行 Top 25' },
    ],
    keywords: ['空间', '占用', '磁盘', '大小', '容量', 'size'],
    examples: [
      { cmd: 'du .', desc: '统计当前目录总占用', runnable: true },
      { cmd: 'du --top', desc: '查看当前目录下各子目录占用排行', runnable: true },
      { cmd: 'du {{dir}}', desc: '统计指定子目录占用' },
    ],
  },
  {
    name: 'sha256',
    aliases: ['sha256sum'],
    category: 'inspect',
    syntax: 'sha256 <文件路径>',
    summary: '在远端直接计算文件的 SHA-256 校验值',
    details: '无需下载大文件即可校验完整性，输出支持点击一键复制。',
    permission: 'diagnostics',
    template: 'sha256 ',
    needsTarget: 'file',
    pathMode: 'file',
    keywords: ['哈希', '校验', '摘要', 'hash', 'checksum'],
    examples: [
      { cmd: 'sha256 {{file}}', desc: '计算文件 SHA-256 指纹' },
    ],
  },
  {
    name: 'wc',
    aliases: [],
    category: 'inspect',
    syntax: 'wc [-l|-w|-c] <文件路径>',
    summary: '统计文本文件的行数、词数与字节数',
    details: '也可用于管道末尾（如 `cat app.log | grep ERROR | wc -l`）。',
    permission: 'sftp_read',
    template: 'wc -l ',
    needsTarget: 'file',
    pathMode: 'file',
    flags: [
      { flag: '-l', desc: '仅统计行数' },
      { flag: '-w', desc: '仅统计词数' },
      { flag: '-c', desc: '仅统计字节数' },
    ],
    keywords: ['行数', '统计', '字数', 'count'],
    examples: [
      { cmd: 'wc -l {{file}}', desc: '统计文件总行数' },
    ],
  },
  {
    name: 'find',
    aliases: [],
    category: 'inspect',
    syntax: 'find <文件名关键词> [起始目录]',
    summary: '按文件名递归查找匹配的文件与文件夹（最多 5 层）',
    details: '在当前或指定目录下不区分大小写匹配文件名（上限 120 条），命中结果可直接点击定位、编辑或下载。',
    permission: 'diagnostics',
    template: 'find ',
    keywords: ['查找', '搜索文件', '搜名', '递归', 'search'],
    examples: [
      { cmd: 'find .conf', desc: '在当前目录查找所有 .conf 文件' },
      { cmd: 'find backup /var/backups', desc: '在指定目录下查找含 backup 的文件' },
    ],
  },
  {
    name: 'grep',
    aliases: [],
    category: 'inspect',
    syntax: 'grep <内容关键词> [起始目录]',
    summary: '在当前目录文本文件中全文检索关键词（亦支持管道 | grep）',
    details: '以固定字符串安全检索（自动跳过二进制文件、.git/node_modules 与敏感系统文件，输出自动脱敏），最多返回 100 处命中。',
    permission: 'diagnostics',
    template: 'grep ',
    keywords: ['内容搜索', '搜内容', '全文检索', '关键字', '日志检索'],
    examples: [
      { cmd: 'grep ERROR', desc: '在当前目录全文检索 ERROR' },
      { cmd: 'grep "server_name" /etc/nginx', desc: '在指定目录检索配置项' },
    ],
  },
  {
    name: 'preview',
    aliases: ['img'],
    category: 'inspect',
    syntax: 'preview <图片路径>',
    summary: '在线弹窗预览远端图片文件',
    details: '支持 PNG / JPG / GIF / WebP / SVG / ICO 等常见图片格式在线预览与尺寸查看。',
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
    summary: '在在线代码编辑器中打开或新建远端文件（含 Diff 与备份）',
    details: '比传统终端 vi 更顺手：支持行号、查找替换、保存前自动备份、修改对比（Diff）及 Nginx/SSH/JSON/YAML 语法校验；文件不存在时自动以新建模式打开。',
    permission: 'sftp_read',
    template: 'edit ',
    needsTarget: 'file',
    pathMode: 'file',
    keywords: ['编辑', '修改', '新建文件', '脚本', '配置', 'editor', 'vi', 'vim', 'nano'],
    examples: [
      { cmd: 'vim {{file}}', desc: '用在线编辑器打开文件' },
      { cmd: 'edit backup.sh', desc: '新建或编辑 Shell 脚本' },
    ],
  },
  {
    name: 'mkdir',
    aliases: ['md'],
    category: 'write',
    syntax: 'mkdir <目录名...>',
    summary: '在当前或指定路径下新建文件夹',
    details: '支持一次传入多个目录名，也支持 `mkdir logs && cd logs` 连写。',
    permission: 'file_write',
    template: 'mkdir ',
    keywords: ['新建文件夹', '创建目录', '文件夹'],
    examples: [
      { cmd: 'mkdir backups', desc: '在当前目录创建 backups 文件夹' },
      { cmd: 'mkdir test && cd test', desc: '创建目录并立即进入' },
    ],
  },
  {
    name: 'touch',
    aliases: [],
    category: 'write',
    syntax: 'touch <文件名>',
    summary: '创建一个新的空文本文件（不会覆盖已有文件）',
    details: '安全防覆写：若目标文件已存在则会提醒改用 `edit`，避免误清空已有配置。',
    permission: 'file_write',
    template: 'touch ',
    keywords: ['新建文件', '空文件', '创建'],
    examples: [
      { cmd: 'touch notes.txt', desc: '创建空文本文件 notes.txt' },
    ],
  },
  {
    name: 'cp',
    aliases: ['copy'],
    category: 'write',
    syntax: 'cp <源路径或通配符...> <目标目录>',
    summary: '服务端直接复制文件或文件夹到目标目录（支持通配符）',
    details: '零下载流量在服务端完成复制；支持 `cp *.conf ./backup` 通配符；目标同名时自动追加 `_copy` 防止覆盖。',
    permission: 'file_write',
    template: 'cp ',
    needsTarget: 'any',
    keywords: ['复制', '拷贝', '备份文件'],
    examples: [
      { cmd: 'cp {{target}} /tmp', desc: '复制到 /tmp 目录' },
      { cmd: 'cp *.conf ./backup', desc: '通配符批量复制到子目录' },
    ],
  },
  {
    name: 'mv',
    aliases: ['move'],
    category: 'write',
    syntax: 'mv <源路径或通配符...> <目标路径或目录>',
    summary: '移动文件/文件夹，或对单个项目重命名',
    details: '若目标为已存在目录则移入该目录（同名不覆盖）；单个源且目标非目录时执行重命名。关键系统根目录受保护。',
    permission: 'file_write',
    template: 'mv ',
    needsTarget: 'any',
    keywords: ['移动', '重命名', '剪切', '改名'],
    examples: [
      { cmd: 'mv old.conf new.conf', desc: '重命名单个文件' },
      { cmd: 'mv {{target}} ./archive', desc: '移动到 archive 子目录' },
    ],
  },
  {
    name: 'rename',
    aliases: ['ren'],
    category: 'write',
    syntax: 'rename <原名称或路径> <新名称>',
    summary: '重命名同目录下的单个文件或文件夹',
    details: '明确执行同目录改名操作，防止意外跨目录移动。',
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
    summary: '修改单个或多个文件/目录的权限（支持 Tab 推荐权限与通配符）',
    details: '输入 `chmod ` 后按 Tab 可快速选择常用权限（`0755` / `0644` / `0600` / `0700`），支持 `chmod 0755 *.sh` 批量设置。',
    permission: 'file_write',
    template: 'chmod 0755 ',
    needsTarget: 'any',
    keywords: ['权限', '模式', '可执行', 'mode', 'rwx', '0755', '0644'],
    examples: [
      { cmd: 'chmod 0755 {{target}}', desc: '设为可执行（脚本或目录）' },
      { cmd: 'chmod 0755 *.sh', desc: '批量给当前目录脚本添加执行权限' },
      { cmd: 'chmod 0600 secret.env', desc: '设为仅所有者可读写的私密权限' },
    ],
  },

  // ---- 打包传输 ----
  {
    name: 'tar',
    aliases: ['archive', 'pack'],
    category: 'transfer',
    syntax: 'tar <归档名.tar.gz> <文件或目录1> [更多项...]',
    summary: '在服务端将指定文件或目录打包压缩为 .tar.gz',
    details: '在当前目录直接打包，零下载流量，支持通配符（如 `tar logs.tar.gz *.log`），不会覆盖已有同名压缩包。',
    permission: 'file_write',
    template: 'tar archive.tar.gz ',
    needsTarget: 'any',
    keywords: ['压缩', '打包', '归档', 'gzip', 'tgz'],
    examples: [
      { cmd: 'tar backup.tar.gz {{target}}', desc: '将目标打包为 backup.tar.gz' },
      { cmd: 'tar logs.tar.gz *.log', desc: '通配符打包所有日志文件' },
    ],
  },
  {
    name: 'extract',
    aliases: ['untar', 'unzip'],
    category: 'transfer',
    syntax: 'extract <压缩包路径> [目标目录]',
    summary: '安全校验并在线解压 .tar.gz / .tgz / .tar / .zip',
    details: '解压前先在服务端执行完整 Zip-Slip / Tar-Slip 路径与符号链接安全校验；省略目标目录时自动解压到不冲突的同名子目录。',
    permission: 'file_write',
    template: 'extract ',
    needsTarget: 'file',
    pathMode: 'archive',
    keywords: ['解压', '解包', '压缩包', 'zip', 'tar'],
    examples: [
      { cmd: 'extract app.tar.gz', desc: '安全校验并解压到同名子目录' },
      { cmd: 'extract app.zip ./unpacked', desc: '解压到指定子目录' },
    ],
  },
  {
    name: 'download',
    aliases: ['get'],
    category: 'transfer',
    syntax: 'download <路径或通配符...>',
    summary: '下载单个文件，或将目录/多项流式打包下载到本地',
    details: '比传统 SSH 更便捷：直接流式拉取到本机浏览器下载，右下角显示实时速度与进度，零远端临时文件。',
    permission: 'sftp_read',
    template: 'download ',
    needsTarget: 'any',
    keywords: ['下载', '拉取', '导出', '流式下载'],
    examples: [
      { cmd: 'download {{target}}', desc: '下载单个文件或打包下载目录' },
      { cmd: 'download *.log', desc: '打包下载当前目录所有 .log 文件' },
    ],
  },
  {
    name: 'upload',
    aliases: ['put'],
    category: 'transfer',
    syntax: 'upload [-d]',
    summary: '上传本机文件或整个文件夹（-d）到当前目录，亦支持直接拖入终端',
    details: '也可直接将桌面文件/文件夹拖拽到终端窗口上传，默认不限制单文件大小（可在安全中心 → 存储与并发自定义上限），支持流式上传、实时进度与断点取消。',
    permission: 'file_write',
    template: 'upload',
    quickRun: 'upload',
    flags: [{ flag: '-d', desc: '上传整个本地文件夹' }],
    keywords: ['上传', '发送', '推文件', '文件夹上传'],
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
    summary: '安全审计并执行指定的远端 Shell 脚本',
    details: '执行前静态高危审计、自动 `cd` 到脚本目录、密码输出脱敏并经二次验证。',
    permission: 'remote_exec',
    template: 'run ',
    needsTarget: 'file',
    pathMode: 'script',
    keywords: ['执行脚本', '运行', 'bash', 'shell', 'script'],
    examples: [
      { cmd: 'run backup.sh', desc: '安全审计并执行 backup.sh' },
      { cmd: './deploy.sh --check', desc: '带参数执行当前目录脚本' },
    ],
  },

  // ---- 服务器运维（只读诊断开箱即用，无需开启远程自由 Shell） ----
  {
    name: 'df',
    aliases: [],
    category: 'server',
    syntax: 'df [-h | -ih]',
    summary: '查看服务器磁盘分区空间（-h）或 Inode 使用率（-ih）',
    details: '像正常 Linux 服务器一样直接执行！仅需主机开启「诊断查询」权限，默认只读安全运行，无需二次验证。',
    permission: 'diagnostics',
    template: 'df -h',
    quickRun: 'df -h',
    flags: [
      { flag: '-h', desc: '人类可读磁盘空间使用率' },
      { flag: '-ih', desc: '查看磁盘 Inode 使用情况' },
    ],
    keywords: ['磁盘', '分区', '空间', '容量', 'inode', 'disk'],
    examples: [
      { cmd: 'df -h', desc: '查看各挂载分区磁盘使用率', runnable: true },
      { cmd: 'df -ih', desc: '查看分区 Inode 使用率', runnable: true },
    ],
  },
  {
    name: 'free',
    aliases: ['top'],
    category: 'server',
    syntax: 'free -h',
    summary: '查看服务器内存使用概况与高内存进程 Top 15',
    details: '只读诊断命令，同时输出 `free -h` 与内存占用前 15 进程，支持 `| grep` 过滤。',
    permission: 'diagnostics',
    template: 'free -h',
    quickRun: 'free -h',
    keywords: ['内存', 'mem', 'ram', 'oom', 'top'],
    examples: [
      { cmd: 'free -h', desc: '查看内存与高占用进程', runnable: true },
    ],
  },
  {
    name: 'ps',
    aliases: ['jps'],
    category: 'server',
    syntax: 'ps [aux] [| grep 进程名]  /  jps',
    summary: '查看服务器运行进程排行（支持 | grep 过滤，jps 查看 Java 进程）',
    details: '只读安全查询 CPU 排行前 60 进程；输入 `jps` 查看运行中的 Java 进程与监听端口。',
    permission: 'diagnostics',
    template: 'ps aux',
    quickRun: 'ps aux',
    keywords: ['进程', 'java', 'cpu', 'pid', 'process'],
    examples: [
      { cmd: 'ps aux', desc: '查看高占用进程总览', runnable: true },
      { cmd: 'ps aux | grep nginx', desc: '筛选 nginx 相关进程' },
      { cmd: 'jps', desc: '查看 Java 进程与监听端口', runnable: true },
    ],
  },
  {
    name: 'ss',
    aliases: ['netstat', 'lsof'],
    category: 'server',
    syntax: 'ss [-tulpn | -s] [| grep 端口]',
    summary: '查看监听端口（-tulpn）或 TCP 连接统计（-s）',
    details: '排查端口占用与连接数飙升必备，支持 `ss -tulpn | grep 8080`。',
    permission: 'diagnostics',
    template: 'ss -tulpn',
    quickRun: 'ss -tulpn',
    flags: [
      { flag: '-tulpn', desc: '本机所有监听端口与进程' },
      { flag: '-s', desc: '网络连接状态汇总统计' },
    ],
    keywords: ['端口', '监听', '网络', '连接', 'tcp', 'port'],
    examples: [
      { cmd: 'ss -tulpn', desc: '查看本机监听端口', runnable: true },
      { cmd: 'ss -s', desc: '查看网络连接状态统计', runnable: true },
      { cmd: 'ss -tulpn | grep 80', desc: '筛选含 80 的监听端口' },
    ],
  },
  {
    name: 'uptime',
    aliases: ['uname', 'date', 'id'],
    category: 'server',
    syntax: 'uptime / uname -a / id / date',
    summary: '查看服务器内核版本、负载、运行时长、当前用户与系统时间',
    details: '只读安全查询，快速确认当前登录主机身份、系统版本与平均负载。',
    permission: 'diagnostics',
    template: 'uptime',
    quickRun: 'uptime',
    keywords: ['负载', '内核', '系统时间', '用户', 'load', 'kernel'],
    examples: [
      { cmd: 'uptime', desc: '查看内核、负载、用户与时间', runnable: true },
    ],
  },
  {
    name: 'docker',
    aliases: [],
    category: 'server',
    syntax: 'docker ps  |  docker logs [-n 行数] <容器名>',
    summary: '查看 Docker 容器运行状态或快速拉取指定容器日志',
    details: '只读诊断操作：`docker ps` 查看容器列表，`docker logs <容器名>` 查看尾部日志（支持 `| grep` 过滤）。',
    permission: 'diagnostics',
    template: 'docker ps',
    quickRun: 'docker ps',
    keywords: ['容器', '镜像', 'docker日志', 'container'],
    examples: [
      { cmd: 'docker ps', desc: '查看全部 Docker 容器状态', runnable: true },
      { cmd: 'docker logs app-web', desc: '查看指定容器最近 120 行日志' },
      { cmd: 'docker logs -n 200 app-web | grep -i error', desc: '检索容器错误日志' },
    ],
  },
  {
    name: 'systemctl',
    aliases: ['service'],
    category: 'server',
    syntax: 'systemctl [status <服务名> | --failed | list]',
    summary: '检查 systemd 系统服务状态、异常服务或服务清单',
    details: '只读诊断操作：支持 `systemctl status nginx`、`systemctl --failed`、`systemctl list`（支持 `| grep` 过滤）。',
    permission: 'diagnostics',
    template: 'systemctl --failed',
    quickRun: 'systemctl --failed',
    keywords: ['服务', '守护进程', 'systemd', 'nginx', 'mysql', 'redis'],
    examples: [
      { cmd: 'systemctl --failed', desc: '检查所有异常系统服务', runnable: true },
      { cmd: 'systemctl status nginx', desc: '查看 nginx 服务详细状态' },
      { cmd: 'systemctl list | grep active', desc: '列出活跃系统服务' },
    ],
  },
  {
    name: 'ip',
    aliases: ['ifconfig'],
    category: 'server',
    syntax: 'ip a',
    summary: '查看服务器网卡地址与路由表',
    details: '只读查看 `ip -br addr` 与 `ip route`，隐私模式下自动遮罩 IP。',
    permission: 'diagnostics',
    template: 'ip a',
    quickRun: 'ip a',
    keywords: ['网卡', '路由', '网络接口', 'network'],
    examples: [
      { cmd: 'ip a', desc: '查看网卡与路由信息', runnable: true },
    ],
  },
  {
    name: 'nginx',
    aliases: [],
    category: 'server',
    syntax: 'nginx -t',
    summary: '校验服务器 Nginx / Caddy 配置语法',
    details: '只读语法测试，修改完配置文件后可直接在终端输入 `nginx -t` 验证。',
    permission: 'diagnostics',
    template: 'nginx -t',
    quickRun: 'nginx -t',
    keywords: ['配置校验', '语法检查', 'caddy', 'web'],
    examples: [
      { cmd: 'nginx -t', desc: '执行 Nginx 配置语法校验', runnable: true },
    ],
  },
  {
    name: 'journalctl',
    aliases: ['crontab', 'last', 'ufw', 'nc'],
    category: 'server',
    syntax: 'journalctl | crontab -l | last | ufw status | nc <主机:端口>',
    summary: '快捷运维检查：系统日志、定时任务、SSH 登录记录、防火墙与端口拨测',
    details: '`journalctl` 查看近 80 行系统日志；`crontab -l` 查看定时任务；`last` 查看近期 SSH 登录；`ufw status` 查看防火墙；`nc 127.0.0.1:3306` 执行远端 TCP 连通性拨测。',
    permission: 'diagnostics',
    template: 'journalctl',
    quickRun: 'journalctl',
    keywords: ['系统日志', '定时任务', '登录记录', '防火墙', '拨测', 'telnet', 'ping'],
    examples: [
      { cmd: 'journalctl', desc: '查看近期系统日志 (80 行)', runnable: true },
      { cmd: 'crontab -l', desc: '查看当前用户定时任务与 /etc/cron.d', runnable: true },
      { cmd: 'last', desc: '查看近期 SSH 登录记录', runnable: true },
      { cmd: 'ufw status', desc: '查看防火墙规则状态', runnable: true },
      { cmd: 'nc 127.0.0.1:3306', desc: '测试远端 TCP 端口连通性' },
    ],
  },

  // ---- 删除与终端 ----
  {
    name: 'rm',
    aliases: ['del', 'delete'],
    category: 'safety',
    syntax: 'rm [-r] <路径或通配符...>',
    summary: '删除远端文件或目录（受防误删总开关与鼠标二次确认保护）',
    details: '需同时开启顶部「允许删除」总开关与当前服务器删除权限；删除确认弹窗禁用回车防误触；关键系统目录受永久硬保护。删除目录加 `-r`。',
    permission: 'file_delete',
    template: 'rm ',
    needsTarget: 'any',
    flags: [
      { flag: '-r', desc: '递归删除目录及其内容' },
      { flag: '-rf', desc: '递归删除（仍受安全确认保护）' },
    ],
    keywords: ['删除', '移除', '清理', '防误删'],
    examples: [
      { cmd: 'rm old.log', desc: '删除单个文件（需确认与验证）' },
      { cmd: 'rm -r temp_dir', desc: '递归删除目录（需确认与验证）' },
    ],
  },
  {
    name: 'info',
    aliases: ['whoami', 'env', 'status'],
    category: 'safety',
    syntax: 'info',
    summary: '查看当前服务器连接信息、目录边界与各项权限状态',
    details: '快速诊断为什么某条命令被拦截：一目了然展示 SFTP 只读、诊断查询、文件写入、远端删除、远程 Shell 及限定目录状态。',
    permission: 'local',
    template: 'info',
    quickRun: 'info',
    keywords: ['权限', '状态', '服务器信息', '连接', 'capabilities'],
    examples: [
      { cmd: 'info', desc: '显示当前主机与权限矩阵', runnable: true },
    ],
  },
  {
    name: 'history',
    aliases: [],
    category: 'safety',
    syntax: 'history [关键词]',
    summary: '查看或检索本次会话命令历史（终端内按 Ctrl+R 实时反向搜索）',
    details: '命令历史仅保存在内存中，锁屏或退出后自动清除（S2 安全策略）。按 `Ctrl+R` 可像 bash/zsh 一样实时反向模糊检索历史命令。',
    permission: 'local',
    template: 'history',
    quickRun: 'history',
    keywords: ['历史', '记录', '最近命令', 'ctrl+r'],
    examples: [
      { cmd: 'history', desc: '列出当前服务器命令历史', runnable: true },
      { cmd: 'history chmod', desc: '筛选含 chmod 的历史命令' },
    ],
  },
  {
    name: 'clear',
    aliases: ['cls'],
    category: 'safety',
    syntax: 'clear',
    summary: '清空当前终端屏幕输出（快捷键 Ctrl+L）',
    details: '仅清空屏幕显示内容，不影响当前目录与命令历史。',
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
    summary: '从终端模式切换回可视化列表或图标视图',
    details: '保留当前服务器与工作目录，瞬间切回资源管理器视图。',
    permission: 'local',
    template: 'view list',
    keywords: ['视图', '切换', '列表', '图标', '界面'],
    examples: [
      { cmd: 'list', desc: '切换到详细列表视图', runnable: true },
      { cmd: 'grid', desc: '切换到大图标视图', runnable: true },
    ],
  },
  {
    name: 'help',
    aliases: ['?', 'man'],
    category: 'safety',
    syntax: 'help [命令名]',
    summary: '显示所有文件终端命令总览，或查看指定命令详细用法',
    details: '输入 `help ` 后按 Tab 可浏览全部命令；也可按 `F1` 或点击「命令帮助」展开交互手册一键填入/执行。',
    permission: 'local',
    template: 'help',
    quickRun: 'help',
    keywords: ['帮助', '手册', '命令列表', '用法', '指南'],
    examples: [
      { cmd: 'help', desc: '列出全部可用命令总览', runnable: true },
      { cmd: 'help chmod', desc: '查看 chmod 的详细参数与示例', runnable: true },
      { cmd: 'help docker', desc: '查看 docker 诊断用法', runnable: true },
    ],
  },

  // ---- 远程 Shell ----
  {
    name: '!',
    aliases: ['sh'],
    category: 'shell',
    syntax: '! <Linux 运维命令>  (或直接输入系统命令)',
    summary: '在当前目录执行受审计的任意远端 Linux Shell 命令',
    details: '自动 `cd` 到当前目录执行，经过严格高危命令审计（拦截删除/重定向覆写/反弹 Shell/嵌套解释器等）与敏感信息脱敏。需在安全中心开启「允许远程执行 + 允许自定义脚本」并在本主机开启「远程执行」。',
    permission: 'remote_exec',
    template: '! ',
    keywords: ['shell', 'bash', 'linux', '自定义命令', '直通', 'awk', 'sed', 'git'],
    examples: [
      { cmd: '! du -sh * 2>/dev/null | sort -hr | head -n 15', desc: '统计当前目录下各子项体积排行' },
      { cmd: '! ls -lhS | head -n 20', desc: '按文件体积从大到小排序查看' },
      { cmd: '! git status -s', desc: '查看当前目录 Git 状态' },
      { cmd: '! wc -l {{file}}', desc: '统计文件总行数' },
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
  { value: 'grep', desc: '按关键词过滤输出行 (grep [-i] [-v] 关键词)' },
  { value: 'head', desc: '只保留前 N 行 (head -n 20)' },
  { value: 'tail', desc: '只保留最后 N 行 (tail -n 20)' },
  { value: 'wc', desc: '统计行数/词数/字节 (wc -l)' },
  { value: 'sort', desc: '对输出行排序 (sort [-r])' },
];

const SHELL_SUGGESTIONS = [
  { value: 'df -h', desc: '查看磁盘分区使用率' },
  { value: 'du -sh * 2>/dev/null | sort -hr | head -n 15', desc: '子目录占用排行' },
  { value: 'free -h', desc: '查看内存与 Swap' },
  { value: 'ls -lhS | head -n 20', desc: '按体积排序当前文件' },
  { value: 'ps aux --sort=-%cpu | head -n 20', desc: '高 CPU 进程排行' },
  { value: 'ss -tulpn', desc: '监听端口列表' },
  { value: 'git status -s', desc: '查看 Git 变更' },
  { value: 'uptime', desc: '查看系统负载与运行时间' },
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
      const needle = ignoreCase ? pat.toLowerCase() : pat;
      const matched = lines.filter((l) => {
        const hay = ignoreCase ? l.toLowerCase() : l;
        const hit = hay.includes(needle);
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
 * Resolves a POSIX path relative to `cwd`, normalizing `.` and `..` segments cleanly.
 */
export function resolveTerminalPath(cwd, rawTarget, homePath = '.', prevPath = null) {
  const base = String(cwd || '/').trim() || '/';
  const raw = String(rawTarget ?? '').trim();

  if (!raw || raw === '~' || raw === '~/') {
    return homePath || '.';
  }
  if (raw === '-') {
    return prevPath || base;
  }
  if (raw.startsWith('~/')) {
    const h = homePath && homePath !== '.' ? homePath : '/';
    return normalizePosixPath(`${h.replace(/\/+$/, '')}/${raw.slice(2)}`);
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
 * Quotes a filename/path only when it contains whitespace or quote characters.
 */
export function quoteTerminalArg(arg) {
  const s = String(arg || '');
  if (!s) return '""';
  if (/[\s"'\\]/.test(s)) {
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
    if (!inner || !/\s/.test(inner)) {
      return {
        kind: 'shell_cmd',
        head: `${segPrefix}${leadingWs}!${wsAfterBang || ' '}`,
        prefix: inner,
        lookupDir: null,
        dirPart: '',
        leafPrefix: inner,
      };
    }
    const m = inner.match(/^(.*\s)([^\s]*)$/);
    const head = `${segPrefix}${leadingWs}!${wsAfterBang}${m[1]}`;
    const tok = m[2];
    const unquoted = tok.replace(/^["']/, '');
    const slashIdx = unquoted.lastIndexOf('/');
    const dirPart = slashIdx >= 0 ? unquoted.slice(0, slashIdx + 1) : '';
    const leafPrefix = slashIdx >= 0 ? unquoted.slice(slashIdx + 1) : unquoted;
    const lookupDir = dirPart ? resolveTerminalPath(cwd, dirPart, homePath, prevPath) : cwd;
    return { kind: 'path', command: '!', head, prefix: unquoted, dirPart, leafPrefix, lookupDir, pathMode: 'any' };
  }

  // Empty or first token of segment
  if (!body || !/\s/.test(body)) {
    return {
      kind: afterPipe ? 'pipe_cmd' : 'command',
      head: `${segPrefix}${leadingWs}`,
      prefix: body,
      lookupDir: null,
      dirPart: '',
      leafPrefix: body,
    };
  }

  // Argument completion within segment
  const argMatch = body.match(/^(.*\s)([^\s]*)$/);
  const argHead = argMatch ? argMatch[1] : `${body} `;
  const rawToken = argMatch ? argMatch[2] : '';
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
  const unquoted = rawToken.replace(/^["']/, '');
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
          reason: '需先在「安全中心」开启全局「允许远程脚本与命令执行」',
        };
      }
      if (needsInline && !gInline) {
        return {
          allowed: false,
          tone: 'warn',
          label: '禁用自由Shell',
          reason: '需先在「安全中心」开启「允许自定义动态脚本」',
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
    if (cat !== 'all' && def.category !== cat) return false;
    if (!terms.length) return true;
    const haystack = [
      def.name,
      ...(def.aliases || []),
      def.syntax,
      def.summary,
      def.details,
      ...(def.keywords || []),
      ...(def.examples || []).map((ex) => `${ex.cmd} ${ex.desc}`),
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
