/**
 * Pure, zero-DOM command parser, POSIX path resolver, Tab autocomplete engine,
 * permission evaluator, and structured command-help catalog for the Remote SFTP File Terminal.
 */

export const FILE_TERMINAL_CATEGORIES = [
  { key: 'all', label: '全部命令' },
  { key: 'nav', label: '浏览导航' },
  { key: 'inspect', label: '查看检索' },
  { key: 'write', label: '文件编辑' },
  { key: 'transfer', label: '打包传输' },
  { key: 'safety', label: '删除与终端' },
  { key: 'shell', label: '远程 Shell' },
];

export const FILE_TERMINAL_COMMANDS = [
  // ---- 浏览导航 ----
  {
    name: 'ls',
    aliases: ['ll', 'la', 'dir'],
    category: 'nav',
    syntax: 'ls [-a] [-l] [路径]',
    summary: '列出当前或指定目录的文件与文件夹',
    details: '通过 SFTP 安全读取目录清单。使用 `-a`（或 `la`）显示以 `.` 开头的隐藏文件，`-l`（或 `ll`）显示权限、大小与修改时间。输出中的目录可直接点击进入，文件可快捷编辑或下载。',
    permission: 'sftp_read',
    template: 'ls -la',
    quickRun: 'ls -la',
    keywords: ['列表', '查看目录', '文件列表', '隐藏文件', 'list', 'll', 'la'],
    examples: [
      { cmd: 'ls', desc: '列出当前目录内容', runnable: true },
      { cmd: 'ls -la', desc: '显示详细属性与隐藏文件', runnable: true },
      { cmd: 'll /var/log', desc: '查看 /var/log 目录详情' },
    ],
  },
  {
    name: 'cd',
    aliases: [],
    category: 'nav',
    syntax: 'cd [路径 | .. | ~ | -]',
    summary: '切换当前工作目录（同步地址栏与目录树）',
    details: '支持绝对路径、相对路径、`..` 返回上一级、`~` 返回服务器默认目录，以及 `cd -` 切回上一个访问的目录。受服务器限定目录（allowed_paths）保护。',
    permission: 'sftp_read',
    template: 'cd ',
    keywords: ['进入目录', '切换路径', '上一级', '目录', 'chdir'],
    examples: [
      { cmd: 'cd ..', desc: '返回上一级目录', runnable: true },
      { cmd: 'cd -', desc: '切回刚才所在的目录', runnable: true },
      { cmd: 'cd ~', desc: '返回服务器默认目录', runnable: true },
      { cmd: 'cd /etc/nginx', desc: '切换到指定绝对路径' },
    ],
  },
  {
    name: 'pwd',
    aliases: [],
    category: 'nav',
    syntax: 'pwd',
    summary: '显示当前所在远端目录的完整绝对路径',
    details: '输出当前工作目录路径，支持一键复制路径。',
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
    details: '按树状结构展示当前或指定目录下的子目录与文件（自动限制展开深度以保持快速响应）。',
    permission: 'sftp_read',
    template: 'tree',
    quickRun: 'tree',
    keywords: ['目录树', '层级', '结构'],
    examples: [
      { cmd: 'tree', desc: '查看当前目录树结构', runnable: true },
      { cmd: 'tree config', desc: '查看子目录结构' },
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
    syntax: 'cat <文件路径>',
    summary: '在终端中查看远端文本文件内容',
    details: '纯 SFTP 读取（上限 2 MB），自动拦截 `/etc/shadow` 等敏感凭证文件，并在隐私模式下自动打码 IP 与端口。大日志请改用 `tail`。',
    permission: 'sftp_read',
    template: 'cat ',
    needsTarget: 'file',
    keywords: ['查看文件', '读取', '文本', '内容', 'read', 'view'],
    examples: [
      { cmd: 'cat {{file}}', desc: '查看文件内容' },
      { cmd: 'cat nginx.conf', desc: '查看当前目录下的配置文件' },
    ],
  },
  {
    name: 'head',
    aliases: [],
    category: 'inspect',
    syntax: 'head [-n 行数] <文件路径>',
    summary: '查看文本文件的前 N 行（默认 20 行）',
    details: '适合快速预览配置文件或日志开头，行数支持 1–500 行。',
    permission: 'sftp_read',
    template: 'head -n 30 ',
    needsTarget: 'file',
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
    syntax: 'tail [-n 行数] [-f] <文件路径>',
    summary: '查看大文件或日志尾部（-f 开启实时追踪）',
    details: '无需下载整个文件即可读取最后 10–1000 行；附带 `-f` 参数会打开实时日志追踪窗口（每 3 秒自动刷新）。',
    permission: 'diagnostics',
    template: 'tail -n 100 ',
    needsTarget: 'file',
    keywords: ['日志', '末尾', '追踪', '实时日志', 'log'],
    examples: [
      { cmd: 'tail -n 80 {{file}}', desc: '查看文件最后 80 行' },
      { cmd: 'tail -f {{file}}', desc: '打开实时追踪窗口（每 3 秒刷新）' },
    ],
  },
  {
    name: 'stat',
    aliases: [],
    category: 'inspect',
    syntax: 'stat [-e] <路径>',
    summary: '查看文件或目录的详细属性（权限、大小、时间、链接）',
    details: '默认使用纯 SFTP 获取元数据；附加 `-e`（需要诊断权限）会额外计算文件 SHA-256 哈希或目录磁盘占用（du -sh）。',
    permission: 'sftp_read',
    template: 'stat ',
    needsTarget: 'any',
    keywords: ['属性', '详情', '权限', '元数据', 'inode', 'info'],
    examples: [
      { cmd: 'stat {{target}}', desc: '查看基本属性元数据' },
      { cmd: 'stat -e {{target}}', desc: '查看属性并计算 SHA-256 / 目录占用' },
    ],
  },
  {
    name: 'du',
    aliases: [],
    category: 'inspect',
    syntax: 'du [目录路径]',
    summary: '统计当前或指定目录的磁盘占用空间 (du -sh)',
    details: '在远端计算目录总占用大小，省略路径时统计当前目录。',
    permission: 'diagnostics',
    template: 'du .',
    quickRun: 'du .',
    keywords: ['空间', '占用', '磁盘', '大小', '容量', 'size'],
    examples: [
      { cmd: 'du .', desc: '统计当前目录总占用', runnable: true },
      { cmd: 'du {{dir}}', desc: '统计指定子目录占用' },
    ],
  },
  {
    name: 'sha256',
    aliases: ['sha256sum'],
    category: 'inspect',
    syntax: 'sha256 <文件路径>',
    summary: '计算远端文件的 SHA-256 校验值',
    details: '在服务器端直接计算文件 SHA-256 摘要，无需下载大文件即可校验完整性。',
    permission: 'diagnostics',
    template: 'sha256 ',
    needsTarget: 'file',
    keywords: ['哈希', '校验', '摘要', 'hash', 'checksum'],
    examples: [
      { cmd: 'sha256 {{file}}', desc: '计算文件 SHA-256 指纹' },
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
    summary: '在当前目录文本文件中全文检索关键词',
    details: '以固定字符串安全检索（自动跳过二进制文件、.git/node_modules 与敏感系统文件，输出自动脱敏），最多返回 100 处命中。',
    permission: 'diagnostics',
    template: 'grep ',
    keywords: ['内容搜索', '搜内容', '全文检索', '关键字', '日志检索'],
    examples: [
      { cmd: 'grep ERROR', desc: '在当前目录检索 ERROR' },
      { cmd: 'grep "server_name" /etc/nginx', desc: '带空格关键词需用引号包裹' },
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
    syntax: 'edit <文件路径>',
    summary: '在在线代码编辑器中打开或新建远端文件',
    details: '若文件存在则加载内容（支持保存前自动备份、Diff 对比、查找替换与配置校验）；若文件不存在则直接以新建模式打开。只读模式下仍可查看内容。',
    permission: 'sftp_read',
    template: 'edit ',
    needsTarget: 'file',
    keywords: ['编辑', '修改', '新建文件', '脚本', '配置', 'editor'],
    examples: [
      { cmd: 'edit {{file}}', desc: '打开在线编辑器查看/编辑' },
      { cmd: 'edit backup.sh', desc: '新建或编辑 Shell 脚本' },
    ],
  },
  {
    name: 'mkdir',
    aliases: ['md'],
    category: 'write',
    syntax: 'mkdir <目录名...>',
    summary: '在当前或指定路径下新建文件夹',
    details: '支持一次传入多个目录名，逐个通过 SFTP 创建并校验目录边界。',
    permission: 'file_write',
    template: 'mkdir ',
    keywords: ['新建文件夹', '创建目录', '文件夹'],
    examples: [
      { cmd: 'mkdir backups', desc: '在当前目录创建 backups 文件夹' },
      { cmd: 'mkdir logs tmp', desc: '连续创建多个文件夹' },
    ],
  },
  {
    name: 'touch',
    aliases: [],
    category: 'write',
    syntax: 'touch <文件名>',
    summary: '创建一个新的空文本文件（不会覆盖已有文件）',
    details: '安全防覆写：若目标文件已存在则会提醒改用 `edit`，避免误清空已有配置。保存时会触发写操作身份验证。',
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
    syntax: 'cp <源路径...> <目标目录>',
    summary: '服务端直接复制文件或文件夹到目标目录',
    details: '零下载流量在服务端完成复制；若目标目录已有同名项会自动追加 `_copy` 后缀防止覆盖。',
    permission: 'file_write',
    template: 'cp ',
    needsTarget: 'any',
    keywords: ['复制', '拷贝', '备份文件'],
    examples: [
      { cmd: 'cp {{target}} /tmp', desc: '复制到 /tmp 目录' },
      { cmd: 'cp a.conf b.conf ./backup', desc: '批量复制到子目录' },
    ],
  },
  {
    name: 'mv',
    aliases: ['move'],
    category: 'write',
    syntax: 'mv <源路径...> <目标路径或目录>',
    summary: '移动文件/文件夹，或对单个项目重命名',
    details: '若目标为已存在的目录则移入该目录（同名不覆盖）；若源为单个项目且目标不是已存在目录，则执行重命名。关键系统根目录受保护。',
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
      { cmd: 'rename {{target}} new_name', desc: '将选中项重命名为 new_name' },
    ],
  },
  {
    name: 'chmod',
    aliases: [],
    category: 'write',
    syntax: 'chmod <八进制权限> <路径...>',
    summary: '修改单个或多个文件/目录的权限模式',
    details: '支持 3–4 位八进制权限值（如 `0755` 脚本/目录、`0644` 普通文件、`0600` 私密配置、`0700` 私有目录）。支持一次传入多个路径批量修改，需要二次验证。',
    permission: 'file_write',
    template: 'chmod 0755 ',
    needsTarget: 'any',
    keywords: ['权限', '模式', '可执行', 'mode', 'rwx', '0755', '0644'],
    examples: [
      { cmd: 'chmod 0755 {{target}}', desc: '设为可执行（脚本或目录）' },
      { cmd: 'chmod 0644 {{file}}', desc: '设为标准读写权限' },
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
    details: '在当前目录直接打包，零下载流量；归档名若未带 `.tar.gz`/`.tgz` 会自动补全，且不会覆盖已有同名压缩包。',
    permission: 'file_write',
    template: 'tar archive.tar.gz ',
    needsTarget: 'any',
    keywords: ['压缩', '打包', '归档', 'gzip', 'tgz'],
    examples: [
      { cmd: 'tar backup.tar.gz {{target}}', desc: '将目标打包为 backup.tar.gz' },
      { cmd: 'tar release.tar.gz dist config.yml', desc: '同时打包多个目录与文件' },
    ],
  },
  {
    name: 'extract',
    aliases: ['untar', 'unzip'],
    category: 'transfer',
    syntax: 'extract <压缩包路径> [目标目录]',
    summary: '安全校验并在线解压 .tar.gz / .tgz / .tar / .zip',
    details: '解压前先在服务端执行完整 Zip-Slip / Tar-Slip 路径与符号链接安全校验；省略目标目录时自动解压到不冲突的同名子目录，需要确认与二次验证。',
    permission: 'file_write',
    template: 'extract ',
    needsTarget: 'file',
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
    syntax: 'download <路径...>',
    summary: '下载单个文件，或将目录/多项流式打包下载到本地',
    details: '单个文件直接走 SFTP 流式下载；文件夹或多个路径通过远端 `tar -czf -` 实时流式传输（零远端临时文件），右下角显示实时进度与速率。',
    permission: 'sftp_read',
    template: 'download ',
    needsTarget: 'any',
    keywords: ['下载', '拉取', '导出', '流式下载'],
    examples: [
      { cmd: 'download {{target}}', desc: '下载单个文件或打包下载目录' },
      { cmd: 'get app.log nginx.conf', desc: '将多个文件流式打包下载' },
    ],
  },
  {
    name: 'upload',
    aliases: ['put'],
    category: 'transfer',
    syntax: 'upload [-d]',
    summary: '打开本机选择器上传文件（-d 上传整个文件夹）到当前目录',
    details: '也可直接把电脑上的文件或文件夹拖拽到终端区域上传，单文件上限 64 MB，支持断点取消与进度条。',
    permission: 'file_write',
    template: 'upload',
    quickRun: 'upload',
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
    syntax: 'run <脚本路径> [参数...]',
    summary: '在服务器上执行指定的远端 Shell 脚本',
    details: '执行前自动对脚本内容进行静态高危安全审计、自动 `cd` 到脚本所在目录、输出自动脱敏，并需要二次身份验证。也可直接输入 `./script.sh`。',
    permission: 'remote_exec',
    template: 'run ',
    needsTarget: 'file',
    keywords: ['执行脚本', '运行', 'bash', 'shell', 'script'],
    examples: [
      { cmd: 'run backup.sh', desc: '安全审计并执行 backup.sh' },
      { cmd: './deploy.sh --check', desc: '带参数执行当前目录脚本' },
    ],
  },

  // ---- 删除与终端 ----
  {
    name: 'rm',
    aliases: ['del', 'delete'],
    category: 'safety',
    syntax: 'rm [-r] <路径...>',
    summary: '删除远端文件或目录（受防误删总开关与鼠标二次确认保护）',
    details: '必须同时开启顶部「允许删除」总开关与当前服务器的删除权限；删除确认弹窗强制禁用回车键防误触；`/`, `/etc`, `/usr`, `/var` 等系统关键目录受永久硬保护。删除目录请加 `-r`。',
    permission: 'file_delete',
    template: 'rm ',
    needsTarget: 'any',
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
    syntax: 'history',
    summary: '查看本次会话中已执行的终端命令历史',
    details: '命令历史仅保存在内存中，锁屏或退出后自动清除（S2 安全策略）。点击历史项可直接填入或重新执行，也可用方向键 ↑ / ↓ 翻阅。',
    permission: 'local',
    template: 'history',
    quickRun: 'history',
    keywords: ['历史', '记录', '最近命令'],
    examples: [
      { cmd: 'history', desc: '列出当前服务器命令历史', runnable: true },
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
    details: '也可点击右上角「命令帮助」展开侧边交互手册，按分类搜索并一键填入/执行命令。',
    permission: 'local',
    template: 'help',
    quickRun: 'help',
    keywords: ['帮助', '手册', '命令列表', '用法', '指南'],
    examples: [
      { cmd: 'help', desc: '列出全部可用命令总览', runnable: true },
      { cmd: 'help chmod', desc: '查看 chmod 的详细参数与示例', runnable: true },
      { cmd: 'help tar', desc: '查看打包压缩用法', runnable: true },
    ],
  },

  // ---- 远程 Shell ----
  {
    name: '!',
    aliases: ['sh'],
    category: 'shell',
    syntax: '! <Linux 运维命令>  (或直接输入系统命令)',
    summary: '在当前目录执行受审计的远端 Linux Shell 命令',
    details: '自动 `cd` 到当前目录执行，经过严格高危命令审计（拦截删除/重定向覆写/反弹 Shell/嵌套解释器等）与敏感信息脱敏。需在安全中心开启「允许远程执行 + 允许自定义脚本」并在本主机开启「远程执行」。',
    permission: 'remote_exec',
    template: '! ',
    keywords: ['shell', 'bash', 'linux', '自定义命令', '直通', 'df', 'wc', 'uptime', 'ps'],
    examples: [
      { cmd: '! df -h', desc: '查看服务器各分区磁盘使用率' },
      { cmd: '! du -sh * 2>/dev/null | sort -hr | head -n 15', desc: '统计当前目录下各子项体积排行' },
      { cmd: '! ls -lhS | head -n 20', desc: '按文件体积从大到小排序查看' },
      { cmd: '! wc -l {{file}}', desc: '统计文件总行数' },
      { cmd: '! uptime && free -h', desc: '查看负载与内存概览' },
    ],
  },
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
      if (ch === '\'') {
        inSingle = false;
      } else {
        cur += ch;
      }
      hasToken = true;
      continue;
    }
    if (inDouble) {
      if (ch === '"') {
        inDouble = false;
      } else if (ch === '\\' && i + 1 < src.length && ['"', '\\', '$', '`'].includes(src[i + 1])) {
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
 * Parses a raw terminal input string into a structured command invocation.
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
    };
  }

  const { tokens, error } = tokenizeCommandLine(raw);
  if (error) {
    return { kind: 'error', raw, error };
  }
  if (!tokens.length) return { kind: 'empty', raw: '' };

  const first = tokens[0];
  const rest = tokens.slice(1);

  // `./script.sh [args...]` shorthand -> `run`
  if (first.startsWith('./') && first.length > 2) {
    return {
      kind: 'builtin',
      raw,
      invoked: first,
      command: 'run',
      args: [first.slice(2), ...rest],
    };
  }

  const lower = first.toLowerCase();
  const def = COMMAND_BY_NAME.get(lower);
  if (def && def.name !== '!') {
    // Normalize aliases that carry implicit behavior (`ll`, `la`, `list`, `grid`, `unpin`)
    return {
      kind: 'builtin',
      raw,
      invoked: lower,
      command: def.name,
      args: rest,
    };
  }

  return {
    kind: 'unknown',
    raw,
    invoked: first,
    command: lower,
    args: rest,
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
 * Tab completion for command names (first token) and current directory entries (argument token).
 */
export function completeTerminalInput(input, entries = []) {
  const raw = String(input ?? '');
  const trimmedLeft = raw.replace(/^\s+/, '');
  if (!trimmedLeft) {
    return {
      replacement: raw,
      candidates: FILE_TERMINAL_COMMANDS.map((c) => c.name),
      kind: 'command',
    };
  }

  // Completing first word (no whitespace yet)
  if (!/\s/.test(trimmedLeft) && !trimmedLeft.startsWith('!')) {
    const prefix = trimmedLeft.toLowerCase();
    const names = [];
    for (const def of FILE_TERMINAL_COMMANDS) {
      if (def.name === '!') continue;
      if (def.name.startsWith(prefix)) names.push(def.name);
      for (const al of def.aliases || []) {
        if (al !== './' && al !== '?' && al.startsWith(prefix) && !names.includes(al)) {
          names.push(al);
        }
      }
    }
    names.sort();
    if (!names.length) return { replacement: raw, candidates: [], kind: 'command' };
    if (names.length === 1) {
      return { replacement: `${names[0]} `, candidates: names, kind: 'command' };
    }
    const lcp = longestCommonPrefix(names);
    return {
      replacement: lcp.length > prefix.length ? lcp : raw,
      candidates: names,
      kind: 'command',
    };
  }

  // Completing path argument against current directory entries
  const match = raw.match(/^(.*\s)([^\s]*)$/);
  if (!match) return { replacement: raw, candidates: [], kind: 'path' };
  const head = match[1];
  const rawToken = match[2];
  const unquoted = rawToken.replace(/^["']/, '');
  // Only complete single-segment relative names from current directory entries
  if (unquoted.includes('/')) {
    return { replacement: raw, candidates: [], kind: 'path' };
  }

  const lowerTok = unquoted.toLowerCase();
  const matchedEntries = (entries || []).filter((e) => {
    if (!e?.name) return false;
    if (!unquoted && e.name.startsWith('.')) return false;
    return e.name.toLowerCase().startsWith(lowerTok);
  });

  if (!matchedEntries.length) return { replacement: raw, candidates: [], kind: 'path' };

  const names = matchedEntries.map((e) => (e.is_dir ? `${e.name}/` : e.name));
  if (matchedEntries.length === 1) {
    const chosen = matchedEntries[0];
    const formatted = chosen.is_dir
      ? quoteTerminalArg(chosen.name)
      : quoteTerminalArg(chosen.name);
    const suffix = chosen.is_dir ? '/' : ' ';
    // Keep trailing slash inside quotes if quoted, or directly appended
    const tokenOut = chosen.is_dir && formatted.endsWith('"')
      ? `${formatted.slice(0, -1)}/"`
      : `${formatted}${suffix}`;
    return {
      replacement: `${head}${tokenOut}`,
      candidates: names,
      kind: 'path',
    };
  }

  const lcp = longestCommonPrefix(matchedEntries.map((e) => e.name));
  return {
    replacement: lcp.length > unquoted.length ? `${head}${quoteTerminalArg(lcp)}` : raw,
    candidates: names,
    kind: 'path',
  };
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
 * Returns live inline hint metadata for the user's current input line.
 */
export function getInlineCommandHint(rawInput) {
  const trimmed = String(rawInput || '').trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('!') || /^sh(?:\s+|$)/i.test(trimmed)) {
    return {
      def: COMMAND_BY_NAME.get('!'),
      matches: [],
    };
  }
  const firstToken = trimmed.split(/\s+/)[0].toLowerCase();
  const exact = findTerminalCommand(firstToken);
  if (exact) {
    return { def: exact, matches: [] };
  }
  if (!/\s/.test(trimmed)) {
    const matches = FILE_TERMINAL_COMMANDS.filter(
      (c) =>
        c.name !== '!'
        && (c.name.startsWith(firstToken)
          || (c.aliases || []).some((a) => a !== './' && a.startsWith(firstToken))),
    ).slice(0, 6);
    if (matches.length) {
      return { def: matches[0], matches };
    }
  }
  return null;
}

/**
 * Materializes dynamic placeholders (`{{file}}`, `{{dir}}`, `{{target}}`) in command examples
 * using the currently selected file/folder or first matching item in the active directory.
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
