# 贡献指南（Contributing）

欢迎提交 Issue 或 PR！动手前花 30 秒看完下面几条约定，能省下大量返工。

## 环境要求

- **Rust `1.94+`**（`Cargo.toml` 锁定 MSRV）
- **Node.js `20+`**（只用来跑 JS 语法检查与零依赖单测，**不需要 `npm install`**）
- **macOS 编译**：需 Xcode Command Line Tools（原生锁屏与桌面通知）

## 4 条核心约定

1. **纯 Rust 单文件，零运行依赖**：不引入 OpenSSL、`libssh2`、FreeRDP 或前端打包工具。
2. **安全默认封闭**：新增敏感接口必须校验用途/主机隔离、规范化路径白名单、CSRF 与审计脱敏；生产代码禁用 `.unwrap()` / `.expect()`（release 使用 `panic = "abort"`）；前端 HTML 禁写内联 `onclick=`，所有动态文本走 `esc(...)`。
3. **只增不改 SQLite 结构**：本机状态统一存 SQLite（别往浏览器 `localStorage` 散放业务状态），升级只允许新增表或带默认值的新列，绝不删改旧表与历史数据。
4. **绝不提交真实信息**：示例、测试与截图统一用 RFC-5737 虚构地址（`192.0.2.x` / `198.51.100.x` / `203.0.113.x`）。

## 提交前一键自检

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
cargo test --locked
cargo run --locked -- --config config.example.toml validate
for f in $(find src/web/assets/js tests -name '*.js' -o -name '*.mjs'); do node --check "$f"; done
node --test tests/frontend_unit.mjs
```

## PR 规范

- 提交信息遵循 Conventional Commits（`feat:` / `fix:` / `security:` / `docs:` / `refactor:` / `test:`）。
- 每个 bug 修复或安全加固请补充对应单测或集成测试；改动前端可见功能或配置项时同步更新 `README.md` / `config.example.toml` / `docs/ARCHITECTURE.md`。
