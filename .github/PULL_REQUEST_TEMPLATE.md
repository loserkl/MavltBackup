## Summary

<!-- Briefly describe the problem solved and the high-level approach. -->

## Security & Architecture Impact

- [ ] No new circular module dependencies introduced (respects Layer 0–4 hierarchy in `docs/ARCHITECTURE.md`)
- [ ] No `.unwrap()` / `.expect()` added on locks or fallible inputs in production code
- [ ] Any new mutating/sensitive endpoint enforces authorization, canonical path confinement, audit logging, and step-up where required
- [ ] Frontend changes comply with strict CSP (`script-src 'self'`, zero inline handlers) and escape all interpolated strings via `esc(...)`
- [ ] No personal paths, private IPs, or secrets included (use RFC 5737 IPs)

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --locked --all-targets -- -D warnings`
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps`
- [ ] `cargo test --locked`
- [ ] `cargo run --locked -- --config config.example.toml validate`
- [ ] `node --test tests/frontend_unit.mjs`
