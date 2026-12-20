# Security Policy

Security is a foundational design goal of **MavltBackup**. Because MavltBackup manages SSH/SFTP credentials, remote servers, and encrypted backup archives, we take every security report seriously.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.x`   | Yes       |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Instead, please use **GitHub Private Vulnerability Reporting** (`Security` → `Advisories` → `Report a vulnerability` on this repository).

When reporting an issue, please include:

- Affected component or endpoint (e.g. SSH host-key verification, SFTP confinement, Web auth/step-up, backup crypto, CLI).
- Clear reproduction steps or a minimal proof of concept.
- Impact assessment and any suggested remediation.

### Response Timeline

- **Acknowledgment**: Within 48 hours.
- **Initial triage & severity assessment**: Within 5 business days.
- **Fix & coordinated disclosure**: Critical and High issues are prioritized for an immediate patch release, with credit given to the reporter unless anonymity is requested.

## Security Model & Trust Boundaries

Please review our documented trust boundaries before evaluating findings:

1. **Single-owner local deployment**: MavltBackup is designed for a single administrator running under a standard unprivileged OS account. It does **not** claim to defend against an attacker who already has full filesystem read/write access as the same OS user (or `root`/`Administrator`), which is an OS-level isolation boundary (FileVault/BitLocker, separate OS accounts, offline backup recovery keys).
2. **Protocol-layer fail-closed design**:
   - All Web APIs (including loopback `127.0.0.1`) and interactive CLI management commands require an independent admin password (Argon2id) and never provide silent unauthenticated reset paths.
   - Host header allowlisting (DNS rebinding guard), strict CSP (`script-src 'self'`), exact Origin enforcement, per-page sessions, CSRF verification, and server-HMAC content-bound step-up tokens guard mutating/high-risk operations.
   - Backup credentials and managed-server operations credentials are strictly isolated by purpose and target host; private keys require explicit local host/purpose binding.
   - Remote SFTP operations enforce canonical `realpath` boundary verification inside configured `allowed_paths`, rejecting symlink escapes, Zip-Slip/Tar-Slip paths, and symlink/hardlink archive members.
   - Local encrypted backups (`MVBENC1`) stream ciphertext directly via AES-256-GCM with per-chunk nonces and final-chunk AAD authentication without writing intermediate plaintext to disk.

For release-signing and supply-chain controls, see [docs/RELEASE_SECURITY.md](docs/RELEASE_SECURITY.md).
