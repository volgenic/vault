# Architecture: volgenic/vault at f5b223f (run 2)

## 1. Product, principals, authority, protected resources

A per-user Rust daemon plus CLI (`vault`, v0.7.0) that holds an owner's secrets on one machine (macOS LaunchAgent or Linux systemd user service) and lets agents *use* them without seeing them: `proxy` (API call with the key added by the vault), `stream` (model calls with plan/login tokens), `totp` (codes, never seeds), `fill` (a login's values to a browser engine for a matching site), `lease` (app secrets sealed to a job's age key, ≤ 1 day), `sign` (wallet transfers the vault builds, within caps). Protected: every stored value, the vault key, the recovery key, wallet keys, the caps, the rules (where a key may go), the audit log.

Principals: (a) **any process running as the owner's UID** — agents, the volgenic/host daemon, malware — can call every socket op (`src/protocol.rs:3-4`, `src/server.rs:402-410`); the threat model accepts that such code can also read `vault.key` or unseal it (`src/keyprotect/mod.rs`), so same-UID self-impact is not by itself a finding. (b) **The hub / Volgenic server (core)**, which reaches the vault only through the host daemon's relay (volgenic/host `fleet/vault/requests.mjs` `OPS`): `status`, `list`, `add_sealed`, `delete`, `rename`, `totp`, `proxy`, `lease` (+ `oauth_*`, which this vault doesn't have). It can also steer agents. (c) **Upstream API servers and token servers** (replies, redirects, echoes). (d) **Web pages** a fill targets. (e) **Other local UIDs / root** (refused at connect). (f) **Whoever holds a backup file or the Recovery Kit**. (g) **Release/update path** (whoever can publish or ship a binary).

**No device-signed approval, pairing, Touch ID or caller-signature check exists in this source.** Gates above the peer-UID check: the recovery key (`check_recovery_key`, `src/vault.rs:575-585`) on `wallet_create`, `wallet_caps`, `set_rule`, `confirm-kit`, `reset` (not for an unused vault), `restore`; wallet caps on `sign`; the `leasable` flag on `lease`; kind table / API-key rule on `proxy`/`stream`; a caller-asserted `origin` matched by registrable domain on `fill`.

## 2. Comparable baseline

The threat model compares the vault to Apple Passwords and Proton Pass, which gate reveals behind device presence; the vault's own bar is "better than plaintext secrets on a server", with same-UID code trusted. Calibrate on that bar; do not dismiss a cross-boundary result because of it.

## 3. Stack and execution limits

Rust 2024, one crate (`src/lib.rs` + `src/main.rs`), tokio, reqwest (native-tls on macOS, rustls + native roots on Linux), age, chacha20poly1305, k256/ed25519-dalek, psl, serde_json, zeroize, libc. Vault file XChaCha20-Poly1305 with AAD = magic + vault id (`src/store.rs`). Linux key optionally sealed with `systemd-creds --user` host+tpm2 (`src/keyprotect/mod.rs`). Release: `scripts/release.sh`, SHA256SUMS only, unsigned. **This container has no Rust toolchain and no OS sandbox: every check in this run is source-only.**

## 4. Entry surfaces and key paths

- Socket server: accept loop (≤128 conns), peer UID, 2 MiB request line, raw payload for `restore` (≤32 MiB) and `stream` (≤32 MiB), dispatch `src/server.rs:468-830`, op enum `src/protocol.rs:888+`.
- `proxy`: `src/rules.rs` (rule parse, method/path/query checks, override-header and key-param refusal, new query-param key placement), `src/proxy.rs` (request build, redirects off, no env proxy, reply), `src/scrub.rs` (echo scan).
- `stream`: `src/stream.rs`, `src/kinds.rs` (fixed hosts per kind), renewal `src/logins.rs`, `src/health.rs`.
- `fill` / `generate_login`: `src/fill.rs`, `src/sites.rs` (PSL), reply written by hand with cleartext values.
- `add_sealed` / `import_plan` / `import_login` / `claim_refresh`: `src/intake.rs`, `src/vault.rs`.
- `lease`: `src/lease.rs`. `sign`/`wallet_*`: `src/wallet.rs`, `src/evm.rs`, `src/solana.rs`, `src/tron.rs`.
- `set_rule` (new): `src/vault.rs` ~1115-1140, `src/server.rs` ~730.
- Storage: `src/store.rs`, `src/backup.rs` (age to recovery + check key), `src/audit.rs` (hash chain), `src/mirror.rs`, `src/report.rs`.
- CLI and client: `src/main.rs`, `src/client.rs`. Install/update: `src/install.rs` (copies `current_exe()` over `bin/vault`, no signature or version check). Hardening: `src/platform.rs`, `src/secret.rs`.

## 5. Trust boundaries and strongest controls

1. Socket: peer UID == owner (SO_PEERCRED / getpeereid); socket 0600 in 0700 dir. No per-op caller distinction.
2. Hub → host relay → vault: whatever the 8 relayed ops allow (the vault cannot tell a relayed request from a local one).
3. Vault → upstream: rule/kind host pinning, `https_only`, redirects off, no env proxy, refused headers, path/query checks, reply echo scrub.
4. Fill: caller-asserted `origin` vs the login's registrable domain; audit line before the reply.
5. Recovery key: the only owner-only authority; the Kit file stays in `~` until `confirm-kit`.
6. Key at rest: 0600 file, or TPM-sealed credential on Linux.
7. Release/update: none beyond SHA256SUMS.

## 6. Starting paths

`src/server.rs`, `src/protocol.rs`, `src/rules.rs`, `src/proxy.rs`, `src/scrub.rs`, `src/stream.rs`, `src/kinds.rs`, `src/logins.rs`, `src/fill.rs`, `src/sites.rs`, `src/intake.rs`, `src/lease.rs`, `src/vault.rs`, `src/wallet.rs`, `src/store.rs`, `src/backup.rs`, `src/audit.rs`, `src/keyprotect/mod.rs`, `src/install.rs`, `src/main.rs`, `src/client.rs`, `scripts/release.sh`.

## 7. Prior coverage (run 1, commit 9b36136)

25 units; 0 confirmed; 5 needs_validation (override headers; `..;`/double-encoding paths; google_ai_login query system params; caller-induced 401 marks a login refused; raw audit text to the terminal) and 1 rejected (wallet_caps name resolved twice). Commit c57311b targeted leads 1–3 and f5b223f added query-param key placement and `set_rule`; 16 source files changed, so most prior units are changed-source revalidation work. Unchanged since run 1: `src/fill.rs`, `src/sites.rs`, `src/lease.rs`, `src/intake.rs`, `src/wallet.rs` (+evm/solana/tron), `src/keyprotect/mod.rs`, `src/install.rs`, `src/mirror.rs`, `src/totp.rs`, `src/logins.rs`, `scripts/release.sh`. Prior run made no clean-coverage claim (no final critic ran).

## 8. Companion selection

DESKTOP-MOBILE-AND-LOCAL-IPC (Unix-socket daemon, local file and install paths); WEB-PROTOCOL-AND-AUTH (outbound HTTP framing, API-key placement, OAuth token renewal); PROTOCOLS-RPC-AND-MESSAGING (custom JSON-line protocol, stream framing, replay of sealed values/signatures); DATA-ISOLATION-AND-LIFECYCLE (backup/restore, leases, delete/rename lifecycle); MEMORY-SAFETY-AND-BINARY (unsafe FFI, secret buffers); RESOURCE-EXHAUSTION-AND-AVAILABILITY (single daemon, connection and payload limits, renewal lockout); SUPPLY-CHAIN-AND-RELEASE (release script, install/update path). Not selected: AI-AND-LLM (no model context in the vault), CLIENT-SIDE (no DOM/webview code in this crate), CLOUD-AND-DEPLOYMENT (no IaC or cloud config).
