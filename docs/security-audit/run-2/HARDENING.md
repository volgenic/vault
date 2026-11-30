# Hardening notes: volgenic/vault, run 2

Defence-in-depth notes the hunters recorded beside their coverage units, deduplicated, one line each. None of these is a finding: each crosses no trust boundary the vault claims (most need a same-UID process, which the accepted design trusts), or needs conditions the source can't show. Verdicts are only in `findings.json`. Line numbers are at commit f5b223f. Threat-model rule statuses are in `REPORT.md` section 6, not here.

## h1-audit

- printable() in src/main.rs:918-920 replaces only Cc characters. Bidi and format characters (U+202A-202E, U+2066-2069, U+200B-200F) and U+2028/U+2029 pass to the terminal in `vault audit`, recent changes, and raw `vault list` site, app and username fields (model.rs validators allow them too). A relayed hub can put them in a refused secret's name (up to 128 characters through the host relay). Filter Cf, Zl and Zp too, or escape them.
- SecretRef::Name is not length- or charset-checked at parse (src/protocol.rs:696), so a local caller can write audit lines of up to about 2 MiB (the request-line limit) per refused request. Cut the audited label to 64 or 128 characters, as method, path and host already are.
- the status op holds the vault mutex while it runs audit::check (src/server.rs:621-628). After any chain break the checkpoint is reset, so each relayed `status` re-reads every file up to the break under the lock, blocking changes and renewals for that time.
- restored backups are not revalidated (record names, sites and payload.vault_id), and `vault restore` prints them raw (src/main.rs:1021-1033). This is not a finding, because forging a backup needs the recovery public key, which only the kit holds.
- rotated_numbers parses 'audit.log.05' as 5 but open_segments opens 'audit.log.5' and silently skips NotFound (src/audit.rs:128-133, 349-352). A same-UID file name can make a segment be read twice or skipped. Require the canonical decimal form.
- when platform::peer_of fails the connection is dropped with no audit line (src/server.rs:403), a small gap against R28's 'every request ... appends a line'.

## h1-backup

- Restored records are not re-validated (validate_name, validate_site, parse_rule/validate_host, duplicate names); only check_ids runs, and not at all for a payload claiming format 1. Unexploitable without the recovery public key, which is not exposed outside the kit and the encrypted vault file, but a restore should re-run the same validators as add (src/backup.rs:243, src/vault.rs:1374, src/vault.rs:1397).
- Retention is counted in generations, not time: a relayed caller (delete, then about 50 renames through the host relay) pushes a deleted non-wallet secret out of every retained local and mirror backup of the current vault (src/backup.rs:21, src/backup.rs:341-347, src/mirror.rs:56). Consistent with R18 as written, but it bounds 'earlier backup generations still hold it' (src/vault.rs:1068).
- A restore from a named file leaves an existing restore point in place, so a later bare `vault restore` can bring back an older generation than the owner meant (src/vault.rs:1411-1414, src/main.rs:1012-1015).
- Backups of earlier vault ids are never pruned locally or in the mirror (prune filters by the current vault id; the mirror copies every vault-backup-*.age), so secrets deleted before a restore stay in those files indefinitely (src/backup.rs:341-347, src/mirror.rs:47).
- The mirror's newest_generation comes from file names in the mirror folder, which a writer to that synced folder can plant to make `vault status` show the mirror as current; display-only (src/mirror.rs:57, src/mirror.rs:73, src/main.rs:886).
- Backups are 0644 by design for the mirror agent; confidentiality from other UIDs rests on vault-backups/ being 0700, which install sets and the daemon checks at start (src/backup.rs:184, src/install.rs:68-73, src/server.rs:107-108).

## h1-fill

- Context, not a finding: fill and generate_login are not in volgenic/host's relay OPS; a compromised hub reaches fill only by steering an agent's browser tool, where host's engine reports the frame origin. totp is relayed, so a compromised hub can read any current 2FA code, which the threat model's OPS list accepts.
- Accepted risk restated: any same-UID process gets a login's username and password in clear by naming an origin on its site (src/server.rs:913-940); threat model 'Risks the fill adds' row 1 and open finding O1. The audit line's engine, tab and on_behalf_of are caller-asserted and so do not attribute a fill reliably.
- check_origin ignores the port, so https://bank.com:8443 matches a bank.com login; within the accepted registrable-domain match, but an exact-host or default-port rule would narrow it (src/sites.rs:62).

## h1-install

- install_program replaces bin/vault before checking that the new build can read the existing vault file: installing an older build (by hand, or the host re-installing its 0.6.0 pin after a `cannot_run` status) leaves a daemon that refuses NewerFormat and the vault down until a newer build is installed again. Fix: in install_steps, refuse an older VERSION than the installed program reports, or read the vault file's format byte and refuse a build whose VAULT_FORMAT is lower, before install_program (src/install.rs:151-164).
- ensure_dir uses is_dir()/create_dir_all then chmod 0700, so a new folder briefly has umask mode and a symlinked base or folder is followed; the daemon re-checks vault/, vault-backups/ and the socket folder but not base or bin/ (the program the service runs). Same-UID only today; use DirBuilder::mode(0o700) and a symlink_metadata/owner check of base and bin_dir in install and in server::run (src/install.rs:68-74; src/server.rs:107-109).
- install copies the bytes at current_exe()'s path at read time, not the running image; on macOS that path is the exec path and on Linux a rename-over yields '<path> (deleted)'. Reachable only if the owner runs install from a folder another UID can write (the documented tar layout makes an owner-owned folder). On Linux read /proc/self/exe, or hash the copied bytes and print/compare them (src/install.rs:85-90, 153).
- run_with/stop pass the whole inherited environment to systemctl, loginctl and systemd-creds and keep a caller-set $XDG_RUNTIME_DIR; when the host daemon runs `install --json` its environment reaches these tools. Same-UID only; env_clear() plus XDG_RUNTIME_DIR=/run/user/<uid> and a fixed PATH would remove the dependence (src/install.rs:51-57, 361-376; src/keyprotect/mod.rs:199-220, 272-278).
- Release integrity: archives and SHA256SUMS are unsigned and live on the same mutable GitHub release; docs/releasing.md tells manual installers to verify against that same SHA256SUMS; `--add` re-uploads archives and merged sums with --clobber, and on a Mac without TARGETS it also rebuilds and replaces the Linux archives after the host pin may have been taken. Sign SHA256SUMS with a key off the hub and refuse --clobber of already-published archives (scripts/release.sh:38-41, 101-119; docs/releasing.md:59-63).
- release.sh's clean check and build.rs's dirty marker both use --untracked-files=no, so untracked build inputs (an untracked .cargo/config.toml, stale target/ outputs) are neither refused nor marked -modified; the script also doesn't check HEAD is on reviewed main, doesn't pin the toolchain or zig (no rust-toolchain.toml), and SHA256SUMS globs every dist/vault-<version>-*.tar.gz including stale archives (scripts/release.sh:31-34, 88-91; build.rs:17-21).
- The repository's `cargo build` gate runs without --locked (AGENTS.md); release.sh uses --locked, so only local builds can drift from Cargo.lock.
- docs/releasing.md's install example names v0.6.1 while Cargo.toml is 0.7.0 and volgenic/host's pin is 0.6.0; the drift makes the owner-facing verification instructions point at a release that may not exist (docs/releasing.md:15, 59-64).

## h1-intake-lease

- Lease seals every record before writing any audit line (src/server.rs:873-885); if a later line fails, earlier lines describe leases that were never answered. Harmless (over-reporting), noted only.
- Lease errors return NotLeasable with names of non-leasable records; names are already visible through the relayed list op, so no new disclosure.

## h1-keystore

- keyprotect::check_own_file uses symlink_metadata then reopens by path without O_NOFOLLOW/fstat (src/keyprotect/mod.rs:107-119); open once with O_NOFOLLOW and fstat the handle. Same-UID only.
- sealed::decrypt and seal spawn systemd-creds with the inherited environment (src/keyprotect/mod.rs:199, 213, 272); env_clear() plus a minimal PATH/LANG would keep systemd environment overrides from steering the unseal. Same-UID only.
- SecretValue::drop munlocks its page range (src/secret.rs:183), which also unlocks any other SecretValue sharing that page because mlock does not nest; swap exposure only, best-effort by design.
- store::load has no anti-rollback (no monotonic generation check against the newest backup or audit chain) (src/store.rs:300-331); an older vault.bin under the same key is accepted, detected only by audit::check at start (src/server.rs:147). Requires same-UID write to the 0700 vault folder.
- store::load reads vault.bin with read_to_end and no size cap (src/store.rs:302-304); same-UID only.
- vault reset (keyprotect::remove, src/keyprotect/mod.rs:162-171) does not remove a leftover .vault.key.cred.tmp-<pid> from an interrupted seal; it holds ciphertext only.

## h1-proxy

- normalized_param_name does not decode ASP.NET `%uXXXX` escapes or strip PHP bracket suffixes, so `%u0041piKey=x` or `ApiKey[a]=x` passes check_key_param while an ASP.NET or PHP server reads it as the key's parameter (src/rules.rs:390-400, 417-421); the vault's key is still sent first, so the effect is displacement or a combined value, not disclosure; fold `%u` like check_path does (src/rules.rs:332) and drop everything from the first `[`.
- check_key_param reads the body only as form fields; a JSON body naming the key's parameter is not refused (src/rules.rs:457); no disclosure follows since the vault's value still goes in the query.
- Header-placed API keys get no refusal of generic credential or billed-project query parameters (`key`, `access_token`, `userProject`); kinds do (src/stream.rs:129, src/kinds.rs:243) but proxy::check does not (src/proxy.rs:66-75); the caller only gains the ability to send its own credential, so this is hardening.
- The parsed reqwest::Url holding a query key is not zeroized after the request (src/proxy.rs:133-134), as the comment at src/proxy.rs:81 acknowledges.
- proxy returns hop-by-hop reply headers (connection, keep-alive, proxy-authenticate) that stream strips (src/proxy.rs:165-172 vs src/stream.rs:50-51); harmless apart from the set-cookie candidate.

## h1-race

- Renewal compare-and-set is bound to record.version, which rename also raises: a rename (relayed) landing while a Codex/Grok renewal is in flight makes vault.renew return VersionMismatch (vault.rs:901-903), and server.rs:1361 drops the rotated tokens silently (no audit line, no log) though the provider has already retired the old refresh token, so the login dies at its next renewal. Not a finding: the same relayed caller can simply delete the login. Hardening: compare a value generation that only value changes raise, or apply the renewal when only the name changed, and audit the drop.
- Health state is keyed by (id, version) (server.rs:1276): a rename resets a login's `refused` state, so the vault tries the dead refresh token once more; it is refused again. No impact beyond one extra token-server call.
- Sign caps hold under concurrency: sign_payment and sign_cancel run entirely inside with_vault's Mutex, reloading from disk, checking (wallet::decide), recording the spend and committing before the signature leaves (server.rs:322-328, vault.rs:683-725, wallet.rs:901-970). Two concurrent signs serialize; a failed commit or backup leaves the spend counted but returns no signature (over-count, never under-count).
- No single-instance guard: a second `vault daemon` unlinks the live socket and binds its own (server.rs:124-134) while the first keeps running its upkeep thread; two processes can then renew the same rotating login with the same refresh token (per-process `renewing` lock only, server.rs:1297-1301). Same-UID only; hardening: an flock on the vault folder at start.
- proxy, stream, totp, fill and lease use an Arc snapshot taken at request start (server.rs:316-319); a delete, rename or set_rule committing mid-request does not stop that one in-flight use. This is a linearizable 'use before change' ordering bounded to one request, not a stale authorization that persists.
- with_vault publishes a fresh snapshot even when the change failed (server.rs:325-326), and a read_copy failure publishes None, making reads answer not_initialized until the next change; availability only, same-UID.

## h1-recovery

- Restore trusts every record in any age file that opens with the recovery key and names its public half (vault.rs:1367-1397): age has no sender authentication, so whoever knows the recovery PUBLIC key (printed in the kit 'for reference', vault.rs:185) can forge a backup holding wallets whose keys the forger knows or rules of their choice. No relayed path reveals the public key (status gives only a SHA-256 prefix and fingerprint), so this is hardening, not a finding: consider signing backups with the check key or an HMAC keyed from the recovery key, and showing wallet addresses before a restore commits.
- `vault delete NAME` confirms by name and sends by name (main.rs:659-668), so a rename swap can redirect it; the relayed hub already has delete, so nothing new is gained, but sending the id shown would be consistent with the set_rule/caps fix.
- confirm-kit prints 'The vault can store secrets now.' (main.rs:344), which is stale under R17 (no kit gate) and may mislead the owner about what confirming changes.
- The age x25519 Identity parsed from the typed recovery key (backup.rs:86-89) relies on the age/x25519-dalek dependency to zeroize its scalar on drop; not verifiable here (no dependency sources or toolchain).
- init writes the kit before store::save (vault.rs:125, 152); if save fails after keyprotect::store_new, the kit and key file remain and a re-run is refused (AlreadyInitialized/create_new). Same-UID availability only.

## h1-relay

- Relayed list (vault side) also returns rule descriptions and wallet address, caps and today's spend; volgenic/host filters the relayed list to id, name, kind, site and version, so that narrowing is a host property, not a vault one (src/model.rs:220-247).
- rename keeps no history binding: a relayed rename can swap two same-kind secrets' names (three renames), e.g. two leasable app secrets, so a build gets the other's value; no vault-side gate (src/vault.rs:1091).

## h1-socket

- R23 hint spoofing: SO_PEERCRED and LOCAL_PEERPID give the pid at connect time and the program is read later, so a same-UID process can connect, hand the socket to a forked child, and exec a trusted binary so the audit line names that binary (src/platform.rs:50-54, src/platform.rs:104-106). Same-UID only and R23 calls it a hint; if the audit 'program that asked' is relied on for accountability, bind it with pidversion/audit token (macOS) or pidfd plus start time (Linux) as R37's newer block already describes.
- Slowloris by a same-UID caller: read timeouts are per read (10 s line, 60 s payload) with no per-request deadline, so 128 connections each trickling a byte every few seconds hold every slot and the daemon answers busy to the CLI and host (src/server.rs:204-208, src/server.rs:267, src/server.rs:411). Not reachable by the hub (relay writes whole lines, 16 in flight). Fix: an absolute deadline for reading the line and payload.
- Accept-loop error handling: an accept error (EMFILE/ENFILE) is retried immediately in a tight loop (src/server.rs:201-202), and std::thread::spawn panics (process abort under panic=abort) if a thread can't be created (src/server.rs:210). The LaunchAgent and the unit set no RLIMIT_NOFILE (src/install.rs), and launchd's default soft limit is 256, below 128 stream connections x 2 fds. Same-UID only (stream isn't relayed). Fix: back off on accept errors, use Builder::spawn and refuse on error, raise NOFILE.
- No single-instance lock for the daemon: a second `vault daemon` unlinks the live socket and binds its own (src/server.rs:124-134); the first keeps running its upkeep thread (src/server.rs:191-198), and both read, modify and write the vault file with no cross-process lock (src/vault.rs:276-299, src/store.rs:339-361), so a renewal's rotated refresh token or a change can be lost. Same-UID or operator error only. Fix: flock a lock file in the vault folder at daemon start.
- Linux socket path can differ between daemon and client: each computes /run/user/<uid>/volgenic or the fallback from whether /run/user/<uid> exists at that moment (src/store.rs:96-141), so a daemon started by hand before a login creates /run/user/<uid> becomes unreachable to later clients. Availability only; no other UID can plant a socket in either path.
- R1 parse residue: a value or recovery key sent as a JSON string with escape sequences is unescaped by serde_json into its internal scratch Vec, which is freed unwiped (src/model.rs:541-543 via deserialize_bytes). The CLI sends byte arrays, so it's unaffected; host-sent import_plan/import_login strings hit it only if they contain escapes. Same-process memory only.
- Busy refusal before the peer check: at capacity the accept thread writes the busy reply to any connecting peer before peer_of runs (src/server.rs:204-208). Only same-UID or root can connect, so it discloses nothing, but checking the peer first would keep the order consistent.

## h1-stream

- Prior lead 3 (src/kinds.rs:GOOGLE_AI_LOGIN:query-system-parameters-unrefused) is fixed by c57311b: src/kinds.rs:243 plus normalized names (src/rules.rs:390). Residual list gaps for defence in depth: Google's older discovery documents also list `bearer_token` (normalized 'bearertoken'), which is not refused; and kind calls do not apply refused_query to a form-encoded request body (src/stream.rs:129), unlike check_key_param for query rules (src/rules.rs:455-459). Impact is a caller substituting its own credential, not exposure of the owner's.
- Prior lead 4 (src/server.rs:stream:caller-induced-401-marks-login-refused) is fixed for Codex, Grok and Google logins (src/kinds.rs:271, src/server.rs:1236, 1258). Residual: a claude_plan is still marked refused by any 401 or a 403 whose body says 'oauth'/'token' (src/kinds.rs:299-301), text an upstream may echo from the caller's request; R39 states this, nothing gates on it, and a later 2xx clears it.
- src/logins.rs:615 `now + secs as u64` with a token-server expires_in near or above 1.8e19 overflows: a debug build (panic = "abort" in Cargo.toml) aborts the whole daemon in the upkeep or request thread, a release build wraps to a past expiry so the login is renewed before every call. Use now.saturating_add and cap expires_in (e.g. at 400 days).
- Every successful renewal is a new version, vault save and backup generation (src/vault.rs:898-918) and the backup ring keeps 50 (src/backup.rs:21); a Google AI login renewed about every 50 minutes, or a caller drawing one 401-driven renewal per minute (src/server.rs:1330), turns the ring over in roughly 42 hours or 50 minutes, shortening how far back R18's 'earlier backup generations still hold it' reaches.
- HealthBook::observe should ignore an observation for an older version than the entry it holds (src/health.rs:61), so a long call that finishes after a renewal or refusal does not overwrite the current version's state.
- Reply header names are not scanned for the credential (src/stream.rs:372, src/proxy.rs:185); only values are.
- google_reason's fixed Terms-of-Service sentence is stored with state expired whenever a 403 body contains permission_denied plus a terms-of-service spelling (src/kinds.rs:336-346), which a caller-chosen value echoed in a Google error could supply; display only in the vault. Context, not a vault finding: volgenic/host's gateway classifies the passed-through 403 itself (fleet/model_gateway/antigravity.mjs header comment, point 6) and shuts the plan.

## h1-wallet

- A replacement or cancel raises the fee of the original spend but keeps its `at` (src/wallet.rs:956, 1208), so a raise signed near the end of the original's window stops counting when the original's 24 hours end. Up to about 2x daily_fees can be signed in one rolling 24 h. On EVM this gains nothing over holding signed transactions, which never expire. Fix: also record the time of the raise (or count it as of the replacement) when checking the window.
- If the sign-ladder audit write fails after sign_payment committed, the handler writes `sign denied: audit_unavailable` (src/server.rs:983, 1047) although a `sign ok` line and the recorded spend already exist. The audit trail then holds two outcomes for one request (fail-safe: no signature leaves).
- Caps and SignFields deserialize without deny_unknown_fields (src/wallet.rs:242, src/protocol.rs:1106): a misspelled cap becomes 0, which refuses payments (fail-safe), and a misspelled optional sign field is silently ignored.

## h2-accum

- Status runs audit::check while holding the vault mutex (src/server.rs:620-627). Normally the cost is the lines written since the last check. On a broken chain (the prerequisite of vault:audit.rs:append_line:partial-line-merges-into-next) the checkpoint resets each time (src/audit.rs:478), so every relayed status scans the whole log up to the break while holding the change lock, which delays sign, wallet and change requests in proportion to the log size.
- vault audit --all collects every line of every file into memory before replying (src/audit.rs:486-490), so the daemon's memory grows with the whole retained log. With hub-grown logs (server.rs/proxy/refusal-detail-echoes-unbounded-caller-text-into-unpruned-audit-log) this can exhaust the daemon's memory; stream the lines or page them.
- same_records is quadratic in the record count (src/vault.rs:1308-1328). It runs under the vault mutex for verify-backup, reset and the already-written backup branch. A vault of about 70,000 minimal hub-added records would hold the change lock for seconds; it runs only when the owner or host asks. Match on a map by id.
- With a full 16 MiB vault, each relayed change (add_sealed, rename, delete) reloads, re-encrypts, backs up, reads back and re-decrypts about 16 MiB under the change lock, and publish re-decrypts again (src/server.rs:322-335). That is latency for the owner's sign and wallet ops, not a refusal.
- Each local mirror prune removes files in iCloud Drive (src/mirror.rs:56). Whether iCloud's Recently Deleted retention charges those 16 MiB generations against the owner's iCloud quota is a platform fact this run did not check.
- The stream refusal detail has the same unbounded echo as proxy (src/server.rs:1143-1147), but stream is not a relayed op, so only same-UID callers reach it.
- On an accept error the accept loop continues immediately (src/server.rs:202), so descriptor exhaustion makes it spin rather than back off.

## h3-ssrf

- Hex-spelled IPv4 rule hosts (0x7f.0x1, 127.0.0.0x1) pass validate_host and are caught only by the host_str comparison in proxy::send (src/proxy.rs:135); refusing them in validate_host (reject any last label that the WHATWG IPv4 number parser accepts, including 0x-prefixed) would surface the refusal at add time instead of at first use.
- stream with an api-key uses rule.host/rule.port with the same lack of address policy (src/stream.rs:89-106); it is not relayed, so it is same-UID only, but a shared resolver filter should cover it too.

## Parent-recorded (a hunter's coverage proposal no critic accepted as a unit)

- h1-socket proposed: daemon startup: socket takeover and concurrent vault writers across processes. Its reason: R13 says only one daemon changes the vault, but no lock enforces it; whether install/update or a supervisor can actually run two daemons at once (and lose a rotated refresh token or a cap change) is a vault-file lifecycle question outside the socket units and needs its own trace through install's stop/start sequence. The post-wave-1 critic did not accept it as a unit, so it is recorded here as hardening: add a single-instance lock (an exclusive flock on a file in the vault folder) before the daemon binds the socket (src/server.rs:124-134).
