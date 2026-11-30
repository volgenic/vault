# Security audit: volgenic/vault, run 2 (2026-11-30)

Work item #9810, the pre-launch full audit. Profile `standard`. Source: commit
`f5b223f0b7ce9f1fb0e7cc95f05b022e3a0282fd` (vault 0.7.0), clean tree. Scope: `src/`, `build.rs`,
`Cargo.toml`, `Cargo.lock`, `scripts/release.sh`. Prior run: run 1 at `9b36136`
(`docs/security-audit/run-1/`).

## 1. Run, scope and limits

- **Run status: `complete`.** Hunting stopped under volgenic.md stop rule 1: after wave 3, the post-wave critic and a distinct final-clean critic both accepted no new units. Every candidate has an independent final disposition, and every retained record passed Phase 5. This is a full pass within the source-only limit below, not a partial one.
- **Budget.** The volgenic.md scale gives about 10 runs for about 15.4k lines. The plan raised it
  to 48, under the task's cap of 60, because this is the secret store, the item is a P1 pre-launch
  audit, and 5 prior leads had to be re-checked on changed source. 56 runs were spent:
  - 4 reconnaissance
  - 15 hunters: 13 in wave 1, 1 in wave 2 and 1 in wave 3
  - 5 coverage critics: post-wave after each wave, and two final-clean critics
  - 16 Phase 3 verifiers, one for each distinct root cause
  - 16 Phase 5 verifiers, one for each final record

  The spend went past the planned 48 because two critics opened further waves, and each new
  candidate needed both verifier passes. Before wave 3 the remaining budget was checked against its
  hunter, both critics and a validation reserve (`run-metadata.json`). The spend stayed under the
  cap of 60.
- **Deviation from the method's sandbox rule.** Upstream requires an OS-enforced sandbox. This
  fleet container has none: network and mount namespaces are refused, the agent's GitHub token is
  readable, and writes are not confined by the OS. It also has **no Rust toolchain**, and fetching
  one is not allowed. So **no target code was built or run, and every check is source-only.** A
  record is `confirmed` only where source alone fixes the result. Otherwise it stays
  `needs_validation`, with the blocker "no Rust toolchain or OS-enforced sandbox in the audit
  container" and a bounded local probe to run where a toolchain exists. `run-metadata.json` lists
  the deviations.
- **Nothing called production, a deployment, volgenic.com or any provider API.** No artifact
  holds a secret value. The `rg` check from volgenic.md was run on this folder.
- **Prior-run use.** Run 1's 25 units were all reseeded as current work, because the source
  changed in every one. Its 5 needs_validation leads were re-checked by the units they were linked
  to. All 5 are **fixed** in the current source, as all five critics agreed:
  - `rules.rs/check_caller_headers/method-and-path-override-headers-not-refused`
  - `rules.rs/check_path/dotdot-semicolon-and-double-encoding-pass-prefix`
  - `src/kinds.rs:GOOGLE_AI_LOGIN:query-system-parameters-unrefused`
  - `src/server.rs:stream:caller-induced-401-marks-login-refused`
  - `vault:main.rs:show_audit:raw-audit-text-to-terminal`

  Two of them leave a residual with a new root cause, reported below:
  - override **parameters**, not headers;
  - Unicode **slashes** and whitespace-trimmed dot segments.

  Run 1's rejected claim `vault:main.rs:wallet_caps:name-resolved-twice` was re-opened, because
  its premise no longer holds against a compromised hub. It is now a needs_validation lead under
  the same fingerprint.
- **Out of scope.**
  - `docs/`, `README.md` and `LICENSE` were read as context only.
  - volgenic/host (HEAD `6ab0930`) and volgenic/core were read only through read-only mirrors, to
    settle whether a vault op is reachable from the hub. That is context, never proof.
  - The macOS-only code was reviewed from source.
- **Accepted design, not reported as findings.** Any process running as the owner's user is
  trusted as the owner. Such a process can read or unseal `vault.key`, receive a login's password
  through `fill`, and use every key. The threat model records this as open item O1, accepted
  "until pairing".

## 2. Posture

The vault is careful about values: secrets live in wiped buffers, errors and logs carry no value,
the vault file is authenticated encryption bound to its id, proxy and stream pin hosts, refuse
redirects, environment proxies and override headers, and the run-1 request-reading leads are fixed.
What it does not have yet is anything that tells the owner's device apart from another caller:
every socket op is open to every process of the owner's user ID, the hub reaches eight of them
through volgenic/host's relay, and the recovery key is the only owner-held gate. The leads below
cluster on that edge: relayed ops that rebind a trusted name (rename, delete, add_sealed), a
recovery-key approval bound to a name, a sealed rule that reaches the owner's private network,
and relayed traffic that fills the vault, the disk or the backups.

### Answer to the lead question

*Can a compromised hub, or a compromised host daemon, read a user's secrets or get a risky use
approved without the user's own device approving it?*

**Yes. No code path at `f5b223f` asks the owner's device to approve anything.** There are no
device-signed approvals, no pairing, no Touch ID and no Secure Enclave (R14 and R45 to R49 are
designed but not implemented).

- **A compromised host daemon** runs as the owner's user, so it is the owner as far as the vault
  can tell (accepted, O1). Today it can:
  - read `vault.key`, a plain 0600 file on macOS and unsealable by the same user on Linux;
  - call `fill` for any login's password in clear;
  - lease leasable app secrets to its own key;
  - use every API key and plan through `proxy` and `stream`;
  - sign payments up to the wallet caps.

  None of that needs the owner's device.
- **A compromised hub** reaches the vault through the host's relay of `status`, `list`,
  `add_sealed`, `delete`, `rename`, `totp`, `proxy` and `lease`. It can also steer agents that run
  as the owner's user.
  - **Through the relay alone it gets no stored value back directly.** status and list carry no
    value (R4 holds). Proxy replies are scrubbed, with residual gaps in lead 5.
  - **It can use secrets** (totp codes, proxied calls, leases to its own key). The threat model
    accepts this until pairing.
  - **It can rebind trusted names:** a rename or delete followed by add_sealed puts its own key
    and host under a plan's name (lead 1).
  - **It can steer an owner approval:** an owner's recovery-key approval of wallet caps or a key
    placement can land on a record the hub renamed into place (lead 2).
  - **It can reach the owner's private network:** it can seal an API key whose rule names an
    internal host and any port, then read that service's replies through relayed `proxy`, or
    probe which hosts answer (lead 4).
  - **It can deny service:** fill the vault so payments and wallet creation are refused (lead 7),
    fill the disk through audit lines (lead 8), and flush deleted secrets out of every backup
    (lead 9).
  - **It can also replace the vault program itself (O2, still open).** `vault install` takes any
    build with no signature, product or version check (`src/install.rs:78-98`), and the host runs
    it from a hub-signed bundle. That gives full read of everything.

## 3. Confirmed findings

| Severity | Title | Boundary | Observed result (source trace) |
|---|---|---|---|
| low | From generation 1,000,000 on, each new backup is pruned right after it is written, and the daemon still reports it as OK | R18/R19 backups versus relayed changes | At generation 1,000,000 the 7-digit backup name sorts before the 6-digit ones, so `prune` deletes the file just written and verified, and status still says ok |
| low | `vault status` lists refused deletes and renames as recent changes | the owner's summary view versus a relayed or same-UID caller | Five refused `delete payroll-key` requests show as five `delete payroll-key` changes, and real changes drop out of the five-entry list |

Counts: critical 0, high 0, medium 0, low 2.

## 4. Confirmed finding detail

Both are low, so `FINDINGS-DETAIL.md` copies none (it holds medium and above). `findings.json` has
each record in full.

### 4.1 Backups past generation 999,999 (`backup.rs/list-sort-by-zero-padded-generation-name/prune-deletes-newest-past-999999`)

- **Where:** `src/backup.rs:182` names each file `{:06}` (a minimum width only), and
  `src/backup.rs:293` sorts the file names byte by byte. `prune` (`src/backup.rs:341-347`),
  `latest` (`src/backup.rs:297-299`) and the mirror (`src/mirror.rs:56-57`) all trust that order.
  `write_and_verify` prunes after the read-back check and then returns `ok:true`
  (`src/backup.rs:191-198`).
- **Lower-trust principal:** a compromised hub sending relayed `rename`, `delete` or `add_sealed`.
  There is no vault-side rate limit, and the host allows 16 in flight.
- **Reproduction:**
  1. Start from a dummy vault holding backups 999,950 to 999,999.
  2. Make one change, such as a rename.
  3. `prune` lists 51 files and removes `files[..1]`, which is the 1,000,000 file just written.
     `last_backup` stays ok, and every later change is lost the same way.
- **Conditions:** about a million committed changes, which takes hours to days of sustained
  relayed traffic and leaves about 2 million audit lines.
- **Impact:** backups stop covering every later change, locally and in the mirror, while status
  says OK. Nothing is disclosed.
- **Smallest fix:**
  - Sort by the generation parsed from the name (`generation_of`) and name new files `{:020}`.
  - After `prune`, check that the file just written still exists, and report `ok:false` if it
    doesn't.

### 4.2 Refused changes shown as changes (`vault:audit.rs:is_change:denied-attempts-listed-as-changes`)

- **Where:**
  - `audit::is_change` (`src/audit.rs:90-96`) looks only at the event name, so `walk` adds refused
    lines to the five recent changes (`src/audit.rs:426-430`).
  - `Vault::status` formats each recent change with no outcome (`src/vault.rs:1250-1251`).
  - Refusals are written under the op's name with the caller's label (`src/server.rs:390-395`).
- **Lower-trust principal:** the hub through the relayed `delete` or `rename`, or any same-UID
  process.
- **Reproduction:**
  1. Send `{"op":"delete","name":"payroll-key"}` five times on an open vault.
  2. Run `vault status`. Recent changes shows five `delete payroll-key` lines. `vault audit` shows
     each one as `denied: unknown_secret`.
- **Impact:** only the owner's summary view is misleading. The hash-chained log keeps the true
  outcomes.
- **Smallest fix:** in `walk`, require `outcome == "ok"` as well as `is_change(event)`.

## 5. Needs validation

These are 14 leads. Each passed a fresh Phase 3 verifier and a fresh Phase 5 verifier. None is a
confirmed vulnerability, and none carries a severity. `NEEDS-VALIDATION.md` has each one's full
trace, evidence, blockers and plans, in this priority order.

| # | Lead | Repository trace | Decisive blocker | Bounded local next step | Owner-observed check |
|---|---|---|---|---|---|
| 1 | Relayed rename or delete, then add_sealed, puts a hub-chosen key and host under a Claude plan's name, so streams by that name go to the hub's host (also swaps a leasable app secret) | `src/server.rs:521, src/vault.rs:1091, src/stream.rs:89-102, src/lease.rs:135` | The hub reaches the vault only through volgenic/host's relay (context only); the owner must say whether O3 covers the kind change | rename a plan, add_sealed an api-key under its name, stream by name with no network: the audit 'sending' line names the sealed host | confirm the host relays rename, delete and add_sealed, and that the gateway streams a plan by name with no host or kind |
| 2 | `vault wallet caps` and `vault rule` send the change by name after the recovery-key prompt, so a hub-relayed rename makes the owner's approval land on another wallet or API key | `src/main.rs:651, src/main.rs:700, src/vault.rs:652-656, src/vault.rs:1129-1133` | Impact depends on whether a hub can reach `sign` (no relay for it at host 6ab0930) | swap two wallets' names while the CLI waits at the prompt: the caps land on the other wallet's id | state whether any core or host path lets the hub ask the vault to sign |
| 3 | A login saved with an app URI site (androidapp://com.x.mobile.app) is bound to the web domain its reversed package id ends in, so fill gives its password to that domain | `src/sites.rs:26-33, src/fill.rs:91, src/server.rs:939` | url 2.5.8 and psl outputs not run; whether the app's importer keeps such sites | call sites::login_domain on two app URIs and fill against the derived https origin | import a dummy CSV row with an app URI site and see whether it is stored |
| 4 | A relayed hub can seal an API key whose rule names any host and port, then use relayed proxy to read internal HTTPS services from the owner's machine and probe its network | `src/rules.rs:259-279, src/rules.rs:160, src/proxy.rs:39-55, src/server.rs:1504` | Whether the owner's host reaches an internal HTTPS service it trusts; whether the threat model's 'hub can do what a hijacked agent can' covers it | TLS fixture on internal.test via /etc/hosts and a throwaway CA, sealed probe key, proxy GET / | list internal HTTPS names that validate from the primary host and compare with a worker container |
| 5 | The proxy and stream echo scrub matches only whole, zero-aligned forms of the bare key, so a cut-off, base64-shifted or re-encoded echo of the URL or auth header reaches the caller | `src/scrub.rs:13-37, src/scrub.rs:45, src/proxy.rs:89-110, src/kinds.rs:152` | Whether any upstream behind a rule or kind echoes the request in such a form | contains_any on base64 of the URL at three path lengths and on a cut-off copy | read a malformed-command reply from each query-placed key's upstream (Namecheap API calls are free) |
| 6 | The Linux TPM seal wraps the key that was a plain file and never re-keys, so an older copy of vault.key opens every later vault.bin | `src/keyprotect/mod.rs:95-102, src/keyprotect/mod.rs:275-305, src/install.rs:264-265` | Whether a pre-seal copy of vault.key survives (backups, snapshots, copy-on-write blocks) | VM with no TPM, copy vault.key, add swtpm and reinstall, add a secret, open the new vault.bin with the old key | compare vault.key.cred's date with backups and snapshots that may still hold vault.key |
| 7 | About 256 relayed add_sealed calls fill the shared 16 MiB cap, after which the owner's payments, wallet creation, adds and plan imports are refused | `src/vault.rs:794-807, src/vault.rs:702, src/vault.rs:630, src/vault.rs:1091-1113` | Whether the core-to-host channel carries hundreds of 22-64 KiB add_sealed requests | fill a throwaway vault with sealed logins until 'the vault is full', then sign and wallet create are refused | on a test vault, confirm the relay's size and rate limits for add_sealed |
| 8 | A relayed proxy refusal copies a caller-chosen header name (up to 2 MiB) or path (8 KiB) into the never-pruned audit log, so a hub can fill the owner's disk | `src/server.rs:1443-1448, src/rules.rs:534, src/rules.rs:502, src/audit.rs:82` | Disk-full behaviour, and whether core and the host channel carry such requests | proxy with a 1.9 MiB header name on a 64 MiB tmpfs; watch audit.log grow and later uses refused | on a test machine, measure audit.log growth for one relayed proxy with a 1 MiB header name |
| 9 | A relayed delete followed by 49 renames pushes the deleted secret out of every local and mirrored backup | `src/backup.rs:21, src/backup.rs:341-347, src/vault.rs:1091-1112, src/mirror.rs:47-56` | Whether a copy survives outside the vault's folders (iCloud Recently Deleted, Time Machine, snapshots) | delete a dummy TOTP, alternate 49 renames, decrypt the 50 remaining backups | check iCloud Recently Deleted and Time Machine coverage of the backup folders |
| 10 | Method and route override parameters (_method, _url) in the query or form body are not refused, unlike the override headers c57311b refused | `src/rules.rs:495-507, src/rules.rs:294-298, src/rules.rs:436` | Whether an upstream behind a rule honours such a parameter | proxy::check with body _method=DELETE and query _url=/admin returns Ok | check each narrowed rule's provider for override-parameter support |
| 11 | The path check folds Unicode dots but not Unicode slashes, and passes `..` with trailing whitespace, so `..%EF%BC%8F` or `..%20/` can leave a narrowed prefix | `src/rules.rs:340, src/rules.rs:352-365, src/rules.rs:474` | Whether an upstream folds (NFKC) or trims path segments | check_path_and_query on four crafted paths, then NFKC-normalise and resolve them in Python | with a throwaway key, request a known public sibling path through each crafted form |
| 12 | proxy returns the upstream's Set-Cookie to the caller (stream drops it), so a session minted for the key escapes the rule, the audit log and deletion | `src/proxy.rs:165-172, src/server.rs:1507, src/stream.rs:50-51` | Whether an upstream issues an authenticating session cookie for a key | loopback TLS fixture that sets a cookie; compare proxy and stream replies | one in-rule GET per session-capable key, noting any Set-Cookie |
| 13 | A partly written audit line is merged into the next one, breaking the hash chain for good and hiding the log from `vault audit` | `src/audit.rs:155-191, src/audit.rs:206-224, src/audit.rs:410-416, src/audit.rs:477-479` | Whether the filesystems leave an unterminated line on ENOSPC or a crash | append a 7-byte fragment, make one request, check status and audit --all | after a disk-full event, check audit.log's last byte with od |
| 14 | Every audit check opens all rotated audit files at once, so once they outnumber the daemon's descriptor limit the chain can never be verified again | `src/audit.rs:334-365, src/audit.rs:378, src/platform.rs:28-29` | The daemon's soft RLIMIT_NOFILE under launchd and systemd | ulimit -n 64, grow past 70 rotated files, run status | read the open-file limit and count audit.log.<n> files |

Every lead also has the blocker "no Rust toolchain or OS-enforced sandbox in the audit container".

## 6. Threat-model rules (R1 to R49) and open items

Each status below comes from the hunters' recorded checks against the current design in the
"Vault threat model" page (rules above "# Historical"). Line numbers are at `f5b223f`.

| Rule | Status | Note |
|---|---|---|
| R1 values never printed, copied or serialized; wiped | holds | `SecretValue` has no Display, Clone or Serialize, and wipes on drop (`src/secret.rs:189`) |
| R2 errors and logs carry no value | holds | closed error list; send errors reduced to fixed text; panic = abort (`src/proxy.rs:229`) |
| R3 install and process hardening | holds | installed only by `vault install`; `harden_process` first (`src/platform.rs`) |
| R4 replies carry no value | holds, small deviation | no value in status, list or audit; `list` lacks the login username the 2026-11-17 block describes (`src/model.rs:102-129`) |
| R5 each op only for its kind | holds | fill only for login, totp only for 2fa, proxy only for api-key, stream only for table kinds |
| R6 TOTP from the vault's clock | holds | `src/vault.rs:1303` |
| R7 a key's rule is fixed | deviates | the host, methods and prefix are fixed, but the key's placement can now change with the recovery key (`vault rule`, `src/rules.rs:92-101`), bound by name (lead 2). "No IP addresses" holds for literal and hex spellings, but not for a name that resolves to a private address (lead 4) |
| R8 path checks | deviates | dot segments and encoded separators are refused, but percent-encoded non-ASCII is accepted, which lets Unicode slashes through (lead 11) |
| R9 the key in one rule header | deviates | 0.7.0 adds a query-parameter placement (#8940); the refused-header list is a superset of R9's |
| R10 no redirects followed | holds | `Policy::none` (`src/proxy.rs:41`, `src/stream.rs:230`) |
| R11 TLS, no environment proxy | holds | `https_only`, system roots, `SSL_CERT_*` cleared (`src/proxy.rs:39-55`) |
| R12 echoed key withheld | deviates | only whole, zero-aligned forms of the bare key are searched (lead 5) |
| R13 vault file encryption | holds | 32 random bytes, XChaCha20-Poly1305 with the vault id as AAD, atomic 0600 write (`src/store.rs:273-361`) |
| R14 Secure Enclave wrap (macOS) | not implemented | the key is a plain 0600 `vault.key` on macOS (`src/keyprotect/mod.rs:1-5`) |
| R15 fixed paths | holds, one note | paths come from getpwuid; `restore-point.json` supplies the mirror folder for a restore (a same-user file; hardening) |
| R16 the recovery key gates owner-only changes | deviates | the key is checked, but `wallet_caps` and `set_rule` apply to whatever record holds the name (lead 2) |
| R17 Recovery Kit written privately | holds | `create_new` 0600 to the home folder, never printed (`src/vault.rs:201-208`) |
| R18 a backup per change, keep 50 | deviates | retention by count only, flushable after a delete (lead 9); past generation 999,999 the newest backup is pruned (confirmed 4.1) |
| R19 verified backup or no change | deviates | past generation 999,999, `ok:true` is kept for a pruned file (confirmed 4.1) |
| R20 reset and restore | holds | reset needs the key except on an empty, unconfirmed vault; restore only into an empty vault |
| R21 backups are age files to recipients | holds | `src/backup.rs:166-179` |
| R22 private folders | holds | 0700 folders, checked by the daemon |
| R23 the peer pid is a note, not a grant | holds | `src/server.rs:304` |
| R24 bounded requests, no crash | holds, one note | request line capped at 2 MiB in wiped buffers, no caller-reachable panic; `expires_in` overflow at `src/logins.rs:615` aborts a debug build (hardening) |
| R25 no network listener | holds | only a `UnixListener` (`src/server.rs:134`); outbound calls go to a rule's host, which may be any resolvable name and port (lead 4) |
| R26 every op open to the owner's UID | holds | as designed; this openness is what leads 1, 2, 4, 7, 8 and 9 build on |
| R27 the recovery key crosses only to the verified daemon | holds | `src/client.rs:121-131` |
| R28 audit before use | deviates | use lines are flushed first, but a torn line breaks the chain for good (lead 13); one gap: no line when the peer check fails (`src/server.rs:403`) |
| R29 hash-chained audit log | holds | chain across rotated files, head recorded at each change; the check stops working past the descriptor limit (lead 14) |
| R30 only keyprotect touches the key | holds | `src/keyprotect/mod.rs:173-307` |
| R31 | removed | the model removed it ("the vault doesn't check automatic login or FileVault") |
| R32 only the daemon writes backups | holds | the mirror copies, checks and prunes the current vault's copies only |
| R33 no prompts, no sudo | holds | `--no-ask-password`, stdin null |
| R34 hardened service units | holds | `UMask=0077`, `LimitCORE=0`, `NoNewPrivileges` |
| R35 Linux TPM seal | holds as written (2026-11-14) | a key that was once a plain file is wrapped, not replaced, so an old copy opens later vault files (lead 6); the 2026-11-17 re-key text is proposed, not merged |
| R36 no downgrade of the vault format | holds | format 10; older builds refuse it as `newer_format` |
| R37 fill checks | holds for the base check | https origin on the login's registrable domain, line flushed first. Not implemented: the engine `app` code-signature or audit-token check. Lead 3: app-URI sites bind to web domains |
| R38 generated logins | holds | length 12 to 128, uniform sampling |
| R39 stream bounded by the kind or rule | holds | host, method, path and headers from the table or rule; 401 now marks a renewable login expired |
| R40 a sealed value can't replace an API key or app secret | deviates | enforced only on `replace`; rename or delete, then add_sealed under the freed name, gets the same result (lead 1) |
| R41 plan import, never the Keychain | holds | no Keychain access anywhere; import refused once the vault is full (lead 7) |
| R42 one renewal at a time | holds | per-id lock with a version re-check; claim only onto the imported version |
| R43 a lease gets the value the owner stored | deviates | the leasable flag holds, but the swap through a freed name in lead 1 changes the value a build gets |
| R44 wallet caps | holds | the spend is checked and recorded atomically with the signature (`src/vault.rs:693-724`); caps change only with the recovery key (see lead 2) |
| R45 `reveal` | not implemented | no op |
| R46 Touch ID or the login password | not implemented | no presence check exists |
| R47 `update_login` | not implemented | no op; add_sealed can't replace a login |
| R48 a person's pick told from an agent's | not implemented | `on_behalf_of` is a caller-asserted audit note (`src/fill.rs:106`) |
| R49 OAuth sign-ins | not implemented | no `oauth_*` op |
| O1 same user gets values in clear | open (accepted) | unchanged |
| O2 the hub ships its own vault build | open | `vault install` has no signature, product or version check (`src/install.rs:78-98`) |
| O3 key-creating endpoints; login swap | open | no rule check refuses key-creating endpoints; lead 1 extends the swap past logins to plans and app secrets |
| O4 DevTools rows out of date | not checked | documentation only, out of scope |

## 7. Hardening and positive patterns

`HARDENING.md` lists every hardening note, deduplicated, one line each. The most useful:

- Cut the audited label, `detail` and secret names to a fixed length, as method, path and host
  already are.
- Filter Unicode format characters (bidi overrides, zero-width characters, U+2028 and U+2029) in
  `printable()`.
- Keep the backup generation from just before a delete, or prune by age as well as by count.
- Add a single-instance lock for the daemon. R13's single writer is not enforced.
- `HealthBook::observe` should ignore observations for an older version.
- Use `saturating_add` and a cap on a token server's `expires_in`.
- Decode ASP.NET `%uXXXX` escapes and strip PHP `[]` suffixes in `normalized_param_name`.
- Stream `vault audit --all` instead of collecting it in memory.

Positive patterns worth keeping:

- Decisions live in pure functions over plain values (`rules`, `sites`, `scrub`, `fill::check`).
- `SecretValue` and `WipingBuf` give values no printable, cloneable or serializable form.
- Every use writes a flushed "sending" line before the value leaves.
- Both clients refuse redirects and environment proxies.
- `panic = "abort"` is set in both build profiles.

## 8. Coverage

- **Units:** 36 in the ledger, which passes the validator.
  - 25 were carried from run 1 and re-worked on changed source.
  - 9 are new from reconnaissance.
  - 1 was added by the post-wave-1 critic: relayed-hub resource growth.
  - 1 was added by the first final-clean critic: SSRF from the owner's machine.
- **Dispositions:** 17 `covered`, 19 `candidate`, 0 `blocked`, 0 `deferred`, 0 `planned` or
  `in_progress`.
- **Waves and critics:** 3 hunter waves (13, 1 and 1 hunters) and 5 critics:
  - post-wave 1 accepted 1 unit;
  - post-wave 2 accepted none;
  - the first final-clean critic accepted 1 unit;
  - post-wave 3 accepted none;
  - the second, distinct final-clean critic accepted none.

  **Coverage is complete under the method.** Hunting stopped under volgenic.md stop rule 1 (a
  critic accepts no new missing units), with 3 of the 5 allowed waves used.
- **Run status:** `complete`. Every ledger candidate has an independent final disposition, and
  all 16 retained records passed Phase 5. Of the 16 Phase 5 results, 15 were `verified` and 1 was
  a non-material wording replacement, applied directly.
- **Consolidation:** 5 duplicate candidates from different hunters were merged into 3 root causes
  before verification (`consolidation.json`). One verifier handled each
  merged group.
- **Not selected:** the companions AI-AND-LLM, CLIENT-SIDE and CLOUD-AND-DEPLOYMENT, as the vault
  has no model calls, no browser code and no cloud deployment. Each unit's own excluded blocks
  carry a reason in `coverage-ledger.json`.
- **Not accepted as a unit:** h1-socket's proposed daemon single-instance unit. It is recorded in
  `HARDENING.md`.
- **Out of scope:** `docs/`, `README.md` and `LICENSE`, plus the volgenic/host and volgenic/core
  repositories (context only).
