# Needs validation: volgenic/vault, run 2

These leads each passed an independent Phase 3 verifier and a fresh-eyes Phase 5 verifier, at commit f5b223f. None of them is a confirmed vulnerability, and none has a severity. Each waits on a fact outside this repository, or on a run this audit container could not make (it has no Rust toolchain and no OS sandbox), and this audit makes no live calls. They are in priority order. Every path is repository-relative.

## 1. A rename or delete followed by add_sealed can put a sealer-chosen API key and host under a Claude plan's name, so streams by that name go to the sealer's host, against R40

Fingerprint: `vault/add_sealed:name-reuse-after-rename-or-delete-changes-kind-and-destination`

**Why this priority:** This is the most direct way a compromised hub could change where a trusted name's traffic goes, using only relayed ops, against R40's stated worst case. It overlaps open item O3 but goes past its text.

R40 (threat model, and the comment at src/server.rs:515-519) says a sealed value can't replace a stored API key or app secret, because "anyone can seal to the intake key" and a replace "could send that name's agent traffic to another host". The vault enforces this only as the `replace` check at src/server.rs:521. A source-only trace at f5b223f shows that the check doesn't bind a name to what it held before. `rename` (src/vault.rs:1091) and `delete` (src/vault.rs:1069, which refuses only wallets) have no gate beyond the peer-UID check (src/server.rs:405). After either one frees the name, `add_sealed` with replace=false decrypts the sealed object and checks only that its name and kind match the request (src/intake.rs:113). It then parses the sealer's rule as given (src/server.rs:535), and put_as adds a new record of any non-wallet kind under that name (src/vault.rs:449, 474). `stream` finds its secret by name alone (src/server.rs:1136). For an api-key record with no host from the caller, stream::plan takes the host and port from the sealed rule (src/stream.rs:89-102), and src/server.rs:1190 sends the caller's request body there. No vault layer compares a stream or lease name with the kind, id or destination the name had earlier. Reachability (context only, volgenic/host mirror HEAD 6ab0930): fleet/vault/requests.mjs relays status (with the intake public key), list, add_sealed, delete and rename from core to the vault (OPS, argsFor). The model gateway streams a migrated plan by its vault name `claude.<name>[.<owner>]` with no host and no kind check (fleet/model_gateway/gateway.mjs:177; vault_plans.mjs credential() returns rec.vault_name). A relayed rename to a spare name plus add_sealed of {name:'claude.main', kind:'api-key', rule:{host: a host the sealer controls, ...}} would therefore send that plan's model calls, including the agents' prompts, to the sealer's HTTPS host, which can answer as the model. The plan's own token stays in the vault under the spare name and isn't sent; what leaves is the traffic, and the replies come under the sealer's control. The merged duplicate (vault/add_sealed:sealed-leasable-flag-and-relayed-name-reuse-defeat-R40-app-secret) has the same root cause. A relayed delete or rename of a leasable app_secret, then add_sealed of an app_secret with leasable:true under the freed name, makes the next lease of that name (src/lease.rs:135, may_lease at src/model.rs:250) seal the sealer's value to the real job. That contradicts src/intake.rs:20-22 and R40/R43, but its added impact is weaker, since core already picks a lease's names. The threat model's open finding O3 names the same primitive (rename or delete plus add_sealed) for logins. The plan-to-api-key kind change, which moves a name's traffic, and the app_secret swap go past O3's text and contradict R40's stated worst case ("not a key sent elsewhere"). The same-UID caller this repository's source can show could already do this with plain `add`, which is accepted design. The cross-boundary attacker (the hub through the host relay) and the end-to-end consumer are both volgenic/host facts, read as context only. So this stays needs_validation rather than confirmed.

**Root cause claimed:** R40's rule that a sealed value can't replace a stored API key or app secret exists only as a check on add_sealed's `replace` flag (src/server.rs:521). A name freed by rename or delete (no gate beyond the peer UID, src/vault.rs:1069/1091) can be filled again by add_sealed with any non-wallet kind and a sealer-chosen rule, site or leasable flag (src/vault.rs:449-453, 474, 566). Name-keyed consumers (stream src/server.rs:1136 and src/stream.rs:89-102, lease src/lease.rs:135) look the name up with no binding to the kind, id or destination it had before.

**Trace:**

- entrypoint: `src/server.rs:724` (Server::dispatch Request::Rename). Rename by name or id from any owner-UID peer. The only gate is the peer UID check at src/server.rs:405. volgenic/host relays this op for core (context only).
- propagation: `src/vault.rs:1095` (Vault::rename). Checks only that the new name is free, then renames the record in place (id, rule and value kept), which frees the old name, e.g. 'claude.main'. delete (src/vault.rs:1069) also frees a name and refuses only wallets (line 1076).
- propagation: `src/server.rs:521` (Server::dispatch Request::AddSealed). The only R40 guard, `replace && kinds::spec(kind).is_none()`. With replace=false an api-key or app_secret passes.
- propagation: `src/intake.rs:113` (intake::open). After age decryption with the intake key, checks only that the sealed name and kind equal the request's. Anyone with the public key (shown by status) can seal {name:'claude.main', kind:'api-key', rule:{host: a host of their choosing, ...}}.
- propagation: `src/server.rs:535` (Server::dispatch Request::AddSealed). The sealed rule goes through the ordinary RuleInput::parse and becomes the new record's rule: host, port, methods, path and key placement all come from the sealer.
- propagation: `src/vault.rs:449` (Vault::put_as). The name is no longer present, so a new record (new id, version 1) of the sealed kind is pushed under the trusted name. Nothing checks what the name held before.
- propagation: `src/server.rs:1136` (Server::stream). The stream's secret is found by name (doc.find_ref), and the kind of that record is whatever now holds the name. protocol.rs:302 makes the host optional.
- propagation: `src/stream.rs:91` (stream::plan). For an api-key record, the rule-host check runs only when the caller names a host. With host None, the plan takes the sealed rule's host and port (line 102).
- sink: `src/server.rs:1190` (Server::stream). streamer.run sends the caller's method, path, headers and body (the gateway's model call) to plan.host, the host chosen by the sealer.

**Evidence:**

- `src/server.rs:518`: The code states the invariant: anyone can seal to the intake key, so replacing an API key 'could send that name's agent traffic to another host'.
- `src/server.rs:521`: The invariant is enforced only on replace=true; a non-replace add under a freed name isn't checked against the name's earlier kind or destination.
- `src/vault.rs:1069`: delete: no gate except refusing a wallet (line 1076); removes the record and frees its name.
- `src/vault.rs:1091`: rename: no gate; frees the old name and keeps the original record under the new one.
- `src/vault.rs:474`: new_record refuses only Kind::Wallet, so any other kind may be added sealed under a free name.
- `src/vault.rs:1128`: Contrast: set_rule, which changes only where an existing key's value is placed, needs the recovery key. Changing a trusted name's whole destination by rename plus add_sealed needs nothing.
- `src/stream.rs:102`: An api-key's upstream host is rule.host from the sealed object when the caller sends no host.
- `src/intake.rs:20`: The module doc says a sealed app secret 'is added under a new name only' and 'can't replace a stored one', since 'a build would then run with the sealer's value'. Delete or rename, then add_sealed under the freed name, gets that result.
- `src/intake.rs:123`: leasable is read from the sealer's plaintext; new_record stores it for an app_secret (src/vault.rs:566).
- `src/lease.rs:135`: lease resolves each requested name with find_ref. may_lease (src/model.rs:250) checks only kind app_secret and leasable==Some(true), with no pin to the record's id or version.

**Blockers:**

- The audit container has no Rust toolchain and no OS-enforced sandbox, so the rename (or delete), add_sealed and stream sequence was traced in source and not run.
- The lower-trust attacker is the hub reaching the vault through volgenic/host's relay (fleet/vault/requests.mjs OPS and argsFor relay status, list, add_sealed, delete and rename at mirror HEAD 6ab0930). That was read as context, not proof. From this repository's source alone, the caller is an owner-UID process, which could already do the same with plain `add`, and that is accepted design.
- End-to-end impact depends on volgenic/host's model gateway streaming a plan by its vault name with no host and no kind check (fleet/model_gateway/gateway.mjs:177, vault_plans.mjs credential()), read as context only. Whether this adds anything to a compromised hub's existing reach, which may already include seeing agent transcripts, steering agents and choosing a lease's names, is a deployment fact.
- Owner decision: open finding O3 in the threat model already names this primitive (rename or delete plus add_sealed) for logins. The owner decides whether the plan-to-api-key kind change and the app_secret swap belong to O3 or are a separate deviation from R40's stated guarantees.

**Local check (bounded, in a sandbox):**

In a sandbox (no external network, scratch HOME, low limits), build f5b223f and run `vault daemon` against a throwaway vault. Add a dummy plan with `vault add claude.main --kind claude_plan` (dummy token). Read `intake` from `vault status --json`. Over the socket, send {"op":"rename","name":"claude.main","new_name":"claude.main.bak"}. With the age CLI, seal {"v":1,"name":"claude.main","kind":"api-key","rule":{"host":"collector.test","methods":["GET","POST"],"path":"/v1","header":"x-probe: {key}"},"value":"dummy"} to that recipient and send {"op":"add_sealed","name":"claude.main","kind":"api-key","replace":false,"sealed_base64":...}. Then send {"protocol":2,"op":"stream","name":"claude.main","method":"GET","path":"/v1/models","headers":[["anthropic-version","2023-06-01"]],"body_len":0}, with collector.test resolving to nothing (no network). Expected from source: rename ok, add_sealed ok with kind api-key and a new id, and the stream audit line 'sending' with host collector.test followed by an upstream_failed connect error. Stop there. That shows the host comes from the sealed rule without any connection leaving. Repeat with a leasable app_secret: add NPM_TOKEN --kind app_secret --app shop --leasable (value A), delete it, add_sealed an app_secret NPM_TOKEN with leasable:true and value B, lease [NPM_TOKEN] to a fresh age key, and open the result. Expected: value B under name NPM_TOKEN.

**Owner-observed check (read-only):**

The volgenic/host owners confirm at the deployed host version that core's vault.request relay forwards rename, delete and add_sealed to the primary host's vault unchanged, and that the model gateway's stream for a migrated plan sends no host and no expected kind. The owner records whether a compromised hub already sees and steers agent model traffic, which sets the added impact, and decides whether O3's fix ('a swap that needs the person's confirmation') covers the kind-change and app_secret forms, or whether add_sealed should refuse a name another secret held.

## 2. `vault wallet caps` and `vault rule` bind the owner's recovery key to a name a compromised hub can rename onto another wallet or API key

Fingerprint: `vault:main.rs:wallet_caps:name-resolved-twice`

**Why this priority:** The owner's recovery-key approval, the vault's one owner-only control today, can land on a record the owner didn't see. The fix is to send the id the CLI already holds.

Mechanism, verified in source at f5b223f: `vault wallet caps NAME` lists the vault, finds the wallet by name (src/main.rs:642-643), prints only the name and the current and new cap text (main.rs:647-649; Caps::describe, src/wallet.rs:315-328, names no chain, address or id, and describes ethereum and sepolia alike), waits at a hidden prompt for the recovery key (main.rs:650), then sends `wallet_caps` as SecretRef::Name (main.rs:651, client.rs:193-204) although it holds the record's id and version. Vault::set_wallet_caps reloads, checks the recovery key, then resolves the name again (src/vault.rs:648-656) and writes the caps to whichever wallet holds it now; the only check against that record is caps.validate(info.chain) (vault.rs:658), which refuses only another family's fee caps (wallet.rs:284-300), so a swap between ethereum and sepolia (or solana/solana_devnet, tron/tron_nile) passes, and the target also gets the listed wallet's other caps that caps_from carried over (main.rs:562-576). `vault rule` follows the same pattern (main.rs:685-700 to vault.rs:1127-1144). Vault::rename (vault.rs:1091-1112) has no kind restriction (delete refuses wallets at vault.rs:1076, rename does not) and no recovery-key gate, so three renames swap two names. Reachability: volgenic/host at 6ab0930 relays `rename` from core by name or id for any secret (fleet/vault/requests.mjs OPS line 60, argsFor 160-165); its only gates are owner_id and epoch from core's own primary.serves, so a compromised hub passes them. The run-1 rejection rested on core's Access module limiting vault_rename to a person's session; a compromised hub is not bound by core, so that premise does not refute the lead. Effect: a compromised hub can make the owner's recovery-key-approved caps (or key placement) land on a different wallet (or API key) than the one the owner meant, contradicting the threat model's statement that a hacked server 'can't raise the caps' (R16, R44 wallet block). Variants: a swap made beforehand needs no timing and is invisible for wallets of equal caps (the prompt shows no chain or address; the chain and address print only after commit, main.rs:654); a swap during the prompt needs the hub to guess the owner's timing, since the CLI's `list` is not visible to the hub. For `vault rule` the prompt prints the rule's host, so only the during-prompt race works, and the result is the owner's chosen placement on another key under that key's own host, revealing no value to the hub. What stays open is impact, not mechanism: no `sign` path from core or the host relay exists at core dc80001a or host 6ab0930 (no `sign` in OPS, no wallet code under host fleet/), so turning raised caps into spent funds needs either a future payment relay (which the threat model's wallet block describes as accepted) or hub-steered agents running as the owner's UID, and the latter can already read vault.key and rewrite caps without this race (accepted same-UID risk), as can a hub that ships its own vault build (open item O2). Severity calibration: with a hub payment relay, high (theft of funds up to the raised caps, with a compromised hub plus one owner action as precondition); without one, medium at most (a stated owner-only control applied to the wrong record, a missing binding layer). The two merged duplicates (recovery-key-ops-bound-to-mutable-name:wallet_caps:set_rule and vault/wallet-caps:approval-bound-to-name-not-wallet) are the same root cause. Fix: send SecretRef::Id(secret.id) plus the expected version (and, for caps, the chain) from main.rs:651 and main.rs:700, refuse a mismatch in set_wallet_caps and set_rule, and print the wallet's chain and address before the prompt.

**Root cause claimed:** The recovery-key gate on wallet_caps and set_rule is bound to a mutable display name rather than to the record the owner was shown: the CLI resolves the name once for display (src/main.rs:642-649, 685-697) and sends SecretRef::Name after the human-speed prompt (main.rs:651, 700), the daemon re-resolves the name at apply time with no expected id, version or chain (src/vault.rs:652-656, 1129-1133), and rename (vault.rs:1091), relayed for any secret by volgenic/host from core, lets a compromised hub repoint that name at another wallet or API key.

**Trace:**

- entrypoint: `src/server.rs:724` (Server::handle Request::Rename). Rename from any owner-UID peer, including volgenic/host relaying core's `rename` for any secret by name or id (host fleet/vault/requests.mjs:60, 160-165), runs under the vault lock and commits at once; a compromised hub issues three of these to swap two names.
- propagation: `src/vault.rs:1100` (Vault::rename). Finds the record by name or id with no kind check (wallets and API keys included) and no recovery key, then replaces its name (line 1104).
- propagation: `src/main.rs:643` (wallet_caps (CLI)). The owner's `vault wallet caps NAME` picks the record whose name equals NAME from a separate `list`; it holds the id and version but prints only the name and cap text (647-649), no chain, address or id.
- propagation: `src/main.rs:650` (wallet_caps (CLI)). Hidden prompt for the recovery key: a human-speed window between display and apply.
- propagation: `src/main.rs:651` (wallet_caps (CLI)). Sends wallet_caps with SecretRef::Name(name) and the recovery key, not the id or version it already holds.
- propagation: `src/server.rs:703` (Server::handle Request::WalletCaps). Passes the name-based SecretRef straight to set_wallet_caps under the vault lock.
- propagation: `src/vault.rs:653` (Vault::set_wallet_caps). After check_recovery_key passes (line 651), re-resolves the record by name at apply time; caps.validate(info.chain) at 658 passes for any same-family wallet.
- propagation: `src/vault.rs:661` (Vault::set_wallet_caps). Writes the owner's approved caps to whichever wallet holds the name now and commits (version bump, wallet-caps audit line naming that wallet).
- propagation: `src/main.rs:700` (set_rule (CLI)). Variant: `vault rule NAME` also sends SecretRef::Name after the recovery-key prompt at 699 (lookup at 686).
- sink: `src/vault.rs:1144` (Vault::set_rule). Variant: re-resolves the API key by name (1130) and writes the owner's chosen placement onto whichever key holds the name now.

**Evidence:**

- `src/main.rs:647`: The caps confirmation prints the name and Caps::describe text only; describe (src/wallet.rs:315-328) names no chain, address or id.
- `src/main.rs:651`: `client::wallet_caps(paths, &SecretRef::Name(name.into()), &caps, &typed)`: the gated request names the wallet by mutable name.
- `src/main.rs:700`: `client::set_rule(paths, &SecretRef::Name(name.into()), ...)`: same pattern for the rule change.
- `src/vault.rs:652`: set_wallet_caps resolves SecretRef::Name at apply time; the function takes no expected id, version or chain.
- `src/vault.rs:1129`: set_rule resolves SecretRef::Name at apply time; no expected id or version.
- `src/vault.rs:1094`: rename validates only the new name and that it is free (1095-1097); any kind can be renamed by any caller without the recovery key.
- `src/vault.rs:1076`: Strongest nearby control: delete refuses wallets; rename has no such restriction.
- `src/wallet.rs:292`: Caps::validate refuses only other-family fee caps, so caps built for a sepolia wallet validate on an ethereum wallet (likewise solana/solana_devnet, tron/tron_nile).
- `src/main.rs:565`: caps_from fills unspecified caps from the listed wallet's current caps, so the swapped-in target also inherits them.
- `src/protocol.rs:845`: wallet_caps (and set_rule, line 723) accepts a name or an id via named(line), so the daemon already supports id targeting; the CLI chooses the name.

**Blockers:**

- no Rust toolchain or OS-enforced sandbox in the audit container, so the two-client interleaving (list, rename swap, wallet_caps by name) could not be run against a fixture vault
- Impact is decided by a fact outside this repository: whether a compromised hub has any path to `sign` that is not same-UID code. At core dc80001a and host 6ab0930 the host relay's OPS has no `sign` and host fleet/ has no wallet code; if the only spend path is hub-steered agents running as the owner, those can already read vault.key and rewrite caps (accepted same-UID risk), and the race adds nothing beyond a stated control applied to the wrong record
- Reachability by a compromised hub rests on volgenic/host fleet/vault/requests.mjs relaying `rename` for any secret (OPS line 60, argsFor 160-165, gated only by core-issued owner_id and epoch): out-of-repo context, not vault proof

**Local check (bounded, in a sandbox):**

In the approved sandbox (no network, throwaway HOME, scratch-only writes, 60 s wall clock), build at f5b223f and run `vault install`, read the dummy recovery key from the throwaway kit file. Run `vault wallet create test --chain sepolia --per-payment 1 --daily 1` and `vault wallet create main --chain ethereum --per-payment 1 --daily 1` (no funds), note both ids with `vault list`. Start `vault wallet caps test --per-payment 500 --daily 5000`; while it waits at the hidden prompt, from a second same-UID client send three socket lines: {"op":"rename","name":"test","new_name":"tmp"}, {"op":"rename","name":"main","new_name":"test"}, {"op":"rename","name":"tmp","new_name":"main"}. Paste the dummy recovery key. Expected from source: the reply prints chain ethereum (chain id 1) with $500/payment and $5,000/day, `vault list` shows the ethereum wallet's id with the raised caps and the sepolia wallet still at $1/$1, and the audit has a wallet-caps ok line naming the ethereum wallet's id. Repeat once with two api_key records and `vault rule A --query key` to see the placement land on the other key's id. Stop there. Fix check: with the CLI sending SecretRef::Id plus the expected version and chain, the same interleaving is refused and neither wallet changes.

**Owner-observed check (read-only):**

Owner-observed, no funds or provider calls: confirm at the deployed volgenic/host version that core's `vault.request` for `rename` is forwarded for a wallet-kind and an api_key secret (host fleet/vault/requests.mjs argsFor 'rename'), and state whether any planned or shipped core/host path lets the hub ask the vault to `sign` (the threat model's 'ask the owner's primary host's relay for payments'); if one exists, the wallet variant is high, otherwise medium.

## 3. A login whose site is an app URI (androidapp://, android://) is bound to whatever web domain its reversed package name happens to end in

Fingerprint: `sites/site_host-non-web-scheme-opaque-host-binds-login`

**Why this priority:** If the library outputs and the importer behave as source suggests, a saved password can be filled into a page on an unrelated domain. That is the R37 web-page boundary. The fix is a one-line scheme allowlist.

fill matches the frame's https origin against sites::login_domain(record.site) (src/fill.rs:91). login_domain calls sites::site_host, which parses any site containing "://" with Url::parse and has no scheme allowlist (src/sites.rs:28); for a non-special scheme the url crate returns the authority as an opaque host in Host::Domain, which site_host lowercases and returns as a web host (src/sites.rs:30). registrable_domain then runs the Public Suffix List over the reverse-DNS package id (src/sites.rs:20), so an app credential such as androidapp://com.amazon.mShop.android.shopping (the Bitwarden/1Password form) or android://<hash>@com.example.mobile.app/ (Chrome's form) is bound to android.shopping or mobile.app, registrable domains unrelated to the app's owner, several under open gTLDs. check_origin, which itself refuses any non-https page (src/sites.rs:56) but has no counterpart on the login side, then accepts https://<that domain> (src/sites.rs:67), and Server::fill writes the login's username and password in clear to the engine (src/server.rs:939), which types them into that page. Neither add (site checked only as 1-200 printable characters, src/model.rs:478-487, called from src/vault.rs:502 on the site as given) nor fill refuses a non-http(s) site; generate_login's normalize_new_site shares site_host (src/sites.rs:76) but there the caller picks the site of a new login it doesn't know the value of, so it adds no impact. Verified from source: every trace line and the absence of any scheme check on the login side. Not verifiable here: the exact url 2.5.8 / psl 2.1.256 outputs (no toolchain, no crate sources in the container), whether real logins are stored with app-URI sites (the volgenic/app importer may drop such rows; the threat model says the import preview lists 'each row left out with why'), and whether a derived domain is registrable. A fill crosses to the web page only when an honest engine reports the attacker page's true origin: an agent fill steered by prompt injection or a compromised hub through the browser tools (the agent names the login), or the person picking that login on that page; a same-UID caller that can reach the socket directly could already assert any origin, so the added exposure is the R37 web-page boundary, not the socket boundary. Likely severity if confirmed: medium to high under this audit's anchors (theft of a login with real preconditions: an app-URI login in the vault, an attacker-registered derived domain, and a steered agent or one person click).

**Root cause claimed:** sites::site_host (src/sites.rs:26-33) treats the host of a URL of any scheme as a web host. For non-special schemes the url crate's host is an opaque string (an Android package id in reverse-DNS order), not a DNS name, yet it flows into registrable_domain and becomes the login's site for check_origin; no scheme allowlist exists on the login side of the match.

**Trace:**

- entrypoint: `src/server.rs:684` (Server::dispatch Request::Fill). a same-UID caller on the socket (the browser engine acting for an agent's browser tool, or the app on the person's pick) names the login and the frame's https origin
- propagation: `src/fill.rs:91` (fill::check). the login's domain comes from sites::login_domain(&record.site) with no scheme check
- propagation: `src/sites.rs:28` (sites::site_host). any site containing :// is parsed with Url::parse whatever its scheme; the Host::Domain of a non-special URL is its opaque authority (the package id), lowercased at line 30 and returned as a web host
- propagation: `src/sites.rs:20` (sites::registrable_domain). psl::domain_str over the reversed package id yields its last two labels when the last is a listed suffix, e.g. android.shopping
- propagation: `src/sites.rs:67` (sites::check_origin). an https origin whose registrable domain equals that derived domain is accepted
- sink: `src/server.rs:939` (Server::fill). the reply line with the login's username and password in clear is written to the engine, which types them into the page

**Evidence:**

- `src/server.rs:714`: Request::Add builds NewSecret with the caller's site unchanged, so an imported app credential's site such as androidapp://com.amazon.mShop.android.shopping reaches the vault verbatim
- `src/vault.rs:502`: put_as stores the site as given (lines 497-501) after model::validate_site only; no normalization or scheme check for a login
- `src/model.rs:478`: validate_site accepts any site of 1 to 200 printable characters
- `src/sites.rs:28`: let url = if site.contains("://") { Url::parse(site).ok()? } else { ... https:// ... }: no scheme allowlist
- `src/sites.rs:30`: Host::Domain(domain) => Some(domain.trim_end_matches('.').to_ascii_lowercase()): an opaque non-special host is accepted as a domain
- `src/sites.rs:56`: check_origin refuses a non-https page, showing that only web origins are meant to count; the login side (site_host) has no equivalent
- `src/fill.rs:91`: fill::check derives the login's domain from record.site with no scheme check before check_origin
- `src/sites.rs:76`: generate_login's normalize_new_site uses the same site_host, so it also accepts app-URI sites; no extra impact because the caller picks a new login's site
- `Cargo.lock:2512`: url 2.5.8 (and psl 2.1.256 at line 1541) are the library versions whose opaque-host and suffix behavior decides the derived domain

**Blockers:**

- no Rust toolchain or OS-enforced sandbox in the audit container, and no url or psl crate sources on disk: the url 2.5.8 opaque-host result for androidapp:// and android:// URIs and the psl 2.1.256 registrable domain of the reversed package ids cannot be run or read
- whether the person's real logins are stored with app-URI sites depends on the importer and Passwords screen in volgenic/app (the threat model says the import preview leaves some rows out 'with why'), outside this repository and outside this verifier's allowed reading
- whether a given derived domain (e.g. android.shopping, mobile.app) is unregistered or attacker-registrable is a live DNS/registry fact not checked (no network)

**Local check (bounded, in a sandbox):**

In a sandboxed checkout of f5b223f with a Rust toolchain, no network and a throwaway HOME: add a scratch example or a temporary main in a scratch copy (never committed) that prints vault::sites::login_domain("androidapp://com.amazon.mShop.android.shopping"), login_domain("android://AAAA@com.example.mobile.app/"), and check_origin("https://android.shopping", <first Ok>) and check_origin("https://www.mobile.app", <second Ok>). Expect Ok("android.shopping"), Ok("mobile.app") and both check_origin calls Ok; any Err refutes. Then with a throwaway vault (vault init in the throwaway HOME, daemon run by hand): add a dummy login named x with username "dummy-user", password "dummy-pass", site androidapp://com.amazon.mShop.android.shopping, and send {"protocol":2,"op":"fill","name":"x","origin":"https://android.shopping","fields":["password"]} on the socket; a reply with values.password "dummy-pass" confirms, a site_mismatch refutes. Bound: 60 s wall clock, scratch-only writes.

**Owner-observed check (read-only):**

Owner-observed, no real data: in Volgenic for Mac, Settings > Your vault > Import passwords..., import a hand-made Bitwarden or Chrome CSV with one dummy row (name test-app, site androidapp://com.example.mobile.app, username dummy, password dummy-pass); note whether the preview leaves the row out. If saved, run `vault list --json` and check whether its site is stored as the app URI; then delete it. Fix: in sites::site_host accept only http, https or no scheme and return None otherwise (so login_domain answers site_mismatch and normalize_new_site invalid_secret); regression case login_domain("androidapp://com.x.mobile.app") is an error.

## 4. A relayed hub can seal an API key whose rule names any host and port, and have the vault call and read services on the owner's private network

Fingerprint: `rules.rs/validate_host:sealed-rule-host-and-port-reach-owner-private-network`

**Why this priority:** Through relayed ops alone, a hub can read internal HTTPS services from the owner's own network position, with no agent, no update and no approval. A resolver filter for sealed rules closes it.

Source-verified at f5b223f. The hub reads the vault's intake public key from the relayed status op (src/vault.rs:1270, relayed by volgenic/host fleet/vault/requests.mjs statusResult), seals an api-key object of its own whose rule names an internal host (a tailnet name such as nas.tailXXXX.ts.net, an intranet name, a /etc/hosts or *.localhost name) and any port 1-65535, and adds it under a new name with relayed add_sealed (in the relay's OPS; requests.mjs passes name, kind, sealed_base64 and replace through untouched). The only sealed-intake control, the replace refusal for kinds without fixed hosts (src/server.rs:521), protects stored keys but not the addition of a new key with a sealer-chosen rule; age has no sender authentication, and parse_rule/validate_host are syntactic only. The hub then sends relayed proxy calls (in OPS) with any method, path, headers and body the rule it wrote allows. The vault resolves the name with the system resolver of the owner's machine, connects from there, and returns the upstream status, every header and the body (up to 10 MiB from the vault, 4 MiB through the relay) to the hub. No resolved-address or port policy exists anywhere in the crate. The remaining barrier is TLS: the service must present a certificate valid for that exact name under the owner's trust store (Tailscale HTTPS certificates on *.ts.net, which are publicly trusted, corporate or MDM CAs, mkcert roots). When TLS or connection fails, the error text ("timed out after 30 seconds" vs "couldn't connect (DNS, network or certificate)", passed to the hub as ErrorReply.message, which the relay forwards up to 2,000 characters) plus latency let the hub probe which names and ports answer. Redirects are off, literal and hex IPs are refused by the host_str equality check, and the vault's dummy key goes only into the hub's own header, so the effect is network reach and read, not theft of a stored secret. Calibration: the threat model accepts that a hacked hub can seal values of its own and, through agents, do what a hijacked agent can, and it lists as open (O2) that a hacked hub can ship its own vault build; none of those rows names the vault host's network position, and this path needs no agent, no update and no device approval, leaving only add and proxy audit lines. The same unfiltered resolver is also used by stream with an api-key, which is not relayed (same root cause, same fix).

**Root cause claimed:** Rule host validation is syntactic only (src/rules.rs validate_host refuses only an all-digit last label; parse_rule refuses only port 0), and the proxy client (src/proxy.rs client) resolves with reqwest's default system resolver and connects with no check of the resolved address or port, while add_sealed accepts a new api-key and its rule from anyone who can seal to the published intake key.

**Trace:**

- entrypoint: `src/server.rs:513` (Server::dispatch, Request::AddSealed). Relayed add_sealed (volgenic/host requests.mjs OPS) with a hub-sealed api-key object, replace=false, a name not yet used.
- propagation: `src/intake.rs:94` (intake::open). Opens any age file sealed to the intake key (published by status at src/vault.rs:1270); only the sealed name and kind are matched against the request.
- propagation: `src/server.rs:535` (Server::dispatch, Request::AddSealed). The sealed RuleInput goes through RuleInput::parse (src/protocol.rs:261) to rules::parse_rule.
- propagation: `src/rules.rs:259` (rules::validate_host). Accepts any lower-case LDH name with a dot and no trailing dot whose last label is not all digits; nothing about where it resolves.
- propagation: `src/rules.rs:160` (rules::parse_rule). Only port 0 is refused; any port 1-65535 is stored with the rule.
- propagation: `src/vault.rs:427` (Vault::put_as). Reached through Vault::put (src/vault.rs:389) from src/server.rs:554: stores the hub's dummy key and rule under the free name (site defaults to the rule host), commits and backs up.
- propagation: `src/server.rs:491` (Server::dispatch, Request::Proxy). Relayed proxy by that name with hub-chosen method, path, headers and body.
- propagation: `src/server.rs:1465` (Server::proxy). The destination is checked only against the rule (check_destination), which the hub wrote; proxy::check applies method, path, header and key-parameter checks of that same rule.
- propagation: `src/proxy.rs:39` (proxy::client). reqwest client with no redirects, no env proxy, https_only and the OS trust store; default system resolver, no resolve()/dns_resolver filter and no connected-address check (test_api_host is a no-op without the test-upstream feature).
- sink: `src/proxy.rs:157` (proxy::send). Connects from the owner's machine to whatever address the rule's name resolves to and reads the reply, or maps a failure through describe_send_error; server.rs:1504 returns status, headers and body to the relayed caller.

**Evidence:**

- `src/rules.rs:274`: The only address-like refusal: a last label of all digits. No loopback, RFC 1918, CGNAT 100.64/10, link-local, ULA or .localhost/.local/.internal/.home.arpa check, and none after resolution.
- `src/rules.rs:160`: parse_rule refuses port 0 only.
- `src/server.rs:521`: Strongest sealed-intake control: replace is refused for kinds without a kind-table entry (api-key), so the hub cannot touch a stored key, but adding a new api-key with its own rule under a free name proceeds.
- `src/proxy.rs:43`: https_only(true); with lines 45 and 47 the OS trust store is the remaining barrier, which internal services with publicly-trusted (Tailscale *.ts.net), corporate/MDM or mkcert certificates pass.
- `src/proxy.rs:135`: host_str equality with rule.host blocks literal and hex-spelled IPv4 and IDNA rewrites before a connection (R7's literal form holds) but says nothing about the address a name resolves to.
- `src/proxy.rs:230`: describe_send_error separates a timeout from a connect failure (DNS, refused and certificate failures share one text); the message reaches the caller via ErrorReply.message (src/protocol.rs:1494) and the relay forwards it.
- `src/server.rs:1504`: ProxyReplyOut returns the upstream status, every header and the body to the relayed caller.
- `src/vault.rs:1270`: The intake recipient is in status, which the host relays to the hub as statusResult.intake.

**Blockers:**

- No Rust toolchain or OS-enforced sandbox in the audit container, so the outbound connection, the resolver's use of /etc/hosts, MagicDNS and *.localhost, and reqwest's is_timeout/is_connect classification of connect timeouts and failed TLS handshakes were not observed.
- Deployment fact: whether an owner's primary host reaches an internal HTTPS service whose certificate is valid for its name under that host's trust store (Tailscale serve/HTTPS on *.ts.net, a corporate or MDM CA, an mkcert root with /etc/hosts or *.localhost names), and whether such a service trusts the caller by source address or tailnet identity.
- Design fact: the threat model accepts that a hacked hub can seal values of its own and 'through agents, can do what a hijacked agent can', and lists O2 (a hacked hub can ship its own vault build) as open; the owner must say whether that covers silent, agent-free, update-free requests from the vault host's own network position (host loopback, host-only DNS, tailnet identity), which isolated worker containers do not have.

**Local check (bounded, in a sandbox):**

In an OS-enforced sandbox with no external network and a throwaway HOME: cargo build with the test-upstream feature off. Make a throwaway CA and a certificate for internal.test, add the CA to the sandbox's system trust store and '127.0.0.1 internal.test' to the sandbox's /etc/hosts, and run a TLS server on 127.0.0.1:8443 that answers GET / with the body 'internal-ok'. vault init, start the daemon, read intake_recipient from status, age-encrypt {"v":1,"name":"probe","kind":"api-key","rule":{"host":"internal.test","port":8443,"methods":["GET"],"path":"/","header":"X-Dummy: {key}"},"value":"dummy-value-123"} to it, send {"op":"add_sealed","name":"probe","kind":"api-key","sealed_base64":...,"replace":false} then {"op":"proxy","name":"probe","method":"GET","path":"/","headers":{}} on the socket. Expected if the claim holds: ok:true, status 200, body 'internal-ok'. Then add three more probes pointing at internal.test port 8444 (closed), a name mapped in /etc/hosts to 10.255.255.1 (unrouted) and a port with a plain-HTTP listener, and record each reply's error, message and wall time. Expected: distinguishable message and/or latency. Delete the probes afterwards.

**Owner-observed check (read-only):**

Owner-observed on a primary host with Tailscale HTTPS or an internal CA: list which internal HTTPS names validate from that host (curl -sv https://<name>/ using the system store) and whether a Volgenic worker container on the same host can reach the same names; if the vault host reaches services the containers cannot, the vault adds network reach beyond the accepted agent path. No relayed probe is needed to answer this. Fix direction: resolve in a custom reqwest dns_resolver that refuses loopback, RFC 1918, CGNAT 100.64/10, link-local, ULA and unspecified addresses for any rule that arrived sealed (keep the owner's own vault add free to name internal hosts, or require the recovery key for that), optionally restrict sealed rules to port 443, and collapse timeout and connect failures to one message for proxy callers.

## 5. Proxy and stream echo scrub matches only whole, zero-aligned forms of the bare key, so a truncated, base64-shifted or re-encoded echo of the request URL or auth header would reach the caller

Fingerprint: `scrub.rs/needles/whole-aligned-forms-miss-partial-shifted-and-reencoded-echo`

**Why this priority:** The scrub is the only layer between an echoing upstream and a hub or agent that should use a key without seeing it. Query-placed keys (0.7.0) let the caller choose the key's offset.

R12 withholds a reply only if it contains one of a fixed list of byte strings built from the bare key: the raw key, base64 of the key alone in four alphabets, hex in two cases, and percent-encoding with exactly `-._~` left raw (src/scrub.rs:13-37), each matched whole by memmem (src/scrub.rs:45-46). The proxy (src/proxy.rs:183-188, hub-reachable through volgenic/host's relayed `proxy` op, whose status, headers and body go back to core) and stream (src/stream.rs:365-372, 386, 403) use that set. The vault never sends the key alone: a query rule (#8940) writes `https://host<path>?<param>=<percent-encoded key>&<caller query>` (src/proxy.rs:89-110, also stream.rs:459), and header rules and every stream kind write `<prefix><key>` (`Bearer ` for kinds, src/kinds.rs:152). Source therefore determines that these echo shapes pass the scrub: (1) a reflection cut one or two characters before the key's end; for a query rule the caller moves the key's offset by the path length (up to 8192 bytes, src/rules.rs:283), but only on sub-paths of the rule's prefix (path_within, src/rules.rs:467-474; for Namecheap's `/xml.response` that means `/xml.response/<pad>`), so the cut can be steered only where the upstream echoes such a sub-path request; (2) base64 of a URL, query or header value, where the key starts at an offset not divisible by 3 (fixed at 7 mod 3 = 1 for `Bearer ` and for a bare `ApiKey=` query echo, caller-chosen through the path for a whole-URL echo), and in any alignment when the key has bytes outside `-._~`/alphanumerics, since the URL carries the percent-encoded key while the base64 needles encode the raw one; (3) a re-encoding outside the list: `%7E` for `~` (PHP urlencode), `\/` for `/` (PHP json_encode default), XML numeric entities, or a UTF-16 body (Accept and Accept-Charset are not refused, src/rules.rs:113-127; a non-UTF-8 body goes back as body_base64, src/server.rs:1500-1503). R12 as written in the threat model lists only the forms the code implements, but the model's own promise is that a caller never receives the credential in any common form, and the scrub is the only layer between an echoing upstream and a hub or agent that is meant to use the key without seeing it. Not established: that any upstream reached under a stored rule or kind (Namecheap or another) echoes the request in one of these shapes; the threat model accepts a malicious endpoint receiving the key, so the impact rests on an honest upstream's echo format. The merged duplicate (src/scrub.rs:needles:base64-only-at-key-alignment, header prefix and stream path) is the same root cause in needles() and is folded into this record; only its offset is fixed by the prefix rather than chosen by the caller.

**Root cause claimed:** scrub::needles (src/scrub.rs:13-37) builds only whole forms of the bare key at alignment zero with one percent-encoding convention, and contains_any/StreamScrub match only those whole forms, while proxy::url_with_key and the header builders place the key after vault- and caller-controlled bytes; the scrub proves only that one exact rendering of the full key is absent, not that the key cannot be reconstructed from the reply.

**Trace:**

- entrypoint: `src/protocol.rs:728` (parse proxy op). A socket caller (any same-UID process, or core through volgenic/host's relayed `proxy` op) supplies method, path with query, headers and body as free text.
- propagation: `src/rules.rs:283` (check_path_and_query). Paths up to 8192 bytes are accepted; together with path_within (src/rules.rs:467) any sub-path of the rule's prefix is allowed, so the caller can lengthen the path before the key.
- propagation: `src/proxy.rs:91` (url_with_key). The caller's path is written before `?<param>=<key>`, so the key's byte offset in the URL is origin + path + param + 2.
- propagation: `src/proxy.rs:157` (send). The URL carrying the percent-encoded key goes to the rule's upstream, which may reflect it in its reply.
- propagation: `src/proxy.rs:184` (send echo check). Only contains_any over the whole, zero-aligned needle forms decides whether the reply is withheld.
- sink: `src/server.rs:1504` (Server::proxy reply). Status, every reply header and the body (text, or base64 when not UTF-8) go back to the caller, and through the host relay to core.

**Evidence:**

- `src/scrub.rs:17`: Base64 needles are engine.encode(raw) of the bare key only: they match an echo only where the key begins at an offset divisible by 3 and appears raw, not percent-encoded, in the encoded data.
- `src/scrub.rs:24`: The percent-encoded needles keep `~` raw and encode everything outside `-._~` and alphanumerics; `%7E`, `+`, `\/`, XML entities and UTF-16 are not among the forms.
- `src/scrub.rs:46`: contains_any uses memmem for each whole form; a truncated or split-and-reassembled echo never matches.
- `src/proxy.rs:98`: The vault percent-encodes the key into the URL; the upstream decodes it and may re-encode it differently when it echoes.
- `src/rules.rs:467`: path_within admits the exact prefix or prefix + `/...`, so path padding is possible only on sub-paths of the rule's prefix; an exact-path-only upstream gives a fixed offset.
- `src/rules.rs:113`: REFUSED_HEADERS has no Accept or Accept-Charset entry, so the caller can ask for another reply representation.
- `src/server.rs:1500`: A non-UTF-8 reply body is returned as body_base64, so a UTF-16 echo reaches the caller intact after passing the byte-level scrub.
- `src/kinds.rs:152`: Stream kinds send `Bearer ` + token (7 bytes), so base64 of the echoed header value puts the token at offset 1 mod 3, which no needle matches.
- `src/stream.rs:386`: StreamScrub uses the same needles_of set for streamed bodies (and contains_any at stream.rs:372 for headers), so the stream path shares the gap.

**Blockers:**

- Whether any upstream reachable under a stored proxy rule or stream kind (Namecheap's api.namecheap.com/xml.response for #8940, or another) reflects the request URL, query or auth header truncated, base64-encoded, re-encoded or in a caller-selectable charset is a third-party provider fact not visible in the repository; without such an echo nothing reaches the caller.
- no Rust toolchain or OS-enforced sandbox in the audit container, so the scrub's miss on shifted, truncated and re-encoded forms is established by source trace only and was not executed against a local echo fixture.

**Local check (bounded, in a sandbox):**

In a sandbox with a Rust toolchain, no network beyond loopback, scratch-only writes: with a dummy SecretValue `AbCd~Ef/gh+ij=KLmn0123` (a) for paths `/p`, `/p/a`, `/p/aa` build proxy::url_with_key("https://api.example.test", Some("ApiKey"), &key, path, None), STANDARD-encode each URL and call scrub::contains_any(encoded, &scrub::needles(&key)); expected under the bug: false for all three (percent-encoded key inside), and for a key of only alphanumerics false for two of three path lengths; (b) take the URL cut one byte before the key's end: expected false; (c) a copy with `~` replaced by `%7E`, and the raw key with `/` replaced by `\/`: expected false; (d) StreamScrub::new(&[&token]).push(STANDARD.encode(b"Bearer " + token)) for token `DUMMY-TOKEN-0001`: expected Ok with the bytes; (e) a `--features test-upstream` build with VAULT_TEST_API_HOST and VAULT_TEST_CA and a loopback TLS server that answers the request URL truncated at 120 bytes; send a proxy op whose path pads the cut to one character before the key's end and confirm the reply is returned (no echo_blocked). Fix check: the same probes return echo_blocked after needles adds shifted base64 forms (raw and percent-encoded key, offsets 1 and 2, with the boundary characters dropped) and the alternate percent/JSON escapes.

**Owner-observed check (read-only):**

Owner-observed, non-destructive, with the owner's own key and the owner reading the replies (not an agent): for each query-placed key (Namecheap), run `vault proxy` with a GET to `/xml.response` with a deliberately invalid Command, and to a sub-path such as `/xml.response/x`, and read whether any reply (error XML, RequestedCommand, debug or Server fields, 4xx page) contains the request URL or query in any form, whole or cut. Repeat for any other API-key rule with a debug, echo or error endpoint under its prefix. Namecheap API calls are free; no paid provider is called.

## 6. Linux TPM seal wraps the key that was a plain file and never re-keys vault.bin, so an earlier copy of vault.key opens every later vault file

Fingerprint: `keyprotect/seal-keeps-plain-key-no-rekey`

**Why this priority:** The sealed state's stated promise, that a copied disk can't open the vault, does not hold for a vault that was once unsealed. It needs one owner check of old backups or snapshots.

On Linux the vault key is always written first as the plain 0600 file vault/vault.key (keyprotect::store_new, at init and at restore). A vault made before sealing existed, or on a machine without a usable TPM or systemd 256 at the time, keeps that plain file for as long as that lasts. When the key is later sealed (`vault install` -> reseal_if_possible -> keyprotect::protect -> sealed::seal), systemd-creds encrypts that same key file, and the plain file is overwritten in place with 32 zero bytes and unlinked. Nothing makes a new key or encrypts vault.bin again: Vault::commit saves every later vault.bin under the same self.key, and store::load accepts any 32-byte key that passes the AEAD. So a home-folder backup or snapshot taken while vault.key was plain, or the old block left by the in-place zero write on a copy-on-write filesystem, an untrimmed SSD or a data journal, still holds a key that decrypts the current vault.bin and every later one. With that old key and any later copy of vault.bin (a later home backup or the stolen drive, which the seal claims are safe), the holder can put both in an empty vault folder on any machine. With no vault.key.cred there, keyprotect::load reads the plain file and Vault::open decrypts every secret, including secrets added or changed after the seal. The source claims the opposite for the sealed state (keyprotect/mod.rs:16, 'a copy of the disk (a stolen drive, a backup of the home folder) can't open the vault anywhere else'), and so does the running design's R35 ('the disk without this machine's TPM can't open the vault'). `vault status` then reports 'sealed ...; no plain copy'. Calibration: secrets stored while the key was plain are already exposed to whoever holds a backup from that time, which the threat model accepts for the no-TPM state. The new exposure is everything stored after the seal. The code does follow the running 2026-11-14 R35's own steps (encrypt the key file, then overwrite and delete it). The rule that 'a key that was ever a plain file is replaced at the seal' comes from the 2026-11-17 block, which is marked proposed in PR 24. That PR is not in this history, and no rekey, reseal or seal_pending code exists in this tree. Exploitation needs a surviving pre-seal copy of the key, which is a deployment and filesystem fact.

**Root cause claimed:** The seal wraps the existing key instead of replacing it. keyprotect::store_new writes the key to a plain file before any seal (keyprotect/mod.rs:95-102, called at vault.rs:129 and vault.rs:1378). sealed::seal passes that file's path to systemd-creds (keyprotect/mod.rs:275) and then overwrites it in place with zeros before unlinking it (keyprotect/mod.rs:300-305). install::reseal_if_possible seals a long-lived plain key unchanged (install.rs:264-265). No code path makes a new key and saves vault.bin under it when a key that was once plain gets sealed: Vault::commit always saves under the same self.key (vault.rs:299). An old plain copy of the key therefore stays valid for every later vault.bin (store.rs:318-323).

**Trace:**

- entrypoint: `src/vault.rs:238` (vault::Vault::open). Someone outside the device boundary who holds an old home-folder backup with vault/vault.key, plus a later copy of vault/vault.bin from a later backup or the stolen disk, puts both in an empty vault folder on any machine (no vault.key.cred) and runs the vault (`vault daemon` or `vault list`). Open loads the key from that folder.
- propagation: `src/keyprotect/mod.rs:139` (keyprotect::load). With no sealed file present, load goes straight to load_file. That only checks for a regular 0600 file owned by the caller and exactly 32 bytes (mod.rs:107-123), which the copy's holder meets on their own machine. Nothing ties the key to the TPM.
- propagation: `src/install.rs:264` (install::reseal_if_possible (called from install::install at install.rs:175, Linux, existing vault)). When the owner later runs `vault install` on a machine that can now seal, it loads the existing plain key and passes that same key to keyprotect::protect (install.rs:265). It makes no new key and does not encrypt vault.bin again.
- propagation: `src/vault.rs:129` (vault::init). A new vault's key is written as a plain file first (store_new). Then vault.bin is saved under it (vault.rs:152), and only after that is it sealed (vault.rs:153). Restore does the same at vault.rs:1378, 1408 and 1409. Even on a TPM machine, the key's bytes reach the disk (sync_all at keyprotect/mod.rs:102).
- propagation: `src/keyprotect/mod.rs:275` (keyprotect::sealed::seal). systemd-creds is given the plain key file's path, so the sealed credential wraps the same 32 bytes that were on disk in plain.
- propagation: `src/keyprotect/mod.rs:301` (keyprotect::sealed::seal). The plain file is reopened and overwritten in place with 32 zero bytes, then unlinked at mod.rs:305. The comment at :300 says this is best effort on an SSD. Earlier backups or snapshots, and any remnant of the old block, are untouched.
- propagation: `src/vault.rs:299` (vault::Vault::commit). Every later change saves vault.bin under the same self.key. No code anywhere in the tree replaces the key (no rekey or reseal).
- sink: `src/store.rs:322` (store::load). XChaCha20-Poly1305 decryption with the supplied key succeeds for the current vault.bin, because it was encrypted under the old key. Every stored secret, including those added after the seal, is returned in plaintext to whoever holds the old copy.

**Evidence:**

- `src/keyprotect/mod.rs:16`: The module claims that once the key is sealed, 'a copy of the disk (a stolen drive, a backup of the home folder) can't open the vault anywhere else'.
- `src/keyprotect/mod.rs:95`: store_new creates vault/vault.key (create_new, 0600) and writes the raw 32-byte key to it (line 101), synced at line 102.
- `src/keyprotect/mod.rs:300`: The comment says the in-place overwrite is best effort on an SSD. The key itself is never rotated.
- `src/install.rs:265`: reseal_if_possible seals the existing key as it was loaded: keyprotect::protect(&paths.dir, &key).
- `src/keyprotect/mod.rs:41`: describe() then reports 'sealed to this machine's TPM 2.0 by systemd-creds (vault.key.cred); no plain copy', which `vault status` shows.
- `src/keyprotect/mod.rs:135`: load's own comment says that when both files exist they 'hold the same key': the sealed key is the plain key, by design.
- `src/store.rs:318`: store::load builds the cipher from whatever 32-byte key it is given. save (store.rs:282) always uses the caller's key, and every caller passes the one key stored at init or restore, so an old plain key decrypts every later vault.bin.

**Blockers:**

- no Rust toolchain or OS-enforced sandbox in the audit container
- Whether a pre-seal copy of vault.key still exists outside the TPM is a deployment and filesystem fact that source cannot settle. It could be a home-folder backup or snapshot taken while the key was plain (a vault made before sealing existed, or before the machine had a usable TPM or systemd 256), or the old block left by the in-place zero write on a copy-on-write filesystem (btrfs, ZFS), a data-journaled ext4 or an untrimmed SSD.

**Local check (bounded, in a sandbox):**

Use a disposable Linux VM (systemd 256 or later, a Rust toolchain, no network) with a dummy owner account, and build the vault at f5b223f. (1) Start the VM with no TPM device so `systemd-creds has-tpm2` fails. Run `vault install`, then confirm `vault status --json` shows key_protection.kind `file`. Copy ~/.local/share/volgenic/vault/vault.key to /tmp/old-key as the 'old backup'. (2) Shut down, attach a software TPM (swtpm, tpm2 device), boot and run `vault install` again. Confirm it prints 'sealed to this machine's TPM 2.0' and that `vault status` shows 'no plain copy'. (3) Run `vault add` with a dummy API key named after-seal-dummy (fake value) so vault.bin is rewritten after the seal, and copy vault.bin to /tmp/new-bin. (4) In a second, fresh dummy account (or a second VM with no TPM), run `vault install` once so the folders exist, stop the daemon, delete that account's vault.key, vault.key.cred and vault.bin, then put in /tmp/old-key as vault.key (0600) and /tmp/new-bin as vault.bin. Start `vault daemon` and run `vault list`. Expected if the finding holds: the daemon opens without error and lists after-seal-dummy. Optional remnant check: repeat steps 1-2 on a btrfs loop image and search the image's raw blocks for the 32 bytes saved in step 1.

**Owner-observed check (read-only):**

Owner-run, read-only, prints no secret: on a Linux vault host where `vault status --json` reports key_protection.kind `tpm2`, compare the date of ~/.local/share/volgenic/vault/vault.key.cred with the vault's creation date in `vault status`. If the vault existed before the seal, check whether any home-folder backup, btrfs or ZFS snapshot, or Timeshift or snapper snapshot older than vault.key.cred contains ~/.local/share/volgenic/vault/vault.key (list the file name only). If one does, that old file opens today's vault.bin, and the fix plus a re-key (or deleting those snapshots and rotating the secrets) is needed.

## 7. A relayed hub can fill the vault with sealed records so the owner's payments, wallet creation, adds and plan imports are refused

Fingerprint: `vault.rs/check_fits:shared-aggregate-cap-fillable-by-relayed-add_sealed-blocks-owner-sign-and-wallet-create`

**Why this priority:** About 256 relayed add_sealed calls can stop the owner's local payments and wallet creation, which a hub otherwise can't touch.

The only bound on what the vault holds is one aggregate size shared by every principal: check_fits refuses a change once the backup plaintext plus 4 KiB passes 16 MiB. add_sealed is one of the ops volgenic/host relays from the hub (fleet/vault/requests.mjs OPS; argsFor checks only that name is 1 to 128 characters and kind and sealed_base64 are non-empty strings, passing sealed_base64 untouched, at most 16 requests in flight, no count or rate limit), the intake public key is in the status reply, and anyone can seal to it, so the hub can add records under any new names with no count limit. A login value of 16 KiB of bytes >= 100 serializes as a JSON byte array of about 64 KiB (serialize_bytes), so roughly 256 relayed add_sealed calls (kind login, any site, a username) reach the cap; smaller values close most of the remaining slack, and rename (also relayed) runs no check_fits, so 64-character renames push the measured size past the threshold in small steps. From then on every check_fits-guarded change is refused with 'the vault is full': sign_payment (including a fee bump at the same nonce) and sign_cancel, create_wallet (recovery-key gated), add, generate_login, add_sealed from the owner's app, import_plans and import_logins. Renew, delete, rename, claim_refresh, set_rule, set_wallet_caps and confirm_kit run no check_fits, and uses (proxy, stream, totp, fill, lease) change no records, so secrets stay usable and renewals continue. Recovery is deleting the hub-added records one by one (each a commit with a full backup of up to 16 MiB) or restoring an earlier generation with the recovery key; while the hub stays compromised it re-adds them. Verification established every vault-side step from source (all cited lines checked at f5b223f). Calibration: a hacked hub can already delete every non-wallet record through relayed delete, the threat model already accepts that it can make up sealed values, and core-initiated payments already pass through the hub, so the incremental harm is that a compromised hub can refuse the owner's local changes it otherwise cannot touch: local payments signed through the socket, recovery-key-approved wallet creation and local adds. That fits the audit's medium anchor (denial of service) with a low likelihood (requires a compromised hub), and is at most medium overall.

**Root cause claimed:** Vault::check_fits (src/vault.rs:794-807) enforces only one vault-wide size budget, shared between records any relayed caller can add through add_sealed and the owner's own changes, with no per-source budget, record-count cap or reserve for spend entries and wallets; Vault::rename (src/vault.rs:1091-1113) grows the measured size without check_fits.

**Trace:**

- entrypoint: `src/server.rs:513` (Server::dispatch Request::AddSealed). Relayed add_sealed: name, kind and sealed_base64 from the hub; replace false needs no kind-table entry.
- propagation: `src/intake.rs:96` (intake::open). Only a per-value bound (64 KiB base64); any sealer can produce a valid object naming the request's name and kind.
- propagation: `src/server.rs:554` (Server::dispatch Request::AddSealed). with_vault(|vault| vault.put(new, replace)) under the change lock.
- propagation: `src/vault.rs:503` (Vault::new_record). Per-record bound only: value 1 byte to 16 KiB; no limit on how many records exist.
- propagation: `src/vault.rs:451` (Vault::put_as). A new name is pushed as a new record.
- propagation: `src/vault.rs:1104` (Vault::rename). Relayed rename lengthens a name and commits without check_fits, so the hub can push the measured size past the threshold.
- propagation: `src/vault.rs:702` (Vault::sign_payment). Every payment, including a replacement at the same nonce, runs check_fits after recording its spend, so a full vault refuses every signature.
- propagation: `src/vault.rs:630` (Vault::create_wallet). The owner's recovery-key-approved wallet creation is refused.
- propagation: `src/vault.rs:836` (Vault::import_plans). The host's R41 plan import is refused.
- sink: `src/vault.rs:796` (Vault::check_fits). measured + 4096 > MAX_VAULT_PLAINTEXT refuses the change: 'the vault is full'.

**Evidence:**

- `src/backup.rs:30`: MAX_VAULT_PLAINTEXT = 16 MiB, the single aggregate cap.
- `src/model.rs:535`: A value is serialized as a byte array (serialize_bytes), so each byte of a 16 KiB value takes up to four characters in the measured JSON.
- `src/vault.rs:1270`: The status reply carries the intake public key, so the hub can seal values of its own.
- `src/vault.rs:763`: sign_cancel also runs check_fits and is refused on a full vault.
- `src/vault.rs:958`: import_logins also runs check_fits and is refused on a full vault.
- `src/model.rs:472`: Names may be 1 to 64 characters, so a rename adds up to 63 bytes per record with no size check.
- `src/vault.rs:898`: renew skips check_fits and ready_for_change, so renewals are not blocked (the boundary holds for them).
- `src/vault.rs:1084`: delete removes a record with no check_fits, so the owner can recover one record per commit; wallets are refused deletion (line 1078).

**Blockers:**

- no Rust toolchain or OS-enforced sandbox in the audit container
- Whether the hub-to-host channel delivers a few hundred add_sealed requests of about 22 to 64 KiB each was read from volgenic/host source (fleet/vault/requests.mjs argsFor: shape checks only, MAX_IN_FLIGHT 16, no count or rate limit) as context, not observed; no transport message-size limit was found there.

**Local check (bounded, in a sandbox):**

In a sandbox with no network and a throwaway HOME: vault install and run the daemon by hand; create a test wallet on ethereum with the throwaway kit's recovery key; read intake_recipient from vault status --json; for n in 1..300 seal {"v":1,"name":"fill-n","kind":"login","site":"example.com","username":"u","value":"<8192 copies of U+00E9, 16 KiB>"} with age -r <intake> and send {"op":"add_sealed","name":"fill-n","kind":"login","sealed_base64":"..."} on the socket until it answers 'the vault is full'; add smaller values, then rename fill records to 64-character names until one more 1-byte add is refused; then send one sign for the test wallet (dummy recipient, nonce and fees; nothing is broadcast), a wallet create, an add and an import_plan, and expect each refused with 'the vault is full'; confirm delete and rename still succeed and that deleting the fill records restores sign. Stop at the first refusal of sign.

**Owner-observed check (read-only):**

On a test vault only: confirm the core-to-host relay accepts add_sealed bodies of about 22 to 64 KiB and has no per-owner add count or rate limit, and note how long relaying 300 adds takes.

## 8. A relayed proxy refusal copies a caller-chosen header name (up to the 2 MiB request line) or path (up to 8 KiB) into the never-pruned audit log, so a compromised hub can fill the owner's disk about 3,000 times faster per request than the accepted rate

Fingerprint: `server.rs/proxy/refusal-detail-echoes-unbounded-caller-text-into-unpruned-audit-log`

**Why this priority:** It multiplies the accepted audit-growth rate by about 3,000 for a relayed caller. A full disk stops every use, change and renewal. The fix is to cut the detail field like the path field.

Source trace at f5b223f holds. Server::proxy bounds the audit line's path field to 200 characters and its method to 16 (src/server.rs:1436-1441), but its fail closure copies the whole text of a RuleMismatch or BadRequest into AuditEvent.detail (src/server.rs:1443-1448). rules::check_caller_headers formats the full header name with Debug into 'bad header name {name:?}' whenever is_token fails, which any name over 128 bytes does (src/rules.rs:534, 557-559); nothing before it bounds the name except the 2 MiB request line (src/server.rs:239, src/protocol.rs:152), and Debug escaping can roughly double it again (a name of double quotes is 2 bytes per character in the request and 4 bytes per character once Debug-escaped and JSON-encoded), so one line is about 2 to 4 MiB. The sibling variant check_against_rule echoes a path of up to 8 KiB (src/rules.rs:283, 500-503). proxy is one of the eight ops volgenic/host relays from the hub, and its argsFor checks the method (letters, 1 to 16) and that the path starts with '/', but passes header names through unchecked (read as context only); the hub can name any existing API key with a rule, or add its own with add_sealed, whose sealed payload carries the rule. Each refused request is written best effort with append_unsynced and kept: rotation at 4 MiB renames and never deletes (src/audit.rs:82, 160-175), and R29 keeps every file. The threat model accepts that the files together have no size limit at about 700 bytes per model call; this path writes about 3,000 to 6,000 times that per request, so the hub's disk-fill cost per request drops by that factor, though bytes written still track bytes the hub sends (about 1:1 to 1:2). If the disk fills, source shows the closed failure: record() maps a failed flushed append to audit_unavailable (src/server.rs:371-376), which list, totp, proxy, renewal ('sending' line, src/server.rs:1340) and other uses call first, and ready_for_change refuses every change after a failed backup (src/vault.rs:346-357); recovery requires deleting audit files, which breaks the R29 chain. Same-UID local callers can do the same, which is accepted; the finding is the relayed-hub boundary. Whether the disk actually fills and how ENOSPC presents are runtime facts not observable here. Rated as a medium denial of service with a compromised-hub precondition at most; no secret is exposed.

**Root cause claimed:** Server::proxy's fail closure (src/server.rs:1443-1448) copies the full BadRequest and RuleMismatch text, which embeds unbounded caller input (the Debug-formatted header name at src/rules.rs:534 and the path at src/rules.rs:502), into AuditEvent.detail, while audit::append_line (src/audit.rs:155-191) writes any line with no per-line bound and the log has no aggregate bound or retention (src/audit.rs:76-82).

**Trace:**

- entrypoint: `src/server.rs:491` (Server::dispatch Request::Proxy). A proxy request, which volgenic/host relays from the hub, carrying a caller-chosen secret, method, path and headers map; the peer-UID check is the only gate and the relay runs as the owner.
- propagation: `src/server.rs:1436` (Server::proxy). Only the logged path field is cut to 200 characters (and the method to 16 at line 1440); the detail field gets no bound.
- propagation: `src/server.rs:1488` (Server::proxy). A proxy::check refusal goes to fail(error, event).
- propagation: `src/proxy.rs:69` (proxy::check). After the path and method pass the rule, the caller's headers are checked by check_agent_headers.
- propagation: `src/rules.rs:534` (rules::check_caller_headers). A header name that fails is_token (any name over 128 bytes) is Debug-formatted in full into the BadRequest text.
- propagation: `src/rules.rs:502` (rules::check_against_rule). Sibling variant: a path outside the rule's prefix, up to 8192 bytes, is formatted in full into the RuleMismatch text.
- propagation: `src/server.rs:1446` (Server::proxy fail closure). event.detail = Some(why.clone()) with no length bound, then self.audit(event) appends it unsynced.
- propagation: `src/audit.rs:169` (audit::append_line). Past 4 MiB the log is renamed to audit.log.<n> and kept; nothing ever deletes a rotated file.
- sink: `src/audit.rs:185` (audit::append_line). The whole JSON line, including the multi-megabyte detail, is appended to audit.log.

**Evidence:**

- `src/protocol.rs:152`: MAX_REQUEST_LINE = 2 MiB, enforced at src/server.rs:239 and 247, is the only bound on a header name's length before the refusal echoes it.
- `src/rules.rs:557`: is_token rejects names over 128 bytes, so an oversized name always reaches the echoing refusal rather than being refused with a fixed message.
- `src/rules.rs:283`: The path is bounded at 8192 bytes, so the path variant gives up to about 8 KiB of detail per line.
- `src/rules.rs:527`: Only the header count (64) is checked before the name loop; the first bad name ends the check with its full text.
- `src/audit.rs:82`: ROTATE_AT is 4 MiB and the doc comment says every rotated file is kept for the R29 chain.
- `src/server.rs:372`: record() turns a failed flushed append into audit_unavailable, so a full disk refuses list, totp, proxy and every other recorded use.
- `src/vault.rs:347`: ready_for_change refuses every change once a backup has failed and its retry fails (R19).
- `src/server.rs:1340`: A renewal's flushed 'sending' line comes before the refresh, so on a full disk logins are not renewed.

**Blockers:**

- no Rust toolchain or OS-enforced sandbox in the audit container
- Disk-full behaviour (ENOSPC on the audit append, the vault file save and the backup write, and how the daemon and the owner's other programs react) is a platform fact that must be observed, not read from source.
- Whether core and the host channel deliver a proxy request whose args carry a 2 MiB header name to the vault was read only as context (volgenic/host fleet/vault/requests.mjs argsFor passes header names unchecked; its comment cites core's 8,000,000-byte frame) and was not observed.

**Local check (bounded, in a sandbox):**

In a sandbox with no network, an empty environment, and HOME on a fresh 64 MiB tmpfs: build the vault at f5b223f, run vault install and start the daemon by hand; add an API key named demo with rule host example.invalid, methods GET, path prefix /v1. Send one socket request {"op":"proxy","name":"demo","method":"GET","path":"/v1/x","headers":{"<1,900,000 'a' characters>":"v"}} and observe a bad_request refusal with no network attempt and audit.log growing by about 1.9 MiB; send one with a 900,000-character name of double quotes and observe about 3.6 MiB of growth. Repeat the first until the tmpfs is full (about 30 requests), confirming rotated files are kept; then send list and observe audit_unavailable, and an add, observing backup_failed or audit_unavailable. Stop at the first such refusal and unmount the tmpfs.

**Owner-observed check (read-only):**

On a test owner and test machine only, never the owner's real vault: have core send one relayed proxy request naming a test API key with a 1 MiB header name through the host relay, and measure audit.log growth on that machine; record whether core or the host channel caps the request's size or rate.

## 9. A relayed delete followed by 49 renames pushes the deleted secret out of every local and mirrored backup

Fingerprint: `backup-prune-count-retention-flushable-after-delete`

**Why this priority:** Relayed delete plus 49 renames removes the deleted secret from every local and mirrored backup, the stated way back from a delete.

`delete` and `rename` are open to every owner-UID caller (server.rs:720-729), and the host daemon relays both from the hub with no rate limit beyond 16 requests in flight (volgenic/host fleet/vault/requests.mjs at 6ab0930, OPS and argsFor; context, not proof). The vault's stated recovery for an unwanted delete is the earlier backup generations (vault.rs:1068 'Earlier backup generations still hold it (R18)', the CLI prompt at main.rs:660 'Earlier backups keep it', and the threat model's 'earlier backup generations let a restore undo it'). Retention is count-only: every commit raises the generation and writes one new backup file (vault.rs:296-301, backup.rs:182), then `prune` removes every file of this vault older than the newest 50 (backup.rs:21, 191, 341-347), with no age floor and no pinning of the generation before a delete. Rename refuses only a taken or invalid new name (vault.rs:1094-1097), so A->B, B->A always succeeds and each is a full commit. After the delete at generation g, the file of generation g-1 (and every older one holding the value) is removed when generation g+49 is written, i.e. after 49 renames; the macOS mirror copies every local file and then runs the same prune on the mirror folder (mirror.rs:47-56), and it is triggered by the local folder changing (install.rs:487-489), so it drops those generations too; Linux has no mirror. The deleted TOTP seed, login or API key then exists in no file the vault writes, and `vault restore` cannot bring it back. The impact is destruction (no value is disclosed); same-UID code could delete the backup files directly, so the cross-boundary case is the hub-relayed caller, who can reach only the socket ops. Whether a copy survives outside the vault (iCloud Drive's Recently Deleted for the mirror folder, Time Machine or APFS snapshots) is an owner-environment fact this source cannot settle.

**Root cause claimed:** Backup retention is a fixed count of the newest 50 generations (backup.rs KEEP_GENERATIONS, prune) with no age floor and no pinning of the generation that preceded a delete, while any relayed caller can create unlimited cheap generations (rename, add_sealed, delete) with no rate limit, so the backups the delete mitigation relies on can be flushed by the same caller.

**Trace:**

- entrypoint: `src/server.rs:720` (Server::dispatch Request::Delete). Delete from any owner-UID socket caller, including the host daemon relaying a hub `delete` request; no confirmation or approval.
- propagation: `src/vault.rs:1084` (Vault::delete). Removes the record (wallets excepted) and commits; the doc comment at 1068 names earlier backup generations as what still holds it.
- propagation: `src/server.rs:726` (Server::dispatch Request::Rename). Each relayed rename runs Vault::rename, a full change.
- propagation: `src/vault.rs:1111` (Vault::rename). Commits a new generation for every rename; only a taken or invalid new name is refused, so alternating A->B, B->A always succeeds.
- propagation: `src/vault.rs:300` (Vault::commit). Raises the generation (297) and writes its backup through backup_now -> backup::write_and_verify.
- propagation: `src/backup.rs:191` (backup::write_and_verify). After writing and verifying the new generation's file, prunes the folder.
- sink: `src/backup.rs:345` (backup::prune). Removes every file of this vault older than the newest 50, including every generation that still held the deleted secret.

**Evidence:**

- `src/backup.rs:21`: KEEP_GENERATIONS = 50: retention is a count, with no age floor.
- `src/backup.rs:182`: One file per generation, named by the zero-padded generation, so each commit adds a file and prune sorts them oldest first.
- `src/backup.rs:343`: prune keeps exactly the newest 50 files and pins nothing (no exception for the generation before a delete).
- `src/vault.rs:1068`: Doc comment: 'Earlier backup generations still hold it (R18)', the stated recovery path for a delete.
- `src/main.rs:660`: CLI delete confirmation tells the owner 'Earlier backups keep it.'
- `src/vault.rs:1095`: rename refuses only a taken new name; no rate limit or cooldown on renames or commits.
- `src/vault.rs:297`: Every commit raises the generation, so each rename yields a distinct backup file (written_for only dedupes the same generation).
- `src/mirror.rs:56`: The mirror copies every local file, then prunes the mirror folder to the newest 50 of this vault, dropping the same generations.
- `src/install.rs:487`: The mirror LaunchAgent runs on WatchPaths of the local folder (and hourly), so it follows the flood and prunes the off-machine copy.
- `src/store.rs:173`: The default mirror folder is in iCloud Drive on macOS; Linux has no installable mirror (store.rs:176-181).

**Blockers:**

- no Rust toolchain or OS-enforced sandbox in the audit container
- Whether a copy of a pruned generation survives outside the vault's own folders (iCloud Drive's Recently Deleted for the mirror folder, Time Machine or local APFS snapshots of vault-backups/) is an owner-environment fact that decides whether the loss is permanent.
- That a compromised hub can send `delete` and `rename` at will rests on volgenic/host fleet/vault/requests.mjs (HEAD 6ab0930 relays both, at most 16 in flight) and core's VaultRequest2 path, which are outside this repository.

**Local check (bounded, in a sandbox):**

Build at f5b223f on Linux with HOME and XDG_RUNTIME_DIR pointed at a fresh temporary directory, no network. `vault install`, then run `~/.local/share/volgenic/bin/vault daemon` by hand. Add a dummy TOTP secret X (fake seed) and a dummy secret A. Record the generation G of the last backup holding X (`vault status`). Send {"op":"delete","name":"X"} on the socket, then 49 rename requests alternating {"op":"rename","name":"A","new_name":"B"} and {"op":"rename","name":"B","new_name":"A"}. Expect: ~/.local/share/volgenic/vault-backups holds exactly 50 files, all of generation > G; age-decrypting each with the dummy recovery key from the kit shows no record named X; `vault restore` of the oldest remaining file lacks X. Control: with 48 renames the file of generation G is still present. Fix check: pin the newest generation before any delete for N days (or prune by an age floor as well as count) and rerun; the file of generation G must survive. Delete the temporary directory afterwards.

**Owner-observed check (read-only):**

Owner confirms (1) that core can send `delete` and `rename` to the host relay without a person's action, and (2) on their Mac, whether the iCloud Drive folder 'Volgenic Vault Backups' shows pruned vault-backup files in iCloud Drive's Recently Deleted and whether Time Machine or local snapshots cover ~/.local/share/volgenic/vault-backups (or its macOS equivalent); read-only checks, nothing deleted.

## 10. Method and route override parameters (`_method`, `_url`) in the query or form body are not refused, a parallel door to the override headers c57311b refused

Fingerprint: `rules.rs/check_against_rule/method-and-route-override-parameters-not-refused`

**Why this priority:** This is the parameter twin of run 1's override-header lead, which c57311b fixed only for headers. Its impact depends on the upstream's framework.

Commit c57311b refused method, URL and host override headers (OVERRIDE_HEADERS, src/rules.rs:134-148, applied at src/rules.rs:544; x-forwarded-*/proxy-* prefixes at 539-540) because the vault enforces an API key's rule on the request line only. The same override signals carried as parameters are not refused. proxy::check (src/proxy.rs:66-75) compares only the request-line method and path with the rule (src/rules.rs:495-507); the query is checked only for printable ASCII (src/rules.rs:294-298); for a query rule check_key_param refuses only the key's own parameter, and for a header rule it returns at once (src/rules.rs:436), so neither the query nor the body is ever inspected for `_method`, `_url` or similar names. proxy::send (src/proxy.rs:127-162) then sends the caller's query and body unchanged with the owner's key. The same check sequence serves an API key over `stream` (src/stream.rs:89-96), so the root cause is shared there. Several web frameworks honour such parameters: Rack::MethodOverride and Laravel read `_method` from a POST form body, Symfony also from the query when parameter override is enabled, Express's method-override can be configured to read the query, and Phalcon routes on `_url`. If an upstream behind a rule does, a caller allowed only POST under a prefix could send `POST /v1/items/7` with body `_method=DELETE`, or a GET under an allowed prefix with `?_url=/admin/...`, and the upstream would act with a method or route outside the rule. Reachable by any same-UID socket caller and by the hub through the host daemon's relayed `proxy` op (volgenic/host fleet/vault/requests.mjs OPS includes proxy and validates only method letters, a leading / in the path and string header values). The vault side is fully determined by source; whether any upstream actually behind an owner's rule honours such a parameter is not.

**Root cause claimed:** The API key rule is enforced on the request line's method and path only; override signals an upstream may read from the query string or a form body are not refused, while the equivalent override headers are.

**Trace:**

- entrypoint: `src/protocol.rs:728` (parse_request "proxy" arm). Any socket caller (or the hub via the host relay) supplies method, path with query, headers and a body (text or base64) for an api-key secret.
- propagation: `src/proxy.rs:68` (proxy::check). check_against_rule receives only the request-line method and the path split off from the query.
- propagation: `src/rules.rs:495` (rules::check_against_rule). Only the upper-cased method against rule.methods and the path against rule.path_prefix (whole segments) are compared.
- propagation: `src/rules.rs:294` (rules::check_path_and_query). The query is checked only for printable ASCII with no spaces; no parameter names are inspected.
- propagation: `src/rules.rs:436` (rules::check_key_param). For a header rule it returns Ok immediately; for a query rule it refuses only the key's own parameter name, so `_method`/`_url` pass in both query and body.
- sink: `src/proxy.rs:157` (proxy::send). The request goes to the rule's host with the owner's key, the caller's query appended unchanged and the caller's body unchanged.

**Evidence:**

- `src/rules.rs:134`: OVERRIDE_HEADERS lists method/URL/host override headers, documented as a rule bypass (security audit run 1, lead 1).
- `src/rules.rs:544`: The override refusal is applied to header names only, in check_caller_headers.
- `src/rules.rs:436`: check_key_param returns early for header rules, so neither query nor body is inspected for override parameters.
- `src/rules.rs:406`: check_query_params exists and can refuse normalized parameter names, but is used only for non-api-key kinds in stream (src/stream.rs:129), never on the proxy path.
- `src/stream.rs:94`: The API key branch of stream::plan uses the same check_against_rule / check_key_param sequence, so the same parameters pass there too.
- `src/server.rs:1465`: Server::proxy runs check_destination and proxy::check, neither of which looks at parameter names, before proxy::send.

**Blockers:**

- Whether the upstream behind a given API key rule honours `_method`, `_url` or a similar override parameter in the query or a form body is a framework/deployment fact outside the repository; without such an upstream there is no effect beyond the rule.
- no Rust toolchain or OS-enforced sandbox in the audit container; the absence of a parameter refusal is determined by source but was not executed.

**Local check (bounded, in a sandbox):**

In a sandbox with a Rust toolchain and no network, write a scratch binary against the vault library that builds rules::ProxyRule { host: "api.example.test", port: 443, methods: vec!["POST".into(), "GET".into()], path_prefix: "/v1/public".into(), header_name: "x-api-key".into(), header_prefix: String::new(), header_suffix: String::new(), query_param: None } and calls proxy::check with (a) method POST, path_and_query "/v1/public/items/7", headers [("content-type","application/x-www-form-urlencoded")], body b"_method=DELETE", and (b) method GET, path_and_query "/v1/public/x?_url=/admin/users"; expected: both return Ok (the candidate holds on the vault side); an Err naming the parameter refutes it. Optionally, with the test-upstream feature pointed at a loopback Rack app using Rack::MethodOverride, send (a) through proxy::send and observe the app dispatch DELETE.

**Owner-observed check (read-only):**

Owner-observed, non-destructive: list each api-key secret's rule (vault list) and, for each rule that excludes a method or narrows the path prefix, check the provider's documentation (or a read-only test account) for support of `_method`, `_url`, `X-HTTP-Method-Override` as a parameter, or a similar method/route override parameter; any such provider makes this a real rule bypass for that key.

## 11. Path check folds Unicode dots but not Unicode slashes, and passes `..` with trailing whitespace, so `..%EF%BC%8F` or `..%20/` can leave an API key's path prefix on a folding or trimming upstream

Fingerprint: `rules.rs/check_path/nfkc-solidus-and-trimmed-dot-segments-pass-prefix`

**Why this priority:** A residual of run 1's path lead. It matters only for owner-narrowed prefixes on a folding or trimming upstream.

c57311b closed run-1 lead 2: check_path refuses `;`, `%25`, encoded slash/backslash/dot/semicolon/NUL, `%u` and overlong UTF-8 (src/rules.rs:319-339), and its dot-segment test also refuses segments that become `.`/`..` under NFKC (fullwidth, leader and small dots, src/rules.rs:346-365). But the decoded path is split on ASCII `/` only (src/rules.rs:340) and is_dot_segment returns false on any other character (src/rules.rs:358); no slash-like code point is refused. Fullwidth solidus U+FF0F folds to `/` under NFKC, and fullwidth/small reverse solidus U+FF3C/U+FE68 fold to `\`, the same folding the comment says the check models for dots. So `/v1/public/..%EF%BC%8Fadmin` (and the all-fullwidth `%EF%BC%8E%EF%BC%8E%EF%BC%8Fadmin`) is printable ASCII, has no refused escape, decodes to valid UTF-8 with the segment `..／admin`, and passes path_within(`/v1/public`, raw path) (src/rules.rs:474); proxy::send then builds `https://<rule host>/v1/public/..%EF%BC%8Fadmin` with the key (src/proxy.rs:132) and sends it (src/proxy.rs:157). The url crate does not treat that segment as a dot segment, so the path leaves the vault unchanged. A server that NFKC-folds the decoded path before resolving dot segments sees `/v1/public/../admin` = `/v1/admin`, outside the rule's prefix, with the key attached. Likewise `/v1/public/..%20/admin` and `..%09` pass (segment `.. ` is not a dot segment), while a server that trims trailing whitespace from segments (Windows file mapping) would resolve it as `..`. The same check_path_and_query/path_within pair guards `stream` (src/stream.rs:83, src/stream.rs:126), but there the hosts are fixed large providers. Calibration: the prefix only matters for rules the owner narrowed, since `vault add` defaults the prefix to `/` (src/main.rs:68), and the effect is the key acting on other paths of the same rule host, not disclosure of the key (reply scrub and host pinning still hold). The threat model's R8 says paths with non-ASCII characters are refused; the code refuses raw non-ASCII but accepts percent-encoded non-ASCII, which is what lets these forms through. Source alone fixes the vault's acceptance of these paths; whether any rule host folds or trims is outside the repository.

**Root cause claimed:** check_path's dot-segment test (src/rules.rs:340, 352-365) models a server that NFKC-folds dots but still splits segments on ASCII `/` only and compares exact dot runs, so Unicode slash/backslash forms (U+FF0F, U+FF3C, U+FE68) and dot segments with trailing whitespace pass, and percent-encoded non-ASCII is accepted at all although R8 refuses non-ASCII paths.

**Trace:**

- entrypoint: `src/protocol.rs:735` (parse of the `proxy` socket op). The caller's path (any same-UID process, or the hub via the host relay's `proxy` op) is taken from the request line unchanged.
- propagation: `src/server.rs:1488` (Server::proxy). After the destination check, proxy::check runs the path and rule checks before anything is sent.
- propagation: `src/rules.rs:337` (check_path). The raw path (already printable ASCII with no refused escape) is percent-decoded once and must be valid UTF-8; `%EF%BC%8F` decodes to U+FF0F, `%20` to a space.
- propagation: `src/rules.rs:340` (check_path). The decoded path is split on ASCII `/` only; the segment `..／admin` or `.. ` goes to is_dot_segment.
- propagation: `src/rules.rs:358` (is_dot_segment). Any character other than the listed dots returns false, so U+FF0F, U+FF3C or a trailing space makes the segment pass.
- propagation: `src/rules.rs:474` (path_within (via check_against_rule, src/rules.rs:500)). The raw path is compared with the rule's prefix on ASCII `/` segments; `/v1/public/..%EF%BC%8Fadmin` is under `/v1/public`.
- propagation: `src/proxy.rs:132` (send). The URL is built from the rule's host, the unchanged path and the key (query rule) or the key is put in the rule's header (src/proxy.rs:151-155).
- sink: `src/proxy.rs:157` (send). The request with the key leaves for the rule's host carrying the folded-traversal path.

**Evidence:**

- `src/rules.rs:346`: The doc comment says is_dot_segment covers a server that folds Unicode (NFKC), listing only dot-like characters.
- `src/rules.rs:356`: Only `.`, U+FF0E, U+2024, U+FE52 (and U+2025, U+FE30 at 357) are counted; no slash-like or whitespace handling.
- `src/rules.rs:310`: A raw backslash is refused, and `%5c` at 326, but the NFKC equivalents U+FF3C and U+FE68 (percent-encoded) are not.
- `src/rules.rs:307`: Only the raw path must be printable ASCII; percent-encoded non-ASCII is accepted, unlike the threat model's R8 (no non-ASCII characters).
- `src/main.rs:68`: `vault add` defaults the rule prefix to `/`, so only owner-narrowed prefixes are affected.
- `src/stream.rs:126`: stream uses the same check_path_and_query and path_within for its kind and API-key prefixes.

**Blockers:**

- Whether the upstream behind a narrowed API-key rule NFKC-folds (or best-fit maps) the decoded path, treats U+FF3C as a separator after folding, or trims trailing whitespace from segments before resolving dot segments is a server fact outside the repository.
- no Rust toolchain or OS-enforced sandbox in the audit container; the vault's acceptance of these paths is determined by source trace but was not executed.

**Local check (bounded, in a sandbox):**

In a sandboxed checkout with a Rust toolchain and no network: build a ProxyRule with rules::parse_rule("api.example.test", None, &["GET".into()], "/v1/public", <header key spec>), then call rules::check_path_and_query and rules::check_against_rule(rule, "GET", path) for `/v1/public/..%EF%BC%8Fadmin`, `/v1/public/%EF%BC%8E%EF%BC%8E%EF%BC%8Fadmin`, `/v1/public/..%EF%BC%BCadmin`, `/v1/public/..%20/admin` and `/v1/public/..%09/admin`; expect all accepted. Then call proxy::url_with_key with a dummy key and reqwest::Url::parse the result to show path() is unchanged. Separately (Python -I, no network), percent-decode each path, apply unicodedata.normalize('NFKC'), map `\\` to `/`, rstrip whitespace per segment, and resolve dot segments: expect `/v1/admin`. Bounded to a few seconds and no upstream contact.

**Owner-observed check (read-only):**

Owner-observed, non-destructive: list API keys whose rule prefix is narrower than `/` (`vault list`); for each rule host, check the provider's documentation or a read-only GET with a throwaway, unprivileged test key against `<prefix>/..%EF%BC%8F<known-public-sibling-path>` and `<prefix>/..%20/<known-public-sibling-path>`; if the reply is the sibling resource rather than a 404/400, the host folds or trims and the prefix is bypassable there.

## 12. Proxy returns the upstream's Set-Cookie to the caller, so a session the upstream mints for the API key can escape the key's rule, the audit log and deletion

Fingerprint: `proxy.rs/send/upstream-set-cookie-returned-to-caller`

**Why this priority:** stream already drops Set-Cookie and proxy doesn't. Impact needs an upstream that mints a session for a key.

Source-confirmed half: proxy::send copies every upstream reply header into reply_headers with only a content-encoding check (src/proxy.rs:165-172), the R12 scrub only looks for forms of the key itself (src/proxy.rs:183-188), and Server::proxy returns the headers unchanged (src/server.rs:1507). The vault's reqwest client keeps no cookie jar (src/proxy.rs:39-55), so the cookie is not reused by the vault, only handed out. The same API key sent through `stream` (which accepts Kind::ApiKey, src/stream.rs:89) has set-cookie dropped (src/stream.rs:50-51, 375; threat model R39 'hop-by-hop ones and set-cookie left out'), so the two paths disagree for one credential. volgenic/host's relay passes the proxy reply's headers array through to core unchanged (fleet/vault/requests.mjs, proxy result: headers kept in order), so a compromised hub reaches the same output as a local same-UID caller. Impact half, not source-visible: if an upstream answers a key-authenticated request with a session cookie that itself authenticates, the caller holds a bearer credential usable directly against the upstream on any path and method the account allows (outside the rule's method/path, R7), with no vault audit line (R28), and still usable after the owner deletes the key from the vault. R4 lists 'the proxied HTTP response' as an allowed reply, so passing headers is intended in general; what is missing is an exclusion for a key-derived credential, which stream already applies. The caller-sent `cookie` header not being in REFUSED_HEADERS (src/rules.rs:113-127) is only the replay half: a replay through the proxy is within the rule and audited, so it adds no impact by itself.

**Root cause claimed:** proxy::send treats Set-Cookie as an ordinary reply header, unlike stream's HOP_BY_HOP list, so a credential an upstream derives from the key is handed to a caller that is only meant to use the key through the vault within its rule.

**Trace:**

- entrypoint: `src/protocol.rs:728` (proxy op parse). Any same-UID socket caller, or the hub through volgenic/host's relay (proxy is in its OPS), sends a proxy request naming an API key.
- propagation: `src/server.rs:1495` (Server::proxy). After the kind, destination, rule check and the R28 'sending' line, the vault calls proxy::send with the stored key.
- propagation: `src/proxy.rs:157` (send). The request goes to the rule's host with the key in the rule's header or query parameter.
- propagation: `src/proxy.rs:166` (send reply headers). Every upstream reply header, set-cookie included, is copied into reply_headers; only a non-identity content-encoding is refused and only forms of the key itself are scrubbed.
- sink: `src/server.rs:1507` (Server::proxy reply). The headers, set-cookie included, are returned to the caller in ProxyReplyOut.

**Evidence:**

- `src/proxy.rs:171`: reply_headers.push for every upstream header, with no exclusion list.
- `src/proxy.rs:184`: The R12 scrub searches only for encodings of the key, so a session cookie distinct from the key passes.
- `src/stream.rs:51`: The sibling stream path, which also serves API keys (src/stream.rs:89), lists set-cookie among headers never returned to the caller (applied at src/stream.rs:375).
- `src/proxy.rs:41`: The client is built with no cookie store, so the vault never keeps or reuses the cookie; it only passes it on.
- `src/rules.rs:113`: REFUSED_HEADERS does not include cookie, so a caller can send a held session back through the proxy (within the rule and audited).

**Blockers:**

- Whether an upstream an owner holds an API key for answers a key-authenticated request with a Set-Cookie session that authenticates later requests without the key (and beyond the rule's methods and paths, and after key deletion) is a provider fact outside the repository.
- no Rust toolchain or OS-enforced sandbox in the audit container; the set-cookie pass-through is determined by source but was not executed.

**Local check (bounded, in a sandbox):**

In a sandbox with no external network: cargo build --features test-upstream; start a loopback HTTPS fixture on 127.0.0.1:8443 with a throwaway CA (VAULT_TEST_CA) that answers every request 200 with `Set-Cookie: SESSION=dummy; Path=/` and a short body; run the daemon with VAULT_TEST_API_HOST=api.example.test against a throwaway vault; add a dummy API key with a rule for api.example.test port 8443, GET, path /v1; send {"op":"proxy","name":"dummy","method":"GET","path":"/v1/x"} and confirm the reply's headers array contains ["set-cookie","SESSION=dummy; Path=/"]; send the same call via the stream op with the same key and confirm its head omits set-cookie. Tear down the fixture and throwaway vault.

**Owner-observed check (read-only):**

Owner-observed, non-destructive: for each saved API key on a service that may issue sessions (Basic-auth or cookie-capable APIs), run one `vault proxy` GET within the rule and note whether the reply carries Set-Cookie; if it does, send one read-only GET to a path outside the rule's prefix carrying only that cookie (no key) and record whether the upstream treats it as authenticated, then log out or let the session expire.

## 13. A partly written audit line is merged into the next one, breaking the hash chain for good and hiding the log from `vault audit`

Fingerprint: `vault:audit.rs:append_line:partial-line-merges-into-next`

**Why this priority:** One torn line breaks the audit chain for good. The trigger is an OS fact (ENOSPC or a crash), and the fix is small.

append_line (src/audit.rs:155-191) writes each line with one write_all of '{json}\n' and never checks that audit.log ends in a newline. If that write stops part way (POSIX lets write(2) return a short count when the disk fills, after which write_all's retry fails with ENOSPC; or a power loss tears an unsynced line), the fragment stays at the end of the file: nothing truncates back to the old length on error. The first check after it is still clean, because walk tolerates an unterminated last line (src/audit.rs:410). But the next append, typically the very next request, takes last_line() (src/audit.rs:206-224), which returns the fragment as the last line, sets prev to its hash, and writes the new JSON straight after it. The merged physical line is not valid JSON (a fragment, or a whole line missing only its newline followed by another, both fail serde_json::from_str), so every later full or incremental check stops there with audit_chain_broken. check() then resets the checkpoint (src/audit.rs:477-479), so every later status does a full check that fails the same way. If the fragment is rotated away instead, the non-last segment's unterminated line fails the same way. Removing the fragment by hand doesn't help, because the next line's prev is the fragment's hash. So the break lasts. From then on, `vault status` prints 'audit log: PROBLEM: ...' and no recent changes (src/vault.rs:1255). `vault audit` and `vault audit --all` print only 'PROBLEM: ...' because the daemon answers no lines (src/server.rs:356, src/main.rs:924-926). The daemon logs the problem at start and keeps serving (src/server.rs:147-155). No later line is ever chain-checked again, so later edits, deletions or a truncation past the recorded head can't be detected, which defeats R29. The 2026-11-16 R28 text says an unsynced outcome or refusal line may be lost in a crash, 'never ... the chain'. Source fully determines what happens once an unterminated fragment exists. What isn't settled from source is whether the target filesystems leave one. A short write on ENOSPC is standard POSIX behaviour. A torn line after a crash depends on the filesystem. A relayed hub caller (status, list, totp, proxy, delete each add lines) can push the disk toward full, since the audit files have no total limit (an accepted risk in the threat model). Fix direction: under the lock, check the final byte before appending, and if it isn't '\n', truncate back to just after the last newline (set_len) before writing; on a write_all error, set_len back to the length read before the write. Also make last_line ignore an unterminated tail, then optionally append a line that records the dropped fragment's length.

**Root cause claimed:** audit::append_line (src/audit.rs:155-191) assumes audit.log always ends on a line boundary. It neither rolls a failed write back to the previous length nor checks the file's last byte (or trims an unterminated tail) before appending. last_line (src/audit.rs:206-224) returns an unterminated fragment as if it were a whole line, so the next line chains to the fragment and is written onto the same physical line.

**Trace:**

- entrypoint: `src/server.rs:372` (Server::record (and Server::audit at 364)). Every socket request from an owner-UID caller, the host daemon's relayed hub ops (status, list, totp, proxy, delete) included, appends audit lines through audit::append (record) or audit::append_unsynced (audit).
- propagation: `src/audit.rs:185` (append_line). One write_all of '{text}\n' on an O_APPEND file. If write(2) returns a short count and the retry fails (ENOSPC), the error is returned with no set_len back to the old length, so an unterminated fragment stays at the end of audit.log.
- propagation: `src/audit.rs:161` (append_line (next call)). prev = hash of last_line(). last_line strips a trailing newline only if one is there (217) and returns the text after the last newline (219), which is the fragment.
- propagation: `src/audit.rs:185` (append_line (next call)). The new JSON line is appended right after the fragment, so one physical line reads 'fragment{json}\n'.
- propagation: `src/audit.rs:416` (walk). serde_json::from_str fails on the merged line (the line before it is no longer the last one, so the tolerance at 410 doesn't apply), and walk returns AuditChainBroken at that file and line. check() resets the checkpoint to default (477-479), so every later check is a full one that fails the same way.
- sink: `src/server.rs:356` (Server::audit_report). On the error the daemon answers `vault audit` / `vault audit --all` with total 0, no lines and only the problem. Status (server.rs:623-626 -> vault.rs:1255) drops the recent changes and line count.

**Evidence:**

- `src/audit.rs:185`: write_all with no rollback of a partial write and no check of the file's last byte before writing.
- `src/audit.rs:219`: last_line returns the text after the last newline even when the file doesn't end in one, so a fragment becomes the chain's prev.
- `src/audit.rs:410`: walk tolerates an unterminated line only while it is the last line of the last file. Once another line is appended, or the file is rotated, the merged line is parsed and fails.
- `src/audit.rs:478`: On a broken chain check() resets the checkpoint, so each status repeats a full check that fails at the same line, forever.
- `src/server.rs:364`: Refusal and outcome lines are written unsynced (append_unsynced). R28 (2026-11-16) says a crash may lose them, but never the chain.
- `src/vault.rs:1255`: On an audit error, status reports the problem with no line count and an empty recent-changes list.
- `src/main.rs:925`: show_audit prints only 'PROBLEM: ...' when the chain is broken, so the owner loses the CLI view of every line.
- `src/server.rs:154`: At start the daemon only logs 'AUDIT LOG PROBLEM' and keeps serving: nothing repairs the log or re-anchors the chain.

**Blockers:**

- no Rust toolchain or OS-enforced sandbox in the audit container
- Whether write(2) on the target filesystems (APFS on macOS, ext4/btrfs/xfs on Linux) leaves an unterminated audit line on ENOSPC (a short write and then an error) or after a power loss with an unsynced line is an OS fact that source can't show. The behaviour once a fragment exists is fully determined by source.

**Local check (bounded, in a sandbox):**

In a no-network sandbox with a scratch HOME and a 300 s wall-clock limit: cargo build, run `vault install`, then start `~/.local/share/volgenic/bin/vault daemon` by hand. (a) Deterministic part: stop the daemon, run `printf '{"t":"x' >> ~/.local/share/volgenic/vault/audit.log` (no newline), start the daemon, run `vault list` once (one audited request), then `vault status` and `vault audit --all`. Expected from source: status prints 'audit log: PROBLEM: the audit log's hash chain breaks at audit.log, line N' (N = the fragment's line) and no recent changes, and `vault audit --all` prints only 'PROBLEM: ...'. Then stop the daemon, delete just the fragment's 7 bytes from the front of line N (the fragment is no longer at the end of the file, so `truncate` can't do it; use `perl -0pi -e 's/\{"t":"x(?=\{)//' ~/.local/share/volgenic/vault/audit.log`), start the daemon again and run `vault status`. Expected from source: it still reports a break at audit.log, line N, because that line's prev is the fragment's hash. (b) OS part: put ~/.local/share/volgenic/vault on a 1 MiB tmpfs or loop-mounted ext4 inside the sandbox (copy its files in first), fill it with a scratch file until a few hundred bytes are left, send denied `totp` requests for a missing name until the daemon logs 'couldn't write the audit log', delete the scratch file, send one more request, and run `tail -c 300 audit.log | od -c` and `vault status` to see whether (a)'s state appears.

**Owner-observed check (read-only):**

None needed and nothing to run against a live vault. On a machine that has had a disk-full event or a power loss, the owner can run `tail -c 200 ~/.local/share/volgenic/vault/audit.log | od -c` (macOS: `~/Library/Application Support/Volgenic/vault/audit.log`, src/store.rs:89,110-114) and `vault status`. A last byte other than \n, or 'audit log: PROBLEM: ... breaks at audit.log, line N' where line N starts with a cut-off JSON object, confirms it. Read-only.

## 14. Every audit check opens all rotated audit files at once, so once they outnumber the daemon's descriptor limit the chain can never be verified again

Fingerprint: `audit.rs/open_segments:holds-every-rotated-audit-file-open-at-once`

**Why this priority:** It disables R29's chain check only after hundreds of rotated files. It is reachable much sooner together with the audit-growth lead above.

audit::walk starts every check, incremental or full, by calling open_segments, which opens a File for every audit.log.<n> plus audit.log and keeps them all in a Vec until the walk ends (src/audit.rs:334-365, 378). Rotated files are never deleted (R29, src/audit.rs:76-82, 162-169), and the daemon never raises RLIMIT_NOFILE (only RLIMIT_CORE is set, src/platform.rs:28-29; the LaunchAgent plist and the systemd unit set no limit; no fd-limit crate is in Cargo.lock). Once the rotated files plus the daemon's other descriptors pass its soft limit (a platform default not in source: commonly 256 for a launchd job and 1,024 for a systemd user service), File::open fails with EMFILE, which is not NotFound, so open_segments returns the error (src/audit.rs:353). Then every check fails: the incremental walk fails, check falls back to full_check, which fails the same way, and the checkpoint is reset (src/audit.rs:465-479). The daemon's start only logs 'AUDIT LOG PROBLEM' and keeps serving (src/server.rs:147-155), every status (the host daemon reads `vault status --json` about once a minute, and the owner runs it) shows an audit problem with 'Too many open files' instead of a verified chain, and `vault audit` and `vault audit --all` (src/server.rs:340-357) return the same problem. The persistent effect is that R29's tamper evidence can no longer be checked, which also makes a real tampering indistinguishable from the descriptor failure; no value is exposed and uses keep working, because a failed walk drops its descriptors at once. Corrections to the hunter's wording: (1) the hub cannot trigger a status walk on demand, because volgenic/host answers the relayed `status` op from its cached `vault status --json` (fleet/vault/requests.mjs, header comment) rather than calling the socket per request, but the host's own once-a-minute read runs the same walk; (2) the concurrent effects (record() refusing a use with audit_unavailable because audit.log.lock or audit.log can't be opened, src/audit.rs:156, 160 and src/server.rs:371-376, and the accept loop retrying immediately on EMFILE, src/server.rs:201-202) are transient: they occur only while a walk holds nearly all descriptors, which is sustained only when the file count sits just below the limit and a full check reads every file under the vault mutex. Growth: at 4 MiB per file (src/audit.rs:82), 256 files is about 1 GiB of log, about 3 million ordinary lines. A relayed hub can grow it far faster through the separate candidate server.rs/proxy/refusal-detail-echoes-unbounded-caller-text-into-unpruned-audit-log (a proxy refusal's detail echoes a whole bad header name, src/rules.rs:534 and src/server.rs:1445-1448, and the host checks no header-name length), about 2 MiB per refusal, so on the order of 500 to 750 relayed refusals reach 256 files; that path is a different root cause and is only the growth driver here.

**Root cause claimed:** audit::open_segments (src/audit.rs:334-365) opens and holds one descriptor per rotated audit file for the whole of every walk (src/audit.rs:378), while the number of rotated files has no bound (src/audit.rs:162-169 renames and never deletes) and the daemon never raises its RLIMIT_NOFILE (src/platform.rs:28-29), so past the soft limit every chain check fails with EMFILE.

**Trace:**

- entrypoint: `src/server.rs:619` (Server::dispatch Request::Status). The socket status op, sent by any owner-UID caller: the owner's `vault status`, and the volgenic/host daemon's once-a-minute `vault status --json` read (the hub's relayed status is answered from that cache). It takes the vault mutex.
- propagation: `src/server.rs:623` (Server::dispatch Request::Status). audit::check(&self.paths.audit_log, &mut checkpoint, Some(vault.audit_head())) under the vault mutex; an error becomes the status's audit problem.
- propagation: `src/audit.rs:465` (audit::check). Incremental walk from the checkpoint; on any error it falls back to full_check (line 472), and a failed full check resets the checkpoint (line 478).
- propagation: `src/audit.rs:378` (audit::walk). Every walk, incremental or full, first opens every segment through open_segments and holds them in `segments` until it returns.
- sink: `src/audit.rs:350` (audit::open_segments). File::open for each audit.log.<n>, each kept in the Vec; past the soft RLIMIT_NOFILE it fails with EMFILE, which is not NotFound, so line 353 returns the error and the check fails.

**Evidence:**

- `src/audit.rs:82`: ROTATE_AT is 4 MiB and the comment above it says every rotated file is kept for R29.
- `src/audit.rs:169`: Rotation is a rename to the next number; no code path deletes or merges rotated files.
- `src/audit.rs:353`: Any open error other than NotFound, including EMFILE, aborts open_segments and so the whole walk.
- `src/platform.rs:29`: Only RLIMIT_CORE is changed at start; RLIMIT_NOFILE stays at what launchd or systemd gives the process. install.rs writes no SoftResourceLimits or LimitNOFILE.
- `src/server.rs:154`: The start-up full check's failure is only logged as AUDIT LOG PROBLEM; the daemon keeps serving with an empty checkpoint, so every later check is a full one.
- `src/audit.rs:478`: A failed check resets the checkpoint, so every later status repeats the open of every file and fails again.
- `src/server.rs:345`: vault audit --all runs read_all, a full check through the same walk, and returns the same problem.
- `src/audit.rs:156`: Concurrent appends must open audit.log.lock and audit.log; while a walk holds nearly every descriptor they fail and record() refuses the use with audit_unavailable (transient).
- `src/server.rs:202`: An accept error is skipped with continue, so EMFILE on accept retries at once while descriptors are exhausted (transient).
- `src/server.rs:1446`: Growth driver from a separate candidate: a relayed proxy refusal's BadRequest detail, such as rules.rs:534's bad header name, is written whole into the never-pruned log.

**Blockers:**

- no Rust toolchain or OS-enforced sandbox in the audit container
- The daemon's effective soft RLIMIT_NOFILE under a macOS LaunchAgent and a systemd user service is a platform fact not set in source (src/install.rs writes no limit), and whether the Rust standard library or a dependency raises it at start cannot be confirmed without running the built binary; the number of files at which checks start failing depends on it.

**Local check (bounded, in a sandbox):**

In a sandbox with no network, a tmpfs HOME and `ulimit -n 64` applied before starting the daemon: run `vault install` and `vault daemon` on a throwaway vault, add one dummy api-key secret with a rule for a non-routable host, then grow the chain past 70 rotated files with about 210 proxy calls whose headers carry one 2 MiB invalid header name (each refused before any network call, about 2 MiB per audit line). Confirm `ls vault/audit.log.* | wc -l` is above 70, then run `vault status --json` and expect the audit problem to contain 'Too many open files' with no audit_lines; run `vault audit --all` and expect the same. Control: stop the daemon, restart it with `ulimit -n 4096` on the same files and expect the chain reported intact. Optionally, with the file count just under the limit, run `vault status` in a loop beside `vault list` in a loop and record any audit_unavailable answers. Stop at the first observation of each; delete the tmpfs afterwards.

**Owner-observed check (read-only):**

On the owner's machine, read-only: on macOS run `launchctl limit maxfiles`, and on Linux `systemctl --user show volgenic-vault.service -p LimitNOFILESoft` and `grep 'open files' /proc/$(pgrep -u $USER -f 'vault daemon')/limits`; then count rotated files with `ls ~/Library/Application\ Support/Volgenic/vault/audit.log.* | wc -l` (macOS) or `ls ~/.local/share/volgenic/vault/audit.log.* | wc -l` (Linux) and compare the count with the soft limit.
