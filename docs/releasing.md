# Releasing the vault

A release is a GitHub release on `volgenic/vault` (a public repository, so a machine downloads it
without a login) named `v<version>`, with one archive per target and a `SHA256SUMS`. Every
program in it is **signed with the vault release key** (below), and a vault installs nothing
else (work item #9830):

| Asset | Built on | How |
|---|---|---|
| `vault-<version>-x86_64-unknown-linux-musl.tar.gz` | Linux or a Mac | `cargo zigbuild`, static (musl) |
| `vault-<version>-aarch64-unknown-linux-musl.tar.gz` | Linux or a Mac | `cargo zigbuild`, static (musl) |
| `vault-<version>-aarch64-apple-darwin.tar.gz` | **a Mac only** | `cargo build` |
| `SHA256SUMS` | | `sha256sum` lines for every archive above |

Each archive holds one folder, `vault-<version>-<target>/`, with `vault`, `README.md`,
`LICENSE`, `vault.release` and `vault.release.sig`. `vault --version` names the version, the commit and the target, e.g.
`vault 0.6.1 (commit 0b02167dfd80, x86_64-unknown-linux-musl)`.

**The Linux builds are static.** They need no Rust toolchain, no OpenSSL and no particular libc,
and run on glibc and musl distributions alike. The proxy's TLS is rustls with the system's root
certificates (rustls-native-certs), which reads the usual files (`/etc/ssl/certs/ca-certificates.crt`
and the like): a static binary finds them on Debian, Ubuntu, Fedora and Alpine the same way.

## What `vault install` checks

`vault.release` is the release statement, four lines:

```
volgenic-vault-release 1
version 0.8.0
target aarch64-apple-darwin
sha256 <the vault program's sha256>
```

`vault.release.sig` is its SSH signature (`ssh-keygen -Y sign`, namespace
`volgenic-vault-release`) by the vault release key. Every vault build pins the release key's
public half in `src/release-keys.pub`. A new program is installed only when:

- the signature is by a pinned key, in that namespace (a git or file signature by the same key
  never passes);
- the program's bytes have the sha256 the statement names;
- the statement's target is this machine's CPU and OS;
- its version is not older than the installed vault's.

**Who checks.** `vault install` first asks the vault already installed,
`<installed> verify-release <new program> --json`, which checks with *its own* pinned keys and
*its own* version as the floor. When there is no installed vault, or one from before this check
(0.7.0 and older, which don't know `verify-release`), the new program checks its own release,
with the installed program's `--version` as the floor; an installed program that can't run sets
no floor, so a broken install can always be replaced. The installed program again (same bytes) or
`vault install` run from the installed path needs no check. `vault install --json` says which in
`release` ([json.md](json.md)).

**Official releases and builds of your own.** `scripts/release.sh` builds with
`VAULT_OFFICIAL_RELEASE=1`, and such a build never installs, or lets in, an unsigned program. A
build of your own (`cargo build`, `cargo build --release`) installs itself unsigned and says so,
but an installed official release refuses it: to put a build of your own over a release, remove
the installed program first (`rm "<installed program>"`; the vault, its key and its backups stay,
and `vault install` keeps them).

**What this does and doesn't stop.** The check holds wherever the new program is run through
`vault install` by something that doesn't skip it: a person, or the host daemon, which installs
the version its signed host release pins. It is the vault's half of threat model item O2: the
host release (which pins the vault's archives) and the vault release are signed with different
keys, so whoever holds the host release key alone can't pick the vault build, once the host asks
the installed vault (`verify-release`) before running a new program itself. A program that never
runs the check (any vault 0.7.0 or older, run directly) still replaces the installed one: the
check can't be made by the program being checked. Code that already runs as the owner can always
write the program file; that is threat model O1.

## The release key

An Ed25519 SSH key. Its private half is **never** on the Volgenic server, in GitHub, in a CI
system or on a build server; only the owner signs.

**Where it lives (recommended): in 1Password, on the owner's Mac**, as an SSH key item, used
through 1Password's SSH agent. The private half never leaves 1Password, and every signature asks
for Touch ID. `VAULT_RELEASE_KEY` then names the key's *public* half in a file, and
`ssh-keygen -Y sign` asks the agent (`SSH_AUTH_SOCK` pointing at 1Password's agent, as git commit
signing uses it). The alternatives, and why not:

| Where | Why not (or when) |
|---|---|
| A passphrase-protected key file on the owner's Mac, outside any synced folder | Works with the same script (`VAULT_RELEASE_KEY` names the private file), but malware on that Mac could copy the file and wait for the passphrase. Fine as a stopgap. |
| A hardware key (YubiKey, `ed25519-sk`) | The strongest, but its signatures have another format the vault doesn't read yet; a later change. |
| GitHub Actions or another CI secret | The owner's rule: no CI. Also reachable by anyone who can change a workflow. |
| The Volgenic server | Exactly what O2 is about: a server that can sign vault releases can replace every vault. |

**Signing runs on the machine that builds.** `scripts/release.sh` builds every target first
(the tree's build scripts and dependencies run then), then prints each `vault.release` and signs
it: approve exactly one Touch ID prompt per target, at its `== signing` line, and nothing else.

**Rotating it.** Add the new public key to `src/release-keys.pub` and release, still signing with
the old one. Once every machine runs that release, sign with the new key; drop the old line in a
later release. If the old key leaked, also remove it at once and release (signed with the new
key) as soon as the host pins it.

## Prerequisites

- `rustup` (the script adds the targets it needs).
- For the Linux targets: [`cargo-zigbuild`](https://github.com/rust-cross/cargo-zigbuild)
  (`cargo install cargo-zigbuild`) and [zig](https://ziglang.org/download/) on `PATH` (0.13 works).
  Zig cross-compiles the C code in `ring`. Keep the release script's `rust-lld` override for
  both Linux targets so they use the musl bundled with Rust. Linking with Zig 0.17.1 instead
  selected Zig's allocator, which retained memory across successive requests (#13138).
- `gh`, logged in with permission to create releases on `volgenic/vault`.
- `ssh-keygen` (OpenSSH 8.1 or later; every macOS and Linux has it), and the release key (above),
  named by `VAULT_RELEASE_KEY`. `--publish` and `--add` refuse to run without it, refuse a key
  `src/release-keys.pub` doesn't pin, and check each signature with `ssh-keygen -Y verify` before
  packing.

## Steps

1. Bump `version` in `Cargo.toml` (and run `cargo build` so `Cargo.lock` follows), merge to `main`.
2. On a clean checkout of that commit, **on the owner's Mac** (it holds the release key, and builds
   all three targets: the Linux ones with cargo-zigbuild):

   ```sh
   VAULT_RELEASE_KEY=~/.ssh/vault-release.pub scripts/release.sh --publish
   ```

   This builds the two Linux archives and the macOS one into `dist/`, signs each program's
   statement, writes `dist/SHA256SUMS`, and creates the release `v<version>` at the current
   commit with those files. The script refuses a tree with uncommitted changes, so `--version`
   always names a real commit.
3. **Only if** the Linux archives were built elsewhere (not recommended: that machine needs the
   key too), add the macOS one on the Mac with the same commit checked out:

   ```sh
   VAULT_RELEASE_KEY=~/.ssh/vault-release.pub TARGETS=aarch64-apple-darwin scripts/release.sh --add
   ```

   This builds and signs `vault-<version>-aarch64-apple-darwin.tar.gz`, downloads the release's
   `SHA256SUMS`, adds the new archive's line to it, and uploads both (`--clobber`).
4. Check: download an archive, `sha256sum -c SHA256SUMS --ignore-missing`, unpack, check the
   signature as below, and run `./vault --version`.

`scripts/release.sh` with no argument only builds into `dist/` (nothing is published).

## Installing from a release

```sh
curl -fsSLO https://github.com/volgenic/vault/releases/download/v0.6.1/vault-0.6.1-x86_64-unknown-linux-musl.tar.gz
curl -fsSLO https://github.com/volgenic/vault/releases/download/v0.6.1/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
tar xzf vault-0.6.1-x86_64-unknown-linux-musl.tar.gz
vault-0.6.1-x86_64-unknown-linux-musl/vault install          # or: install --json, for a program
```

`vault install` checks the release's signature itself (above). To check it by hand first, with the
pinned keys from a checkout you trust:

```sh
sed -n 's/^ssh-ed25519 /vault-release namespaces="volgenic-vault-release" ssh-ed25519 /p' src/release-keys.pub > allowed_signers
cd vault-<version>-<target>
ssh-keygen -Y verify -f ../allowed_signers -I vault-release -n volgenic-vault-release -s vault.release.sig < vault.release
sha256sum vault        # the sha256 line in vault.release
```

Or ask an installed vault: `vault verify-release vault-<version>-<target>/vault`.

`vault install` copies itself to `~/.local/share/volgenic/bin/vault` (Linux) or
`~/Library/Application Support/Volgenic/bin/vault` (macOS), so the downloaded copy can be removed
afterwards. Installing a newer release the same way updates the program and keeps the vault.

The macOS build isn't signed or notarized, so a copy downloaded with a browser carries the
quarantine flag; one downloaded with `curl` doesn't.
