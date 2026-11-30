//! Which vault program may be installed (work item #9830, open item O2 on the threat model): a
//! release carries a statement beside its `vault` program, `vault.release`, naming the version,
//! the target and the program's sha256, and an SSH signature of that statement,
//! `vault.release.sig` (`ssh-keygen -Y sign -n volgenic-vault-release`), by a key pinned in every
//! vault build (`src/release-keys.pub`). A new program is installed only when the signature is
//! by a pinned key, the program's bytes are the ones the statement names, it is built for this
//! machine's OS and CPU, and its version is not older than the one installed.
//!
//! The check is made by the vault already installed (`vault verify-release`, which `vault install`
//! asks it for), with the keys it pins; on a first install, or over a vault from before this
//! check, by the new program of itself. The release key is never on the Volgenic server: see
//! docs/releasing.md, "The release key".
//!
//! Decisions only, over plain values; reading the files is `verify_program`'s one side effect.

use std::cmp::Ordering;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64, STANDARD_NO_PAD as BASE64_NO_PAD};
use sha2::{Digest, Sha256, Sha512};

/// The SSH signature namespace of a release statement: a signature made for anything else
/// (a git commit, a file) never passes for one.
pub const NAMESPACE: &str = "volgenic-vault-release";
/// The statement, beside the `vault` program in a release.
pub const STATEMENT_FILE: &str = "vault.release";
/// Its SSH signature, beside it.
pub const SIGNATURE_FILE: &str = "vault.release.sig";

/// The pinned release keys, compiled in.
const PINNED: &str = include_str!("release-keys.pub");

const STATEMENT_HEADER: &str = "volgenic-vault-release 1";
const KEY_TYPE: &str = "ssh-ed25519";

/// What a release says about one program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    pub version: String,
    pub target: String,
    /// The program's sha256, lowercase hex.
    pub sha256: String,
}

impl Statement {
    /// The statement's exact text: four lines, in this order, each ending in a newline.
    pub fn render(&self) -> String {
        format!("{STATEMENT_HEADER}\nversion {}\ntarget {}\nsha256 {}\n", self.version, self.target, self.sha256)
    }

    /// Reads a statement; anything but exactly `render`'s form is refused.
    pub fn parse(text: &str) -> Result<Statement, String> {
        let bad = || "the release statement isn't in the expected form".to_string();
        let lines: Vec<&str> = text.strip_suffix('\n').ok_or_else(bad)?.split('\n').collect();
        let [header, version, target, sha256] = lines.as_slice() else { return Err(bad()) };
        if *header != STATEMENT_HEADER {
            return Err(bad());
        }
        let field = |line: &str, name: &str| line.strip_prefix(name).and_then(|rest| rest.strip_prefix(' ')).map(str::to_string);
        let statement = Statement {
            version: field(version, "version").ok_or_else(bad)?,
            target: field(target, "target").ok_or_else(bad)?,
            sha256: field(sha256, "sha256").ok_or_else(bad)?,
        };
        if parse_version(&statement.version).is_none() {
            return Err(format!("the release statement's version {:?} isn't x.y.z", statement.version));
        }
        let target_ok = !statement.target.is_empty()
            && statement.target.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        let sha_ok = statement.sha256.len() == 64 && statement.sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !target_ok || !sha_ok || statement.render() != text {
            return Err(bad());
        }
        Ok(statement)
    }
}

/// A pinned release key: the Ed25519 public key and its fingerprint as `ssh-keygen -l` prints it.
#[derive(Debug, Clone)]
pub struct PinnedKey {
    key: [u8; 32],
    pub fingerprint: String,
}

/// The keys this build pins (`src/release-keys.pub`: `#` comments, blank lines, and
/// `ssh-ed25519 <base64> [comment]` lines).
pub fn pinned_keys() -> Result<Vec<PinnedKey>, String> {
    parse_keys(PINNED)
}

pub fn parse_keys(text: &str) -> Result<Vec<PinnedKey>, String> {
    let mut keys = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let mut words = line.split_whitespace();
        let (Some(KEY_TYPE), Some(blob)) = (words.next(), words.next()) else {
            return Err("a pinned release key isn't an ssh-ed25519 public key".into());
        };
        let blob = BASE64.decode(blob).map_err(|_| "a pinned release key isn't valid base64".to_string())?;
        keys.push(key_from_blob(&blob).ok_or("a pinned release key isn't an ssh-ed25519 public key")?);
    }
    Ok(keys)
}

/// An SSH wire-format Ed25519 public key (`string "ssh-ed25519"`, `string key`).
fn key_from_blob(blob: &[u8]) -> Option<PinnedKey> {
    let mut r = Reader(blob);
    if r.string()? != KEY_TYPE.as_bytes() {
        return None;
    }
    let key: [u8; 32] = r.string()?.try_into().ok()?;
    if !r.0.is_empty() {
        return None;
    }
    let fingerprint = format!("SHA256:{}", BASE64_NO_PAD.encode(Sha256::digest(blob)));
    Some(PinnedKey { key, fingerprint })
}

/// Reads SSH wire format: big-endian u32 lengths before byte strings.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.bytes(4)?.try_into().ok()?))
    }
    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.bytes(n)
    }
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// Checks an armored SSH signature (`-----BEGIN SSH SIGNATURE-----`, OpenSSH's PROTOCOL.sshsig)
/// of `message` in `NAMESPACE`, by an Ed25519 key in `keys`: the fingerprint of the key that
/// signed it.
pub fn verify_signature(armored: &str, message: &[u8], keys: &[PinnedKey]) -> Result<String, String> {
    let bad = || "the release signature isn't an SSH signature".to_string();
    let body = armored
        .trim()
        .strip_prefix("-----BEGIN SSH SIGNATURE-----")
        .and_then(|s| s.strip_suffix("-----END SSH SIGNATURE-----"))
        .ok_or_else(bad)?;
    let b64: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let blob = BASE64.decode(b64).map_err(|_| bad())?;

    let mut r = Reader(&blob);
    if r.bytes(6) != Some(b"SSHSIG".as_slice()) || r.u32() != Some(1) {
        return Err(bad());
    }
    let public = r.string().ok_or_else(bad)?;
    let namespace = r.string().ok_or_else(bad)?;
    let reserved = r.string().ok_or_else(bad)?;
    let hash_alg = r.string().ok_or_else(bad)?;
    let signature = r.string().ok_or_else(bad)?;
    if !r.0.is_empty() {
        return Err(bad());
    }
    if namespace != NAMESPACE.as_bytes() {
        return Err(format!("the release signature was made for another purpose (namespace {:?})", String::from_utf8_lossy(namespace)));
    }
    let signer = key_from_blob(public).ok_or("the release signature isn't by an ssh-ed25519 key")?;
    let pinned = keys.iter().find(|k| k.key == signer.key).ok_or_else(|| {
        format!("the release is signed by {}, which isn't a key this vault pins", signer.fingerprint)
    })?;

    let digest: Vec<u8> = match hash_alg {
        b"sha512" => Sha512::digest(message).to_vec(),
        b"sha256" => Sha256::digest(message).to_vec(),
        _ => return Err(bad()),
    };
    let mut signed = b"SSHSIG".to_vec();
    put_string(&mut signed, namespace);
    put_string(&mut signed, reserved);
    put_string(&mut signed, hash_alg);
    put_string(&mut signed, &digest);

    let mut s = Reader(signature);
    if s.string() != Some(KEY_TYPE.as_bytes()) {
        return Err(bad());
    }
    let sig: [u8; 64] = s.string().and_then(|b| b.try_into().ok()).ok_or_else(bad)?;
    if !s.0.is_empty() {
        return Err(bad());
    }
    let key = ed25519_dalek::VerifyingKey::from_bytes(&pinned.key).map_err(|_| bad())?;
    key.verify_strict(&signed, &ed25519_dalek::Signature::from_bytes(&sig))
        .map_err(|_| "the release signature doesn't match its statement".to_string())?;
    Ok(pinned.fingerprint.clone())
}

/// `x.y.z` as numbers, or None.
pub fn parse_version(v: &str) -> Option<[u64; 3]> {
    let parts: Vec<&str> = v.split('.').collect();
    let [a, b, c] = parts.as_slice() else { return None };
    let num = |s: &str| (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok()).flatten();
    Some([num(a)?, num(b)?, num(c)?])
}

/// Two `x.y.z` versions compared, or None when either isn't one.
pub fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    Some(parse_version(a)?.cmp(&parse_version(b)?))
}

/// Two target triples for the same CPU and OS (`x86_64-unknown-linux-gnu` and
/// `x86_64-unknown-linux-musl` are; the C library doesn't matter to a static build).
pub fn same_machine(a: &str, b: &str) -> bool {
    let os = |t: &str| ["linux", "darwin"].into_iter().find(|os| t.split('-').any(|part| part == *os));
    a.split('-').next() == b.split('-').next() && os(a).is_some() && os(a) == os(b)
}

/// What the check found, for `vault install` and `vault verify-release`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Signed by a pinned key, and every check passed.
    Signed { version: String, target: String, key: String },
    /// No statement beside it, accepted only because the checking build is one of your own, not
    /// an official release (`OFFICIAL_RELEASE`). An official release never accepts this.
    UnsignedOwnBuild,
}

/// What the checker brings: its pinned keys, the oldest version it accepts (the installed
/// one, when it knows it), its target, and whether it takes an unsigned program (only a build
/// that isn't an official release does).
pub struct Policy<'a> {
    pub keys: &'a [PinnedKey],
    pub floor: Option<&'a str>,
    pub target: &'a str,
    pub allow_unsigned: bool,
}

/// The decision for one program: its bytes, and the statement and signature found beside it.
pub fn check(program: &[u8], statement: Option<&str>, signature: Option<&str>, policy: &Policy) -> Result<Verdict, String> {
    let (statement, signature) = match (statement, signature) {
        (None, None) if policy.allow_unsigned => return Ok(Verdict::UnsignedOwnBuild),
        (None, _) => return Err(format!("no signed release statement ({STATEMENT_FILE}) beside the program")),
        (Some(_), None) => return Err(format!("the release statement has no signature ({SIGNATURE_FILE})")),
        (Some(s), Some(g)) => (s, g),
    };
    if policy.keys.is_empty() {
        return Err("this vault build pins no release key, so it can check no release".into());
    }
    let key = verify_signature(signature, statement.as_bytes(), policy.keys)?;
    let statement = Statement::parse(statement)?;
    let actual = hex::encode(Sha256::digest(program));
    if actual != statement.sha256 {
        return Err(format!("the program's sha256 is {actual}, not the {} its signed release names", statement.sha256));
    }
    if !same_machine(&statement.target, policy.target) {
        return Err(format!("the release is built for {}, not for this machine ({})", statement.target, policy.target));
    }
    if let Some(floor) = policy.floor.filter(|f| parse_version(f).is_some()) {
        if compare_versions(&statement.version, floor) == Some(Ordering::Less) {
            return Err(format!("the release is version {}, older than the installed {floor}", statement.version));
        }
    }
    Ok(Verdict::Signed { version: statement.version, target: statement.target, key })
}

/// `check` for the program at `path`, reading it and the statement and signature beside it.
pub fn verify_program(path: &Path, policy: &Policy) -> Result<Verdict, String> {
    let program = std::fs::read(path).map_err(|e| format!("can't read {}: {e}", path.display()))?;
    let dir = path.parent().unwrap_or(Path::new("."));
    let read = |name: &str| -> Result<Option<String>, String> {
        match std::fs::read_to_string(dir.join(name)) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("can't read {}: {e}", dir.join(name).display())),
        }
    };
    check(&program, read(STATEMENT_FILE)?.as_deref(), read(SIGNATURE_FILE)?.as_deref(), policy)
}
