// Records the git commit the build came from and the target it is for, for `vault status` and
// `vault --version`, and whether it is an official release (scripts/release.sh).

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/index");
    let commit = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".into());
    let dirty = Command::new("git")
        .args(["status", "--porcelain", "--untracked-files=no"])
        .output()
        .ok()
        .is_some_and(|out| out.status.success() && !out.stdout.is_empty());
    // scripts/release.sh builds releases with VAULT_OFFICIAL_RELEASE=1: such a build never
    // installs or lets in an unsigned vault program (src/release.rs, #9830).
    println!("cargo:rerun-if-env-changed=VAULT_OFFICIAL_RELEASE");
    if std::env::var("VAULT_OFFICIAL_RELEASE").is_ok_and(|v| v == "1") {
        println!("cargo:rustc-env=VAULT_OFFICIAL_RELEASE=1");
    }
    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".into());
    println!("cargo:rustc-env=VAULT_TARGET={target}");
    println!("cargo:rustc-env=VAULT_GIT_COMMIT={commit}{}", if dirty { "-modified" } else { "" });
}
