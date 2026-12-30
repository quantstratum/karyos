// SPDX-License-Identifier: Apache-2.0

//! Builds the commit into the binary (`fanout::COMMIT`), so that a record names
//! the code that ran and not the directory it ran in: the full hash, with
//! `+changed` when the sources differ from it, or `unknown` outside a checkout.

use std::path::{Path, PathBuf};
use std::process::Command;

/// What git answers in `root`, if it does.
fn git(root: &Path, args: &[&str]) -> Option<String> {
    let done = Command::new("git")
        // `status` would write the index, which nothing here may change.
        .arg("--no-optional-locks")
        .current_dir(root)
        .args(args)
        .output()
        .ok()?;
    let text = String::from_utf8(done.stdout).ok()?;
    done.status.success().then(|| text.trim().to_string())
}

fn commit(root: &Path) -> Option<String> {
    // A copy without its own .git can lie inside another repository.
    let top = PathBuf::from(git(root, &["rev-parse", "--show-toplevel"])?);
    if top.canonicalize().ok()? != root.canonicalize().ok()? {
        return None;
    }
    let head = git(root, &["rev-parse", "HEAD"])?;
    let sources = [
        "status",
        "--porcelain",
        "--",
        "crates",
        "Cargo.toml",
        "Cargo.lock",
    ];
    let changed = !git(root, &sources)?.is_empty();
    Some(if changed {
        format!("{head}+changed")
    } else {
        head
    })
}

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    // A commit, a checkout and any change of a source decide it again.
    for name in ["HEAD", "logs/HEAD"] {
        if let Some(path) = git(&root, &["rev-parse", "--git-path", name]) {
            println!("cargo:rerun-if-changed={}", root.join(path).display());
        }
    }
    for name in ["crates", "Cargo.toml", "Cargo.lock"] {
        println!("cargo:rerun-if-changed={}", root.join(name).display());
    }
    let commit = commit(&root).unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=KARYOS_BENCH_COMMIT={commit}");
}
