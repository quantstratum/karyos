// SPDX-License-Identifier: Apache-2.0

//! The managed guards' durable state (`quantstratum-docs:
//! karyos/design/replicated-guards-delivery.md` §§4 and 7; karyos#683,
//! stage 2c): per managed guard, the disabled flag, the retained breaches
//! with the boot id each `t1` was read on, and the senders pending on its
//! outstanding close. It sits beside the guard marks
//! ([`crate::remote_guard::GuardMarks`]), in the same kind of state
//! directory ([`Files`]), with the same commit discipline: an atomic,
//! durable replace.
//!
//! A state that cannot be read is never taken as empty: the driver then
//! disables and latches every managed guard (fail closed), as it does for
//! a state stored disabled.

use crate::managed::Durable;
use crate::remote_guard::MarkError;
use crate::wire_keys::store::{FileError, Files};

/// The managed guards' durable state, keyed by the guard's name.
pub trait ManagedStore: core::fmt::Debug {
    /// The state stored for `guard`: `None` when none was ever stored.
    ///
    /// # Errors
    ///
    /// [`MarkError::Unreadable`] when it exists and cannot be read.
    fn load(&self, guard: &str) -> Result<Option<Durable>, MarkError>;
    /// Stores `durable` for `guard`, replacing what was there.
    ///
    /// # Errors
    ///
    /// [`MarkError::Commit`] when the commit fails.
    fn store(&mut self, guard: &str, durable: &Durable) -> Result<(), MarkError>;
}

/// The format's first line.
const FORMAT: &str = "karyos-managed-guard-v2";

/// The format's first line before the dropped pending senders were stored
/// (a state written by an earlier build): it is read with none dropped.
const FORMAT_V1: &str = "karyos-managed-guard-v1";

/// The largest state file read: the format line, the flag, and the kept
/// breaches and pending senders, with room.
const MAX_BYTES: usize = 32 * 1024;

/// The longest guard name a state file is named after: its bytes in hex
/// with the prefix stay within a file name.
const MAX_NAME: usize = 100;

/// [`ManagedStore`] over a state directory ([`Files`]: on Linux a
/// `karyos_sys::secure_dir::SecureDir`). Each guard's state is one file
/// named `managed-guard-` and the name's bytes in hex.
pub struct ManagedFiles<F: Files> {
    files: F,
}

impl<F: Files> core::fmt::Debug for ManagedFiles<F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ManagedFiles").finish_non_exhaustive()
    }
}

impl<F: Files> ManagedFiles<F> {
    /// The managed guards' state in `files`.
    pub const fn new(files: F) -> Self {
        Self { files }
    }
}

/// The file name of `guard`'s state; `None` for a name too long.
fn file_name(guard: &str) -> Option<String> {
    if guard.len() > MAX_NAME {
        return None;
    }
    let mut name = String::from("managed-guard-");
    for byte in guard.bytes() {
        name.push_str(&format!("{byte:02x}"));
    }
    Some(name)
}

/// Parses a state file; `None` when it is malformed.
fn parse(text: &str) -> Option<Durable> {
    let mut lines = text.split('\n');
    let v1 = match lines.next() {
        Some(FORMAT) => false,
        Some(FORMAT_V1) => true,
        _ => return None,
    };
    let disabled = match lines.next() {
        Some("disabled=0") => false,
        Some("disabled=1") => true,
        _ => return None,
    };
    let number = |value: &str| -> Option<u64> {
        value
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| value.parse::<u64>().ok())
            .flatten()
    };
    let pending_dropped = if v1 {
        0
    } else {
        number(lines.next()?.strip_prefix("dropped=")?)?
    };
    let mut durable = Durable {
        disabled,
        pending_dropped,
        ..Durable::default()
    };
    let mut ended = false;
    for line in lines {
        if ended {
            return None;
        }
        if line.is_empty() {
            ended = true;
            continue;
        }
        if let Some(value) = line.strip_prefix("breach=") {
            let (boot, t1) = value.split_once(':')?;
            if boot.len() != 32 || !boot.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            let boot = u128::from_str_radix(boot, 16).ok()?;
            durable.breaches.push((boot, number(t1)?));
        } else {
            let value = line.strip_prefix("pending=")?;
            let mut parts = value.split(':');
            let sender = number(parts.next()?)?;
            let epoch = number(parts.next()?)?;
            let since = number(parts.next()?)?;
            if parts.next().is_some() {
                return None;
            }
            durable.pending.push((sender, epoch, since));
        }
    }
    ended.then_some(durable)
}

/// The text of a state file.
fn render(durable: &Durable) -> String {
    let mut text = format!(
        "{FORMAT}\ndisabled={}\ndropped={}\n",
        u8::from(durable.disabled),
        durable.pending_dropped
    );
    for (boot, t1) in &durable.breaches {
        text.push_str(&format!("breach={boot:032x}:{t1}\n"));
    }
    for (sender, epoch, since) in &durable.pending {
        text.push_str(&format!("pending={sender}:{epoch}:{since}\n"));
    }
    text
}

impl<F: Files> ManagedStore for ManagedFiles<F> {
    fn load(&self, guard: &str) -> Result<Option<Durable>, MarkError> {
        let name = file_name(guard).ok_or(MarkError::Unreadable)?;
        let mut buf = vec![0u8; MAX_BYTES];
        let len = match self.files.read(&name, &mut buf) {
            Ok(len) => len,
            Err(FileError::NotFound) => return Ok(None),
            Err(FileError::Refused) => return Err(MarkError::Unreadable),
        };
        let text = buf
            .get(..len)
            .and_then(|bytes| core::str::from_utf8(bytes).ok())
            .ok_or(MarkError::Unreadable)?;
        parse(text).map(Some).ok_or(MarkError::Unreadable)
    }

    fn store(&mut self, guard: &str, durable: &Durable) -> Result<(), MarkError> {
        let name = file_name(guard).ok_or(MarkError::Commit)?;
        let text = render(durable);
        if text.len() >= MAX_BYTES {
            return Err(MarkError::Commit);
        }
        self.files
            .write_atomic(&name, text.as_bytes())
            .map_err(|_| MarkError::Commit)
    }
}

/// The file Linux states its boot id in.
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// This host's boot id (Linux's `boot_id`) as a number; 0 when it cannot
/// be read, which never compares with a stored one.
///
/// Under Miri it is 0 without a read: the interpreter's isolation ends
/// the process at the `open` instead of failing it, so the fallback would
/// never run and no test could build a driver (karyos#1346). An unknown
/// boot is the fail-closed reading: a restored breach is placed at the
/// current time.
#[must_use]
pub fn boot_id() -> u128 {
    if cfg!(miri) {
        return 0;
    }
    std::fs::read_to_string(BOOT_ID_PATH)
        .ok()
        .and_then(|text| parse_boot_id(&text))
        .unwrap_or(0)
}

/// The number a boot id's text states: 32 hexadecimal digits, in the
/// file's UUID form (hyphens, a trailing newline) or bare; a hyphen is
/// skipped wherever it is. `None` for any other text.
fn parse_boot_id(text: &str) -> Option<u128> {
    let hex: String = text.trim().chars().filter(|c| *c != '-').collect();
    (hex.len() == 32 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| u128::from_str_radix(&hex, 16).ok())
        .flatten()
}

#[cfg(test)]
mod tests;
