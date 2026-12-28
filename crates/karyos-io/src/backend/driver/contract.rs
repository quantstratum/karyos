// SPDX-License-Identifier: Apache-2.0

//! The version of the backend contract, and the comparison of a backend's
//! with it while a driver is built (`quantstratum-docs:
//! karyos/adr/0147-the-backend-contract-has-a-version.md`; karyos#1673).

use std::fmt;
use std::marker::PhantomData;

use super::Backend;

/// Unstable until R-CORE-26. The version of the contract that this core
/// serves.
///
/// Whether this version is released says [`SERVED_CONTRACT_RELEASED`].
pub const SERVED_CONTRACT: ContractVersion = ContractVersion::new(1, 0);

/// Unstable until R-CORE-26. Whether [`SERVED_CONTRACT`] is released.
///
/// While it is `false`, the contract can change under the same number, also
/// from one release of this crate to the next, and a backend that fits can fail
/// to build. The release of version 1.0 makes it `true`. A change that raises
/// [`SERVED_CONTRACT`] makes it `false` again, until that number is released.
/// It is not part of the contract, and the comparison of the versions does not
/// use it.
pub const SERVED_CONTRACT_RELEASED: bool = false;

/// Unstable until R-CORE-26. A version of the backend contract.
///
/// The contract is [`Backend`], [`Seat`](super::Seat),
/// [`TxHalf`](super::TxHalf), [`RxHalf`](super::RxHalf),
/// [`TxBackend`](crate::backend::TxBackend) and
/// [`RxBackend`](crate::backend::RxBackend), every public type and trait that
/// they reach, [`TX_REPORT_CAPACITY`](crate::backend::TX_REPORT_CAPACITY), and
/// the rules in the documentation of these items.
///
/// - **A new major:** an item is removed or changed, a backend has to write a
///   new one, or one that compiled no longer does. Also a rule that means
///   something else, with the same types.
/// - **A new minor:** an addition that leaves each fitting backend correct as
///   it is, such as a method whose default keeps the old behaviour.
///
/// A text that only explains raises nothing.
///
/// **What it does not say.** Two versions that fit say that the driver and the
/// backend understand each other, not that the backend can do everything in the
/// contract. An option that it does not have it refuses with the error for it, as
/// a [`TxHalf`](super::TxHalf) does a queue with the timed route. An option that
/// changes how sends behave, and that a backend could overlook, needs an answer
/// of the backend's own, as [`Backend::supports_managed_guards`] is one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContractVersion {
    major: u32,
    minor: u32,
}

impl ContractVersion {
    /// Version `major.minor`.
    #[must_use]
    pub const fn new(major: u32, minor: u32) -> Self {
        Self { major, minor }
    }

    /// The major number.
    #[must_use]
    pub const fn major(self) -> u32 {
        self.major
    }

    /// The minor number.
    #[must_use]
    pub const fn minor(self) -> u32 {
        self.minor
    }

    /// Whether a core of this version serves a backend that is written for
    /// `backend`: the major is the same, and the minor of the backend is not
    /// higher.
    #[must_use]
    pub const fn serves(self, backend: Self) -> bool {
        self.major == backend.major && self.minor >= backend.minor
    }
}

impl fmt::Display for ContractVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Unstable until R-CORE-26. Compares [`Backend::CONTRACT`] of `B` with
/// [`SERVED_CONTRACT`] while the caller is built.
///
/// The constructor of the driver's endpoint table and that of the conformance
/// suite use [`FITS`](Self::FITS). It is not part of the contract: a backend
/// has nothing to do with it.
#[derive(Debug)]
pub struct ContractCheck<B: ?Sized>(PhantomData<B>);

impl<B: Backend + ?Sized> ContractCheck<B> {
    const REFUSAL: Refusal = Refusal::new(B::CONTRACT, SERVED_CONTRACT);

    /// Using this value fails the build when the core does not serve the
    /// contract of `B`, with a text that names both versions. `cargo check`
    /// does not see it.
    pub const FITS: () = assert!(
        SERVED_CONTRACT.serves(B::CONTRACT),
        "{}",
        Self::REFUSAL.text()
    );
}

/// The text of a refusal, made while a caller is built: only a finished text
/// can be the message there.
struct Refusal {
    bytes: [u8; Self::ROOM],
    /// Bytes at the end that hold no text.
    free: usize,
}

impl Refusal {
    /// The fixed words, and four numbers of at most ten digits.
    const ROOM: usize = 100;

    const fn new(backend: ContractVersion, core: ContractVersion) -> Self {
        let mut bytes = [0; Self::ROOM];
        let left = put(&mut bytes, "the backend is written for contract ");
        let left = version(left, backend);
        let left = put(left, ", this core serves ");
        let free = version(left, core).len();
        Self { bytes, free }
    }

    const fn text(&self) -> &str {
        let text = match self.bytes.len().checked_sub(self.free) {
            Some(end) => match self.bytes.split_at_checked(end) {
                Some((text, _)) => text,
                None => &[],
            },
            None => &[],
        };
        match std::str::from_utf8(text) {
            Ok(text) => text,
            Err(_) => "",
        }
    }
}

/// Writes `text` at the start of `out` and gives the rest of it.
const fn put<'a>(mut out: &'a mut [u8], text: &str) -> &'a mut [u8] {
    let mut text = text.as_bytes();
    while let [byte, more @ ..] = text {
        let [place, left @ ..] = out else {
            return &mut [];
        };
        *place = *byte;
        out = left;
        text = more;
    }
    out
}

const fn version(out: &mut [u8], version: ContractVersion) -> &mut [u8] {
    let out = number(out, version.major);
    let out = put(out, ".");
    number(out, version.minor)
}

const fn number(out: &mut [u8], value: u32) -> &mut [u8] {
    let out = if value < 10 {
        out
    } else {
        number(out, value / 10)
    };
    match char::from_digit(value % 10, 10) {
        Some(digit) => put(out, digit.encode_utf8(&mut [0; 4])),
        None => out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_backend_fits_the_same_major_up_to_the_minor() {
        let core = ContractVersion::new(2, 3);
        for (major, minor, fits) in [
            (2, 3, true),
            (2, 0, true),
            (2, 4, false),
            (1, 3, false),
            (1, 9, false),
            (3, 0, false),
            (3, 3, false),
        ] {
            let backend = ContractVersion::new(major, minor);
            assert_eq!(core.serves(backend), fits, "{backend} on {core}");
        }
    }

    #[test]
    fn a_refusal_names_both_versions() {
        for (backend, core) in [
            (ContractVersion::new(2, 0), ContractVersion::new(1, 2)),
            (ContractVersion::new(10, 907), ContractVersion::new(0, 10)),
            (
                ContractVersion::new(u32::MAX, u32::MAX),
                ContractVersion::new(u32::MAX, u32::MAX),
            ),
        ] {
            assert_eq!(
                Refusal::new(backend, core).text(),
                format!("the backend is written for contract {backend}, this core serves {core}")
            );
        }
    }
}
