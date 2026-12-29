// SPDX-License-Identifier: Apache-2.0

//! The frozen backend of contract 1 (ADR-0147 rule 8, karyos#1673).
//!
//! A backend as somebody writes it in another repository: outside the workspace,
//! with public items only, for version 1.0 of the contract. While it builds and
//! passes the suite, a backend that fitted the first release of major 1 still
//! does. `scripts/check-frozen-backend.sh` says so in each gate.
//!
//! **It is frozen.** From the release of contract 1.0 on, the files in `src` change
//! only with a new major, or for a fault of their own against a rule that the text
//! already had; the pull request then names the rule. A change of the core that needs
//! another change here breaks the contract, and has to be undone or raise the major.
//! The files in `tests` and `expected-not-run.txt` belong to the harness, and may
//! follow the suite and the entry points of the driver and the daemon.
//!
//! [`port`] is the backend. It implements every method, also each with a default,
//! takes the structs apart that it is given and that are not
//! `#[non_exhaustive]`, writes the others as literals, and has no wildcard for
//! [`GateDecision`](karyos_io::backend::GateDecision), the one closed enum that it
//! is given. [`words`] names the values, fields, constants and functions of the
//! contract that the port has no use for: what a backend can write or read, and what
//! a backend that wraps another one, or a test of a backend, makes for it. Together
//! they name each item that the contract had when this was written, except those of
//! the next list. [`least`] is a second backend, which is only built: it writes what
//! has no default and nothing else, so a default that is taken away breaks it.
//!
//! **What is left out, and why**
//!
//! - `SERVED_CONTRACT`, `SERVED_CONTRACT_RELEASED` and `ContractCheck`. They are how
//!   the core compares the versions. A backend names its version in numbers of its own
//!   (ADR-0147 rule 3).
//! - `LeaseLedger` with its types, and the module `gauges`. They stand beside the
//!   contract, and no signature of it leads to them.
//! - In `karyos_io::sockets`, all that no signature of the contract leads to, such as
//!   `SocketOps`, `SendResult`, `SocketProbes`, `RouteAddr` and the limits and defaults
//!   of the sockets backend. That is the inside of another backend.
//!
//! **What it does not see**
//!
//! - A change of an item that these sources do not name: those of the list above, and
//!   each one that is added later. The gate does not look for such an item. The
//!   compiler has no stable list of the public items, and a script that reads the
//!   generated documentation or the warnings would depend on their form.
//! - A new value or field of a type that is `#[non_exhaustive]`. Nobody outside
//!   `karyos-io` can write such a struct as a literal or match such an enum without a
//!   wildcard, so this builds as before. For what a backend reports that is meant.
//!   For what it is given, `EndpointRequest`, `GroupTx`, `TxQueueConfig`,
//!   `EtfQueue` and `MulticastConfig`, it is a risk: the driver can ask for something
//!   that an old backend never looks at. So an option that changes how sends behave needs an answer
//!   of the backend's own, whose default is that it does not have it. Without one, an
//!   old backend that is wrong then makes it a new major, and only the review can tell.
//! - A new value of a closed enum that a backend only writes, such as `FlushStop`.
//! - A new method with a default, whatever the default does, unless a case of the
//!   suite fails.
//! - An addition without a new minor.
//! - A changed behaviour that no case of the suite tests. The documentation of
//!   `karyos_io_conformance` lists the parts without a case.
//! - What a constant function or a derived trait is good for, beyond the uses here.

#![forbid(unsafe_code)]

pub mod least;
pub mod port;
pub mod words;
