// SPDX-License-Identifier: Apache-2.0

//! What the tests that start the `karyos-agent` binary share
//! (karyos#1406).

use std::ops::{Deref, DerefMut};
use std::process::Child;

/// A started `karyos-agent`, killed and reaped when it drops, a panic's
/// unwind included, unless the test already reaped it: a test that fails
/// while the agent runs, or while it waits for the agent's socket, leaves
/// no agent behind holding the descriptors it inherited (karyos#1406). A
/// test binary killed outright runs no drop, and its agent then runs until
/// a signal.
pub struct Spawned(pub Child);

impl Deref for Spawned {
    type Target = Child;

    fn deref(&self) -> &Child {
        &self.0
    }
}

impl DerefMut for Spawned {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}

impl Drop for Spawned {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
