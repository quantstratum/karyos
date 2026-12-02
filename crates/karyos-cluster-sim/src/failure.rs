// SPDX-License-Identifier: Apache-2.0

//! A failed run, with what reproduces it.

use std::fmt;

/// A failed run: enough to reproduce it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The scenario.
    pub scenario: &'static str,
    /// The seed.
    pub seed: u64,
    /// The step of the failure.
    pub step: u64,
    /// What went wrong.
    pub reason: String,
    /// The last steps.
    pub trace: Vec<String>,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "scenario {} seed {} failed at step {}: {}",
            self.scenario, self.seed, self.step, self.reason
        )?;
        writeln!(f, "replay with KARYOS_SIM_SEED={}", self.seed)?;
        for line in &self.trace {
            writeln!(f, "  {line}")?;
        }
        Ok(())
    }
}
