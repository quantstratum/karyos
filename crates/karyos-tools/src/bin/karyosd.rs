// SPDX-License-Identifier: Apache-2.0

//! `karyosd`: one dedicated Karyos driver (`quantstratum-docs:
//! karyos/design/observability-and-tools.md`, Binaries). See `--help`.
//!
//! `SIGTERM` and `SIGINT` only set a flag (`signal_hook::flag`), which the
//! duty cycle loop polls. A configuration or startup error prints one line
//! on standard error, before the log subscriber exists, and exits with
//! status 2. A start that is not complete at `--startup-timeout` is one
//! (karyos#1355): `karyosd` exits at that deadline and does not wait for a
//! start that may never end.

use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use karyos_tools::args::{self, Command, LogLevel, Options};
use karyos_tools::daemon::{self, EXIT_STARTUP};
use signal_hook::consts::signal::{SIGINT, SIGTERM};

fn main() -> ExitCode {
    // R-CORE-33: `--versions` before anything else, touching no driver.
    if let Some(code) = karyos_tools::versions::intercept(std::env::args_os().skip(1)) {
        return code;
    }
    let options = match args::parse(std::env::args_os().skip(1)) {
        Ok(Command::Run(options)) => options,
        Ok(Command::Help) => {
            let _ = std::io::stdout().write_all(args::HELP.as_bytes());
            return ExitCode::SUCCESS;
        }
        Ok(Command::SizingReport(options)) => {
            return match daemon::sizing_report(&options) {
                Ok(report) => {
                    let _ = std::io::stdout().write_all(report.as_bytes());
                    ExitCode::SUCCESS
                }
                Err(error) => fail(&error),
            };
        }
        Err(error) => return fail(&error),
    };
    // Registered before the driver exists, so a signal during startup
    // starts the shutdown at once.
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [SIGTERM, SIGINT] {
        if let Err(error) = signal_hook::flag::register(signal, Arc::clone(&stop)) {
            return fail(&format_args!("signal handler registration failed: {error}"));
        }
    }
    match daemon::run_karyosd(&options, &stop, install_log) {
        Ok(shutdown) => ExitCode::from(shutdown.code()),
        Err(error) => fail(&error),
    }
}

/// Installs the log subscriber, once the driver has started.
fn install_log(options: &Options) -> Result<(), String> {
    let level = match options.log_level {
        LogLevel::Error => tracing::Level::ERROR,
        LogLevel::Warn => tracing::Level::WARN,
        LogLevel::Info => tracing::Level::INFO,
        LogLevel::Debug => tracing::Level::DEBUG,
        LogLevel::Trace => tracing::Level::TRACE,
    };
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(level)
        .try_init()
        .map_err(|error| format!("log subscriber installation failed: {error}"))
}

/// Prints the single startup error line and returns status 2.
fn fail(error: &dyn std::fmt::Display) -> ExitCode {
    let _ = writeln!(std::io::stderr(), "karyosd: {error}");
    ExitCode::from(EXIT_STARTUP)
}
