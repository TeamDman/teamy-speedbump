pub mod cache;
pub mod config;
pub mod ensure;
pub mod facet_shape;
pub mod global_args;
pub mod home;
pub mod incident;
pub mod output;
pub mod service;
pub mod status;
pub mod test_ramp;
pub mod watch;

use crate::cli::cache::CacheArgs;
use crate::cli::config::ConfigArgs;
use crate::cli::ensure::EnsureArgs;
use crate::cli::global_args::GlobalArgs;
use crate::cli::home::HomeArgs;
use crate::cli::incident::IncidentArgs;
use crate::cli::output::CliOutput;
use crate::cli::service::ServiceArgs;
use crate::cli::status::StatusArgs;
use crate::cli::test_ramp::TestRampArgs;
use crate::cli::watch::WatchArgs;
use arbitrary::Arbitrary;
use eyre::Context;
use facet::Facet;
use figue::FigueBuiltins;
use figue::{self as args};
use teamy_cancellation::CancellationScope;

/// Runaway-process filesystem tripwire (speedbump canary ramps + Windows ETW monitor & suspend/kill daemon).
///
/// Environment variables:
/// - `TEAMY_SPEEDBUMP_HOME_DIR` overrides the resolved application home directory (`config.json`, `incidents.json`).
/// - `TEAMY_SPEEDBUMP_CACHE_DIR` overrides the resolved cache directory.
/// - `RUST_LOG` provides a tracing filter when `--log-filter` is omitted.
#[derive(Facet, Arbitrary, Debug)]
pub struct Cli {
    /// Global arguments (`debug`, `log_filter`, `log_file`, `stop_after`, `output_format`).
    #[facet(flatten)]
    pub global_args: GlobalArgs,

    /// Standard CLI options (help, version, completions).
    #[facet(flatten)]
    #[arbitrary(default)]
    pub builtins: FigueBuiltins,

    /// The command to run.
    #[facet(args::subcommand)]
    pub command: Command,
}

impl Cli {
    /// # Errors
    ///
    /// This function will return an error if the tokio runtime cannot be built or if the command fails.
    pub fn invoke(self, cancellation: &CancellationScope) -> eyre::Result<CliOutput> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .wrap_err("Failed to build tokio runtime")?;
        runtime.block_on(cancellation.cancellable_scope(|cancellation| async move {
            self.command.invoke(&cancellation).await
        }))
    }
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum Command {
    /// Show read-only service state, active suspended incidents, and ramp integrity.
    Status(StatusArgs),
    /// Manage speedbump configuration (protected roots, ramp size, response action).
    Config(ConfigArgs),
    /// Ensure sacrificial `!000-speedbump` canary ramps exist and are populated.
    Ensure(EnsureArgs),
    /// Run the ETW kernel file tripwire daemon (foreground or `--service`).
    Watch(WatchArgs),
    /// Inspect intercepted incidents and resume ("false alarm") or kill frozen processes.
    Incident(IncidentArgs),
    /// Install, uninstall, start, stop, or inspect the `TeamySpeedbump` Windows Service.
    Service(ServiceArgs),
    /// Run a self-contained ramp and process suspend/resume/kill sanity test.
    Test(TestRampArgs),
    /// Home directory inspection commands.
    Home(HomeArgs),
    /// Cache directory inspection commands.
    Cache(CacheArgs),
}

impl Command {
    /// # Errors
    ///
    /// This function will return an error if the subcommand fails.
    pub async fn invoke(self, cancellation: &CancellationScope) -> eyre::Result<CliOutput> {
        match self {
            Command::Status(args) => args.invoke(cancellation),
            Command::Config(args) => args.invoke(),
            Command::Ensure(args) => args.invoke(cancellation),
            Command::Watch(args) => args.invoke(cancellation),
            Command::Incident(args) => args.invoke(),
            Command::Service(args) => args.invoke(),
            Command::Test(args) => args.invoke(cancellation),
            Command::Home(args) => args.invoke().await,
            Command::Cache(args) => args.invoke().await,
        }
    }
}
