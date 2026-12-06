use crate::cli::output::CliOutput;
use crate::speedbump::ProtectedRootPath;
use crate::speedbump::ResponseAction;
use crate::speedbump::SpeedbumpConfigV1;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;

/// Manage `teamy-speedbump` configuration (protected roots, ramp size, response action, allowlist).
#[derive(Facet, Arbitrary, Debug, PartialEq)]
pub struct ConfigArgs {
    #[facet(args::subcommand)]
    pub command: ConfigCommand,
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum ConfigCommand {
    /// Initialize or overwrite the default `config.json` in `TEAMY_SPEEDBUMP_HOME_DIR`.
    Init(ConfigInitArgs),
    /// Show the current speedbump configuration.
    Show,
    /// Add a protected root directory to `config.json`.
    AddRoot(ConfigRootArgs),
    /// Remove a protected root directory from `config.json`.
    RemoveRoot(ConfigRootArgs),
    /// Change the default response action (`suspend`, `kill`, or `log-only`).
    SetAction(ConfigSetActionArgs),
    /// Change the default canary file count per ramp (default: 10,000).
    SetFileCount(ConfigSetFileCountArgs),
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ConfigInitArgs {
    /// Overwrite an existing `config.json` with fresh defaults.
    #[facet(args::named, default)]
    pub force: bool,
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ConfigRootArgs {
    /// Protected directory root (for example `%USERPROFILE%`).
    #[facet(args::named)]
    pub root: String,
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ConfigSetActionArgs {
    /// Response action when a runaway process trips a speedbump (`suspend`, `kill`, or `log-only`).
    #[facet(args::named)]
    pub action: ResponseAction,
}

#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct ConfigSetFileCountArgs {
    /// Number of sacrificial canary files created inside each speedbump ramp.
    #[facet(args::named)]
    pub file_count: u32,
}

impl ConfigArgs {
    /// # Errors
    /// Returns an error if reading, validating, or saving `config.json` fails.
    pub fn invoke(self) -> eyre::Result<CliOutput> {
        let cfg_path = SpeedbumpConfigV1::default_path()?;
        match self.command {
            ConfigCommand::Init(args) => {
                if cfg_path.exists() && !args.force {
                    eyre::bail!(
                        "config '{}' already exists; pass `--force` to overwrite",
                        cfg_path.display()
                    );
                }
                let cfg = SpeedbumpConfigV1::default();
                cfg.save_atomic(&cfg_path)?;
                Ok(CliOutput::facet(cfg))
            }
            ConfigCommand::Show => {
                let cfg = SpeedbumpConfigV1::load_or_default(&cfg_path)?;
                Ok(CliOutput::facet(cfg))
            }
            ConfigCommand::AddRoot(args) => {
                let mut cfg = SpeedbumpConfigV1::load_or_default(&cfg_path)?;
                let root = ProtectedRootPath::new(args.root).canonicalize_existing()?;
                if !cfg.roots.contains(&root) {
                    cfg.roots.push(root);
                }
                cfg.save_atomic(&cfg_path)?;
                Ok(CliOutput::facet(cfg))
            }
            ConfigCommand::RemoveRoot(args) => {
                let mut cfg = SpeedbumpConfigV1::load_or_default(&cfg_path)?;
                let target = ProtectedRootPath::new(args.root);
                let target_lower = target.as_path().to_string_lossy().to_ascii_lowercase();
                cfg.roots.retain(|existing| {
                    existing.as_path().to_string_lossy().to_ascii_lowercase() != target_lower
                });
                cfg.save_atomic(&cfg_path)?;
                Ok(CliOutput::facet(cfg))
            }
            ConfigCommand::SetAction(args) => {
                let mut cfg = SpeedbumpConfigV1::load_or_default(&cfg_path)?;
                cfg.response_action = args.action;
                cfg.save_atomic(&cfg_path)?;
                Ok(CliOutput::facet(cfg))
            }
            ConfigCommand::SetFileCount(args) => {
                let mut cfg = SpeedbumpConfigV1::load_or_default(&cfg_path)?;
                cfg.file_count = args.file_count;
                cfg.save_atomic(&cfg_path)?;
                Ok(CliOutput::facet(cfg))
            }
        }
    }
}
