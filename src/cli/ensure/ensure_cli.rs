use crate::cli::output::CliOutput;
use crate::speedbump::ProtectedRootPath;
use crate::speedbump::RampEnsureReport;
use crate::speedbump::RampEnsureRequest;
use crate::speedbump::SpeedbumpConfigV1;
use arbitrary::Arbitrary;
use facet::Facet;
use figue as args;
use teamy_cancellation::CancellationScope;

/// Ensure speedbump canary ramps exist and are populated with sacrificial files.
#[derive(Facet, Arbitrary, Debug, PartialEq)]
#[facet(rename_all = "kebab-case")]
pub struct EnsureArgs {
    /// Optional specific root directory to populate (defaults to all roots in `config.json`).
    #[facet(args::named, default)]
    pub root: Option<String>,

    /// Optional override for the number of canary files (defaults to `config.json`, 10,000).
    #[facet(args::named, default)]
    pub file_count: Option<u32>,
}

#[derive(Facet, Debug)]
struct EnsureAllReport {
    pub ramps: Vec<RampEnsureReport>,
}

impl EnsureArgs {
    /// # Errors
    /// Returns an error if config loading, ramp creation, or cancellation fails.
    pub fn invoke(self, cancellation: &CancellationScope) -> eyre::Result<CliOutput> {
        let cfg_path = SpeedbumpConfigV1::default_path()?;
        let cfg = SpeedbumpConfigV1::load_or_default(&cfg_path)?;
        let file_count = self.file_count.unwrap_or(cfg.file_count);
        let roots = match self.root {
            Some(root) => vec![ProtectedRootPath::new(root)],
            None => cfg.roots,
        };
        if roots.is_empty() {
            eyre::bail!("no roots configured; pass `--root <DIR>` or run `teamy-speedbump config add-root --root <DIR>`");
        }
        let mut ramps = Vec::with_capacity(roots.len());
        for root in roots {
            let req = RampEnsureRequest {
                root,
                ramp_name: cfg.ramp_name.clone(),
                file_count,
            };
            ramps.push(req.execute(cancellation)?);
        }
        Ok(CliOutput::facet(EnsureAllReport { ramps }))
    }
}
