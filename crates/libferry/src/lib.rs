//! Bundles the shared-library closure of native binaries into a relocatable
//! folder.
//!
//! libferry reads ELF, PE and Mach-O files without running them, finds their
//! dependencies, copies them into one directory tree and rewrites names and
//! lookup paths. Any supported host can prepare any [`Target`].
//!
//! # Flow
//!
//! 1. [`plan()`] resolves dependencies and records every decision in a [`Plan`].
//!    It writes nothing. Save the plan to review it.
//! 2. [`apply()`] builds the bundle from the plan and verifies it.
//! 3. [`check()`] verifies a bundle on its own, for example after moving it.
//!    Test [`CheckReport::success`], because findings still return `Ok`.
//!
//! # Example
//!
//! ```no_run
//! use libferry::{
//!     Config, Target,
//!     config::{ConfigPatch, Preset, Seed},
//! };
//!
//! let cli = ConfigPatch {
//!     target: Some(Target::LinuxX64),
//!     output: Some("bundle".into()),
//!     seeds: Some(vec![Seed {
//!         path: "build/libapp.so".into(),
//!         role: None,
//!         destination: None,
//!     }]),
//!     search_roots: Some(vec!["sysroot/lib".into()]),
//!     ..Default::default()
//! };
//! let config = Config::merge(&Preset::flat()?, None, cli, &std::env::current_dir()?)?;
//!
//! let plan = libferry::plan(&config)?;
//! libferry::apply(&plan)?;
//! assert!(libferry::check(&plan.config)?.success());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Configuration and policy
//!
//! [`Config::merge`] combines a [`Preset`](config::Preset), an optional TOML
//! file read with [`ConfigPatch::from_toml`](config::ConfigPatch::from_toml) and
//! explicit overrides, in that order. A preset supplies layouts, renaming and
//! policy selection. The [`Policy`](config::Policy) says which libraries the
//! target system provides. Its data is compiled into the crate. An excluded
//! library is assumed to exist on the target.
//!
//! # Limits
//!
//! - Targets are `linux-x64`, `linux-arm64`, `osx-x64`, `osx-arm64`, `win-x64`
//!   and `win-arm64`. Linux means glibc. `win-arm64` has not been run on real
//!   Windows ARM hardware yet.
//! - Analysis is static. Libraries loaded by name at run time must be listed as
//!   seeds or plugin extras.
//! - PE native files must share one directory. Managed and ARM64EC files are
//!   rejected. ARM64X files are copied but not edited.
//! - ELF `$LIB` and `$PLATFORM` lookup paths are not supported.
//! - Fat Mach-O inputs are reduced to the target architecture.
//! - Signing is ad-hoc Mach-O only. There is no Developer ID signing,
//!   notarization or Authenticode, and no archive or package creation.
//! - Unsupported loader features and edits are errors.
//!
//! # Stability
//!
//! The crate is before 1.0. The API may change.

mod apply;
mod check;
mod pe_edit;
mod plan;
mod resolve;
#[cfg(test)]
mod tests;

pub mod backend;
pub mod config;
pub mod model;
pub mod sign;

pub use backend::EditingBackend;
pub use config::Config;
pub use model::{CheckReport, Error, Plan, Result, Target};
pub use sign::SigningBackend;

pub use apply::apply;
pub use check::check;
pub use plan::plan;
