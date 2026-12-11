//! Native dependency bundling library.

// Dependencies for the staged implementation, kept in the workspace build.
use apple_codesign as _;

mod apply;
mod check;
mod plan;
mod resolve;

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
