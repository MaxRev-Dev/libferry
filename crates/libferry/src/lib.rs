//! Native dependency bundling library.

mod apply;
mod check;
mod pe_edit;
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
