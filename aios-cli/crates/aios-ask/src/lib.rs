//! `aios ask`: read-only lookups about this computer (spec 2026-12-26). Nothing here changes
//! the system, contacts another computer, or puts a word of the question into a command.

mod download;
mod hardware;
mod lookup;
mod model;
mod programs;
mod report;
mod sockets;
mod topic;

pub use download::{check_model, get_model, MODEL};
pub use lookup::{look, Machine};
pub use model::{choose, not_understood, pick, NoPick};
pub use report::{Found, Report, Section};
pub use topic::Topic;
