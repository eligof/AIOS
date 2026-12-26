//! `aios ask`: read-only lookups about this computer (spec 2026-12-26). Nothing here changes
//! the system, contacts another computer, or puts a word of the question into a command.

mod hardware;
mod lookup;
mod programs;
mod report;
mod sockets;
mod topic;

pub use lookup::{look, Machine};
pub use report::{Found, Report, Section};
pub use topic::Topic;
