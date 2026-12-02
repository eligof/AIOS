//! The system calls Sentinel's user space needs that std and aya 0.16 do not
//! wrap (S5 §1): task-storage updates keyed by a pidfd and a file's
//! filesystem identity; later, `*at` I/O, the guard's inode marks and the
//! RCU barrier of the rule swap.

pub mod bpfsys;
pub mod fileid;
pub mod mounts;
