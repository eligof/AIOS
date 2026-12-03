//! The system calls Sentinel's user space needs that std and aya 0.16 do not
//! wrap (S5 §1): task-storage updates keyed by a pidfd, a file's
//! filesystem identity and `*at` I/O through a held directory fd; later, the
//! guard's inode marks and the RCU barrier of the rule swap.

pub mod bpfsys;
pub mod dirfd;
pub mod fileid;
pub mod mounts;
