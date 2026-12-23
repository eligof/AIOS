//! The system calls Sentinel's user space needs that std and aya 0.16 do not
//! wrap (S5 §1): task-storage updates keyed by a pidfd, a file's
//! filesystem identity, `*at` I/O through a held directory fd, and the file
//! guard's marks by filesystem identity; later, the RCU barrier of the rule
//! swap.

pub mod bpfsys;
pub mod devclass;
pub mod dirfd;
pub mod fileid;
pub mod marks;
pub mod mounts;
pub mod names;
pub mod xattr;
