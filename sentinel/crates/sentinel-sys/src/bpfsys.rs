//! `bpf(2)` calls aya 0.16 has no wrapper for.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;

/// `union bpf_attr` as the `BPF_MAP_*_ELEM` commands read it.
#[repr(C)]
#[derive(Debug, Default)]
pub struct ElemAttr {
    pub map_fd: u32,
    pub _pad: u32,
    pub key: u64,
    pub value: u64,
    pub flags: u64,
}

pub(crate) fn sys_bpf<T>(cmd: libc::c_long, attr: &mut T) -> io::Result<libc::c_long> {
    // SAFETY: `attr` is a live, fully initialised `repr(C)` value of the size
    // passed, which is all bpf(2) reads or writes.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            attr as *mut T,
            std::mem::size_of::<T>() as libc::c_uint,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// A pidfd for `pid`, in the caller's pid namespace.
pub fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open takes a pid and flags and returns a new fd or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel just returned this fd; nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Set `pid`'s value in a task-storage map. The kernel keys task storage by
/// a pidfd; the value lands on the task the pid names (a process's main
/// thread), so call this before spawning threads.
pub fn task_storage_set(map: BorrowedFd<'_>, pid: u32, value: u32) -> io::Result<()> {
    let pidfd = pidfd_open(pid)?;
    let key: i32 = pidfd.as_raw_fd();
    let mut attr = ElemAttr {
        map_fd: map.as_raw_fd() as u32,
        key: &key as *const i32 as u64,
        value: &value as *const u32 as u64,
        ..ElemAttr::default()
    };
    sys_bpf(BPF_MAP_UPDATE_ELEM, &mut attr).map(|_| ())
}

/// `pid`'s value in a task-storage map; `None` when it has none.
pub fn task_storage_get(map: BorrowedFd<'_>, pid: u32) -> io::Result<Option<u32>> {
    let pidfd = pidfd_open(pid)?;
    let key: i32 = pidfd.as_raw_fd();
    let mut value = 0u32;
    let mut attr = ElemAttr {
        map_fd: map.as_raw_fd() as u32,
        key: &key as *const i32 as u64,
        value: &mut value as *mut u32 as u64,
        ..ElemAttr::default()
    };
    match sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut attr) {
        Ok(_) => Ok(Some(value)),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    use std::os::fd::AsFd;

    #[test]
    fn the_elem_attr_matches_the_kernel_layout() {
        assert_eq!(size_of::<ElemAttr>(), 32);
        assert_eq!(offset_of!(ElemAttr, map_fd), 0);
        assert_eq!(offset_of!(ElemAttr, key), 8);
        assert_eq!(offset_of!(ElemAttr, value), 16);
        assert_eq!(offset_of!(ElemAttr, flags), 24);
    }

    #[test]
    fn a_pidfd_opens_for_this_process() {
        assert!(pidfd_open(std::process::id()).is_ok());
    }

    #[test]
    fn a_pidfd_for_a_pid_that_cannot_exist_is_an_error() {
        assert!(pidfd_open(u32::MAX >> 1).is_err());
    }

    #[test]
    fn a_task_storage_update_through_something_that_is_no_map_fails() {
        let f = std::fs::File::open("/dev/null").unwrap();
        assert!(task_storage_set(f.as_fd(), std::process::id(), 1).is_err());
        assert!(task_storage_get(f.as_fd(), std::process::id()).is_err());
    }
}
