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

/// Issue `bpf(cmd, attr, size_of::<T>())`.
///
/// # Safety
/// `T` must be a fully initialised `repr(C)` prefix of `union bpf_attr` for
/// `cmd`; every pointer inside it must be valid for what the command does
/// with it (read or write) for the whole call.
pub(crate) unsafe fn sys_bpf<T>(cmd: libc::c_long, attr: &mut T) -> io::Result<libc::c_long> {
    // SAFETY: the caller guarantees `attr` is a valid attr of `cmd`; its size
    // is passed, which is all bpf(2) reads or writes of it.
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

const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
const BPF_MAP_TYPE_TASK_STORAGE: u32 = 29;

/// `union bpf_attr` as `BPF_OBJ_GET_INFO_BY_FD` reads it.
#[repr(C)]
#[derive(Debug, Default)]
struct InfoAttr {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

/// The head of `struct bpf_map_info` (type, id, key_size, value_size).
#[repr(C)]
#[derive(Debug, Default)]
struct MapInfoHead {
    map_type: u32,
    id: u32,
    key_size: u32,
    value_size: u32,
}

/// An fd verified to be a task-storage map with 4-byte keys (pidfds) and
/// 4-byte values, so the raw lookups below never read or write past the
/// buffers they pass.
#[derive(Debug, Clone, Copy)]
pub struct TaskStorageMap<'a>(BorrowedFd<'a>);

impl<'a> TaskStorageMap<'a> {
    /// `InvalidInput` unless `fd` is a `BPF_MAP_TYPE_TASK_STORAGE` map with
    /// `key_size == 4` and `value_size == 4`.
    pub fn check(fd: BorrowedFd<'a>) -> io::Result<Self> {
        let mut info = MapInfoHead::default();
        let mut attr = InfoAttr {
            bpf_fd: fd.as_raw_fd() as u32,
            info_len: std::mem::size_of::<MapInfoHead>() as u32,
            info: &mut info as *mut MapInfoHead as u64,
        };
        // SAFETY: `InfoAttr` is the initialised attr of GET_INFO_BY_FD and
        // `info` is a live buffer of `info_len` bytes the kernel fills.
        unsafe { sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr) }?;
        if info.map_type != BPF_MAP_TYPE_TASK_STORAGE || info.key_size != 4 || info.value_size != 4
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "not a 4-byte-key, 4-byte-value task-storage map (type {}, key {}, value {})",
                    info.map_type, info.key_size, info.value_size
                ),
            ));
        }
        Ok(TaskStorageMap(fd))
    }

    /// Set `pid`'s value. The kernel keys task storage by a pidfd; the value
    /// lands on the task the pid names (a process's main thread), so call
    /// this before spawning threads.
    pub fn set(&self, pid: u32, value: u32) -> io::Result<()> {
        let pidfd = pidfd_open(pid)?;
        let key: i32 = pidfd.as_raw_fd();
        let mut attr = ElemAttr {
            map_fd: self.0.as_raw_fd() as u32,
            key: &key as *const i32 as u64,
            value: &value as *const u32 as u64,
            ..ElemAttr::default()
        };
        // SAFETY: ElemAttr is the UPDATE_ELEM attr; key and value are live
        // 4-byte buffers, matching the sizes `check` verified.
        unsafe { sys_bpf(BPF_MAP_UPDATE_ELEM, &mut attr) }.map(|_| ())
    }

    /// `pid`'s value; `None` when it has none.
    pub fn get(&self, pid: u32) -> io::Result<Option<u32>> {
        let pidfd = pidfd_open(pid)?;
        let key: i32 = pidfd.as_raw_fd();
        let mut value = 0u32;
        let mut attr = ElemAttr {
            map_fd: self.0.as_raw_fd() as u32,
            key: &key as *const i32 as u64,
            value: &mut value as *mut u32 as u64,
            ..ElemAttr::default()
        };
        // SAFETY: as in `set`; the kernel writes `value_size` == 4 bytes.
        match unsafe { sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut attr) } {
            Ok(_) => Ok(Some(value)),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// [`TaskStorageMap::check`] then [`TaskStorageMap::set`].
pub fn task_storage_set(map: BorrowedFd<'_>, pid: u32, value: u32) -> io::Result<()> {
    TaskStorageMap::check(map)?.set(pid, value)
}

/// [`TaskStorageMap::check`] then [`TaskStorageMap::get`].
pub fn task_storage_get(map: BorrowedFd<'_>, pid: u32) -> io::Result<Option<u32>> {
    TaskStorageMap::check(map)?.get(pid)
}

const BPF_OBJ_PIN: libc::c_long = 6;
const BPF_LINK_GET_FD_BY_ID: libc::c_long = 30;

/// `union bpf_attr` as `BPF_OBJ_PIN` reads it.
#[repr(C)]
#[derive(Debug, Default)]
struct PinAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
}

/// Pin the BPF object `fd` refers to at `path` on a bpffs (S5 §1.2: the
/// daemon re-pins what it holds when its bpffs is taken away).
pub fn obj_pin(fd: BorrowedFd<'_>, path: &std::path::Path) -> io::Result<()> {
    let c = crate::fileid::cpath(path)?;
    let mut attr = PinAttr {
        pathname: c.as_ptr() as u64,
        bpf_fd: fd.as_raw_fd() as u32,
        file_flags: 0,
    };
    // SAFETY: PinAttr is the OBJ_PIN attr; `pathname` is NUL-terminated and
    // outlives the call.
    unsafe { sys_bpf(BPF_OBJ_PIN, &mut attr) }.map(|_| ())
}

/// A new fd to the BPF link with id `id`.
pub fn link_fd_by_id(id: u32) -> io::Result<OwnedFd> {
    // The id is at offset 0 of the attr (`link_id`), the open flags follow.
    let mut attr: [u32; 3] = [id, 0, 0];
    // SAFETY: a 12-byte, fully initialised prefix of the GET_FD_BY_ID attr.
    let fd = unsafe { sys_bpf(BPF_LINK_GET_FD_BY_ID, &mut attr) }?;
    // SAFETY: the kernel just returned this fd; nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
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
    fn the_pin_attr_matches_the_kernel_layout() {
        assert_eq!(size_of::<PinAttr>(), 16);
        assert_eq!(offset_of!(PinAttr, pathname), 0);
        assert_eq!(offset_of!(PinAttr, bpf_fd), 8);
        assert_eq!(offset_of!(PinAttr, file_flags), 12);
    }

    #[test]
    fn a_pidfd_opens_for_this_process() {
        assert!(pidfd_open(std::process::id()).is_ok());
    }

    #[test]
    fn a_pidfd_for_a_pid_that_cannot_exist_is_an_error() {
        assert!(pidfd_open(u32::MAX >> 1).is_err());
    }

    // The pid-to-pidfd key encoding and the 4-byte value are proven against a
    // real task-storage map by Task 5's VM scenario (restart_trusted): the
    // host sets kernel.unprivileged_bpf_disabled=2, so here bpf() answers
    // EPERM before it looks at the fd.
    #[test]
    fn a_task_storage_update_through_something_that_is_no_map_fails() {
        let f = std::fs::File::open("/dev/null").unwrap();
        for e in [
            task_storage_set(f.as_fd(), std::process::id(), 1).unwrap_err(),
            task_storage_get(f.as_fd(), std::process::id()).unwrap_err(),
            TaskStorageMap::check(f.as_fd()).unwrap_err(),
        ] {
            let errno = e.raw_os_error();
            assert!(
                matches!(errno, Some(libc::EPERM | libc::EINVAL | libc::EBADF))
                    || e.kind() == io::ErrorKind::InvalidInput,
                "unexpected error {e}"
            );
        }
    }
}
