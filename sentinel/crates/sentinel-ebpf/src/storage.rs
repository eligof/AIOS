//! A BTF task-storage map definition (S5 §1.1). aya-ebpf 0.3 has inode and
//! cgroup storage but no task storage; this mirrors the layout its
//! `btf_map_def!` produces, which is what aya's loader reads out of `.maps`.

use aya_ebpf::bindings::{
    bpf_map_type::BPF_MAP_TYPE_TASK_STORAGE, task_struct, BPF_F_NO_PREALLOC,
    BPF_LOCAL_STORAGE_GET_F_CREATE,
};
use aya_ebpf::helpers::generated::bpf_task_storage_get;
use core::ffi::c_void;
use core::ptr;

/// `BPF_MAP_TYPE_TASK_STORAGE` with value `T`, keyed by task. The kernel
/// requires `BPF_F_NO_PREALLOC`, `max_entries == 0`, an `int` key and BTF.
#[repr(C)]
pub struct TaskStorage<T> {
    r#type: *const [i32; BPF_MAP_TYPE_TASK_STORAGE as usize],
    key: *const i32,
    value: *const T,
    max_entries: *const [i32; 0],
    map_flags: *const [i32; BPF_F_NO_PREALLOC as usize],
}

// SAFETY: the fields are placeholders the loader patches; nothing reads them.
unsafe impl<T> Sync for TaskStorage<T> {}

impl<T> TaskStorage<T> {
    pub const fn new() -> Self {
        Self {
            r#type: ptr::null(),
            key: ptr::null(),
            value: ptr::null(),
            max_entries: ptr::null(),
            map_flags: ptr::null(),
        }
    }

    #[inline(always)]
    fn as_ptr(&self) -> *mut c_void {
        ptr::from_ref(self).cast_mut().cast()
    }

    /// The value stored for `task`, or null when it has none.
    #[inline(always)]
    pub fn get(&self, task: *mut task_struct) -> *mut T {
        unsafe { bpf_task_storage_get(self.as_ptr(), task, ptr::null_mut(), 0) }.cast()
    }

    /// The value stored for `task`, created from `init` when it has none;
    /// null when the kernel could not allocate it.
    #[inline(always)]
    pub fn get_or_insert(&self, task: *mut task_struct, init: &mut T) -> *mut T {
        unsafe {
            bpf_task_storage_get(
                self.as_ptr(),
                task,
                ptr::from_mut(init).cast(),
                BPF_LOCAL_STORAGE_GET_F_CREATE as u64,
            )
        }
        .cast()
    }
}
