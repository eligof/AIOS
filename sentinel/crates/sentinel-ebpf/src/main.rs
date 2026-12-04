#![no_std]
#![no_main]
// bpf-linker first tries rustc's own LLVM through the toolchain's
// `libLLVM-*.so`, which rustup ships as a linker script, and says so on
// stderr before it falls back to its own: a message on every build, never
// a fault. Linker errors still fail the build.
#![allow(linker_messages)]

use aya_ebpf::{macros::tracepoint, programs::TracePointContext};

mod emit;
mod engine;
mod facts_kern;
mod guard;
mod maps;
mod observe;
mod shim;
mod storage;

#[tracepoint]
pub fn probe(_ctx: TracePointContext) -> u32 {
    let v = engine::lockdown_active() as u64;
    // slot 7 = reserved, test output (kept: heartbeat-selftest reads it)
    if let Some(p) = maps::LOCKDOWN_COUNTS.get_ptr_mut(7) {
        unsafe {
            *p = v;
        }
    }
    0
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! { loop {} }
