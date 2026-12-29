use std::{env, path::PathBuf, process::Command};
fn main() {
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let bc = out.join("core.bc");
    let here = env::var("CARGO_MANIFEST_DIR").unwrap();
    let status = Command::new("clang")
        .args([
            "-target",
            "bpfel",
            "-O2",
            "-g",
            "-emit-llvm",
            "-Wno-unknown-attributes",
        ])
        // S5 §3.6: the debug info (and the BTF made from it) names the shim
        // by its place in the crate, not on the build host.
        .arg(format!("-ffile-prefix-map={here}=sentinel-ebpf"))
        .args(["-c", "c/core.c", "-o"])
        .arg(&bc)
        .status()
        .expect("clang for the C shim");
    assert!(status.success(), "C shim failed to compile");
    // aya-build already passes `-Clink-arg=--btf`; bpf-linker rejects it twice.
    let flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    if !flags.contains("--btf") {
        println!("cargo:rustc-link-arg=--btf");
    }
    println!("cargo:rustc-link-arg={}", bc.display());
    // A map defined in core.c must stay a global symbol: internalized, its
    // loads are relocated against the `.maps` section symbol, which aya
    // resolves to another map (S5 §1 spike, toolchain finding 2).
    println!("cargo:rustc-link-arg=--export=GUARD_IDS");
    // The kernel functions core.c calls: the linker makes the debug info of
    // every other name a definition's, and their BTF (`.ksyms`), which aya
    // finds them by, is gone.
    println!("cargo:rustc-link-arg=--export=bpf_preempt_disable");
    println!("cargo:rustc-link-arg=--export=bpf_preempt_enable");
    println!("cargo:rerun-if-changed=c/core.c");
    println!("cargo:rerun-if-changed=c/vmlinux_min.h");
    println!("cargo:rerun-if-changed=c/shim_types.h");
}
