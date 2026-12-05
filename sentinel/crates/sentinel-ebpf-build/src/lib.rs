//! The one build script of every crate that embeds the Sentinel eBPF object
//! (`sentineld`, `ebpf-loadtest`; S5 §3.6). aya-build runs the inner
//! `cargo build` of `sentinel-ebpf`; this crate pins its toolchain, keeps it
//! offline, and tells cargo when to run it again.
//!
//! Build paths: aya-build sets `CARGO_ENCODED_RUSTFLAGS` for the inner build,
//! which overrides `RUSTFLAGS`, so `--remap-path-prefix` cannot be passed
//! that way. `sentinel-ebpf`'s release profile sets `trim-paths` instead
//! (stable since cargo 1.101, which the pinned nightly is), and its build
//! script compiles the C shim with `-ffile-prefix-map`.

use std::path::{Path, PathBuf};

/// The toolchain of the eBPF object: the channel of
/// `sentinel/{,crates/sentinel-ebpf/}rust-toolchain.toml`. aya-build's
/// default (`nightly`) is passed to `rustup run`, which does not install, so
/// a runner that has only the pinned toolchain could not build.
pub const TOOLCHAIN: &str = "nightly-2026-11-03";

/// `sentinel/crates/sentinel-ebpf`, this crate's sibling.
fn ebpf_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../sentinel-ebpf")
}

/// Build the eBPF object into the calling crate's `OUT_DIR`, as
/// `sentinel-ebpf`, for `aya::include_bytes_aligned!`.
pub fn build() -> anyhow::Result<()> {
    let root = ebpf_root().canonicalize()?;
    // Rebuild whenever a kernel or shared-contract source changes, not only
    // the calling build script: sentinel-ebpf is outside the host workspace.
    for rel in [
        "src",
        "c",
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
        ".cargo/config.toml",
        "../sentinel-common/src",
    ] {
        println!("cargo:rerun-if-changed={}", root.join(rel).display());
    }
    // aya-build runs `cargo build --package` in the current directory, which
    // must be inside the separate sentinel-ebpf workspace -- where its
    // .cargo/config.toml (target, build-std) is read too.
    std::env::set_current_dir(&root)?;
    // The inner build never reaches the network (S5 §3.6): its crates are
    // fetched beforehand, from sentinel-ebpf/, by `make tools` and by
    // PKGBUILD prepare(). aya-build's cargo inherits this environment.
    std::env::set_var("CARGO_NET_OFFLINE", "true");
    let root = root
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("{} is not UTF-8", root.display()))?;
    aya_build::build_ebpf(
        [aya_build::Package {
            name: "sentinel-ebpf",
            root_dir: root,
            ..Default::default()
        }],
        aya_build::Toolchain::Custom(TOOLCHAIN),
    )
}
