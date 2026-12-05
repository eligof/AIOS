//! The eBPF object this crate embeds, built by the shared helper (S5 §3.6).
fn main() -> anyhow::Result<()> {
    sentinel_ebpf_build::build()
}
