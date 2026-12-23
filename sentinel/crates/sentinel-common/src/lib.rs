//! Types shared by the Sentinel kernel programs and `sentineld`.
//!
//! `no_std` so the eBPF crate (S2) can depend on it. Pure data and the rule
//! evaluator; no allocation, no I/O, no clock.
#![no_std]

pub mod event;
pub mod facts;
pub mod rule;
pub mod stand_in;
pub mod wire;

pub use event::{Action, EventKind, Mode, Severity};
pub use facts::*;
pub use rule::{
    cidr_slot, eval, fs_key, port_slot, rule_slot, uid_slot, KRule, MAX_CIDRS, MAX_MOUNTS,
    MAX_PORT_SETS, MAX_RULES, MAX_UID_LITERALS, NSETS,
};
pub use wire::{
    CidrEntry, EventHeader, EventPayload, ExecCommit, FileId, FsId, FsKey, GuardReason, KConfig,
    KVerdict, PortRange, RawEvent, ARGV_LEN, CFG_ENFORCE, CFG_SELFGUARD, ENV_WINDOW, EXE_LEN,
    MARK_DAEMON, MARK_LOADER, MARK_SHUTDOWN, NAME_LEN, PATH_LEN,
};
