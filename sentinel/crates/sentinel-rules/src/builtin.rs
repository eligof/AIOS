//! The alerts Sentinel raises on its own, which no rule of the pack describes
//! (core spec §5.4, §6, §8, §12). The daemon raises them by these names and
//! `sentinel explain` has a guide for each (spec 2026-12-23 §4.6): one list,
//! matched exhaustively, so an alert without a guide does not compile.

macro_rules! builtins {
    ($($(#[$doc:meta])* $name:ident = $id:literal,)*) => {
        /// An alert of the daemon's own.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Builtin {
            $($(#[$doc])* $name,)*
        }

        impl Builtin {
            pub const ALL: &'static [Builtin] = &[$(Builtin::$name,)*];

            /// What an alert's `rule` says.
            pub const fn id(self) -> &'static str {
                match self {
                    $(Builtin::$name => $id,)*
                }
            }
        }
    };
}

builtins! {
    /// A process connects to one destination at a regular interval.
    Beacon = "beacon",
    /// Lookups under one domain look like data.
    DnsTunnel = "dns-tunnel",
    /// Something Sentinel guards was attacked.
    SelfGuard = "self-guard",
    /// A BPF feature probe was refused.
    BpfProbeRefused = "bpf-probe-refused",
    /// The bpffs that holds Sentinel's pins was taken.
    BpffsTamper = "bpffs-tamper",
    /// A file of the alert log could not be read and was put aside.
    StoreDamaged = "store-damaged",
    /// The path of the alert store leads elsewhere.
    StoreMoved = "store-moved",
    /// A map made to look like one of Sentinel's.
    GuardDecoy = "guard-decoy",
    /// The daemon runs with a guard switched off.
    UnguardedStart = "unguarded-start",
    /// Not all of its kernel programs attached.
    Degraded = "degraded",
    /// The daemon before this one died.
    UncleanRestart = "unclean-restart",
    /// The lockdown held while no daemon ran.
    LockdownGap = "lockdown-gap",
    /// A restart was told other settings than the boot's first start.
    RestartConfigIgnored = "restart-config-ignored",
    /// A restart found no snapshot of the first start.
    RestartSnapshotMissing = "restart-snapshot-missing",
    /// The rules or the settings changed.
    ConfigChanged = "config-changed",
    /// A stricter setting could not be put in force.
    LiveConfigFailed = "live-config-failed",
    /// A kernel hit whose rules are no longer known.
    PreviousGeneration = "previous-generation",
    /// The kernel had no room for records.
    SensorOverflow = "sensor-overflow",
    /// Programs do not let themselves be looked at.
    KeptWaiting = "kept-waiting",
    /// A kind of alert has used up its room in the log.
    AlertFlood = "alert-flood",
    /// Too many automatic actions.
    StormBrake = "storm-brake",
    /// A quarantine's deadline passed.
    QuarantineExpired = "quarantine-expired",
    /// A quarantine without a record was found.
    QuarantineOrphan = "quarantine-orphan",
    /// A released process was gone, and its pid perhaps another's.
    QuarantineReleaseRace = "quarantine-release-race",
    /// The alert store works again.
    StoreRecovered = "store-recovered",
    /// The alert store's file has a second name.
    AlertStoreLinks = "alert-store-links",
    /// `/usr`'s identity cannot be trusted.
    UsrIdentity = "usr-identity",
    /// An `exe_on` path is no file system's root.
    ExeOnNotRoot = "exe-on-not-root",
    /// An `exe_on` path is no longer one.
    ExeOnRootGone = "exe-on-root-gone",
}

impl Builtin {
    pub fn from_id(id: &str) -> Option<Builtin> {
        Builtin::ALL.iter().copied().find(|b| b.id() == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_id_is_its_own_and_reads_back() {
        let ids: std::collections::HashSet<_> = Builtin::ALL.iter().map(|b| b.id()).collect();
        assert_eq!(ids.len(), Builtin::ALL.len());
        for b in Builtin::ALL {
            assert_eq!(Builtin::from_id(b.id()), Some(*b));
        }
        assert_eq!(Builtin::from_id("reverse-shell"), None);
    }
}
