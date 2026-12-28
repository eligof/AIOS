//! Turning a `RawEvent` into an owned, fully resolved event (spec §7, §17.7).

use std::collections::HashSet;

use sentinel_common::event::EventKind;
use sentinel_common::facts::{
    Facts, F_DELETED, F_ENV_LD, F_FOREIGN_ROOT, F_MEMFD, F_OUTSIDE_USR, F_STDIO_SOCKET,
    F_USERNS_FS, G_FLAGS,
};
use sentinel_common::wire::{
    EventHeader, ExecCommit, ExecPayload, FileId, KVerdict, RawEvent, ENV_WINDOW,
};
use sentinel_rules::matcher::ResolvedEvent;
use sentinel_sys::names;

use crate::proc::{argv_from_cmdline, ProcSource};
use crate::table::Table;

/// The manifest-managed home targets (Base ISO §4.4), from the rendered home
/// binds file, and the identity each has while its bind is in place (S5
/// §3.3): `managed_home = true` holds for a write the mount with that root
/// refused, whatever path, symlink or namespace led there.
#[derive(Debug, Clone, Default)]
pub struct HomeBinds {
    files: HashSet<String>,
    /// Directory entries without their trailing slash.
    dirs: Vec<String>,
    /// Each target whose bind is in place, by its root's identity.
    ids: std::collections::HashMap<FileId, String>,
}

impl HomeBinds {
    /// Parse the rendered list: one absolute path per line, blank lines and
    /// `#` comments skipped, a trailing `/` marking a directory.
    pub fn parse(text: &str) -> HomeBinds {
        let mut b = HomeBinds::default();
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match line.strip_suffix('/') {
                Some(dir) if !dir.is_empty() => b.dirs.push(dir.to_string()),
                Some(_) => {} // a bare "/" is no bind
                None => {
                    b.files.insert(line.to_string());
                }
            }
        }
        b
    }

    /// Every target, sorted: what the kernel side looks up (S5 §3.3).
    pub fn targets(&self) -> Vec<String> {
        let mut t: Vec<String> = self.files.iter().chain(&self.dirs).cloned().collect();
        t.sort();
        t
    }

    /// The binds in place now, as `(target, identity of its root)`.
    pub fn set_ids(&mut self, found: Vec<(String, FileId)>) {
        self.ids = found.into_iter().map(|(t, id)| (id, t)).collect();
    }

    /// The target whose bind's root has identity `id`.
    pub fn bind_of(&self, id: &FileId) -> Option<&str> {
        self.ids.get(id).map(String::as_str)
    }

    /// How many binds are in place now.
    pub fn in_place(&self) -> usize {
        self.ids.len()
    }
}

/// An event with every string resolved and every fact filled.
#[derive(Debug, Clone)]
pub struct Resolved {
    pub kind: EventKind,
    /// An exec-commit record (S5 §3.2): the user exec rules run on this,
    /// never on an exec's check record.
    pub commit: bool,
    pub facts: Facts,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    /// Root's rights with another real uid.
    pub raised: bool,
    pub cgroup_id: u64,
    pub ts_ns: u64,
    /// The kernel rule-table set the hook judged this by (S5 §1.6):
    /// `matched_rule` is a position in it.
    pub set: u8,
    pub matched_rule: i32,
    pub kverdict: KVerdict,
    pub exe: String,
    pub argv: String,
    pub parent_exe: String,
    /// Ancestor executables, nearest first — what `ancestors` globs match.
    pub ancestors: Vec<String>,
    /// The same chain by pid, for the alert record.
    pub ancestor_pids: Vec<u32>,
    pub unit: String,
    /// `unit` is the system manager's own (`proc::system_unit_from_cgroup`): only then
    /// may `never_act_on` exempt it.
    pub system_unit: bool,
    /// A kernel thread (`Proc::kthread`): never acted on (spec §6). An exec
    /// is never one's: a kernel thread does not exec, and a user-mode
    /// helper that does is a user process.
    pub kthread: bool,
    /// `exe` is a file of the generation's verified `/usr` (spec 2026-12-23
    /// §3.4); `false` when not known.
    pub system: bool,
    /// Which process this is, and which were above it, nearest first
    /// ([`crate::proc::Proc::serial`]); 0 when the table does not know it.
    pub serial: u64,
    pub ancestor_serials: Vec<u64>,
    /// The chain stops before the top ([`Table::is_cut`]): more may be above.
    pub chain_cut: bool,
    pub path: String,
    pub managed_home: bool,
    /// Destination of a connect or listen, as `(address, port)`.
    pub net: Option<(String, u16)>,
    /// The decoded payload, which becomes the alert's `event` object.
    pub detail: serde_json::Value,
}

fn kind_name(k: EventKind) -> &'static str {
    match k {
        EventKind::Exec => "exec",
        EventKind::Fork => "fork",
        EventKind::Exit => "exit",
        EventKind::Connect => "connect",
        EventKind::Listen => "listen",
        EventKind::Open => "open",
        EventKind::WriteRefused => "write_refused",
        EventKind::Memfd => "memfd",
        EventKind::Ptrace => "ptrace",
        EventKind::Module => "module",
        EventKind::Bpf => "bpf",
        EventKind::Signal => "signal",
        EventKind::Dns => "dns",
        EventKind::ExecCommit => "exec",
    }
}

fn device_name(c: u8) -> &'static str {
    match c {
        1 => "camera",
        2 => "mic",
        3 => "input",
        4 => "uinput",
        5 => "hidraw",
        _ => "none",
    }
}

/// A `FileId` in an alert's detail, every field (S5 §3.3).
fn file_id_json(id: &FileId) -> serde_json::Value {
    serde_json::json!({ "kind": id.kind, "dev": id.dev, "id": id.id, "ino": id.ino })
}

/// `addr` as text: dotted quad for family 2, bracketed groups for family 10.
fn render_addr(family: u16, addr: &[u8; 16]) -> String {
    if family == 2 {
        format!("{}.{}.{}.{}", addr[0], addr[1], addr[2], addr[3])
    } else {
        let groups: Vec<String> = (0..8)
            .map(|i| format!("{:x}", u16::from_be_bytes([addr[2 * i], addr[2 * i + 1]])))
            .collect();
        format!("[{}]", groups.join(":"))
    }
}

/// A fixed-size, length-prefixed byte field as a string.
fn field_str(buf: &[u8], len: usize) -> String {
    let n = len.min(buf.len());
    names::text_of(&buf[..n])
}

/// `p` with `.`, `..` and repeated `/` resolved lexically.
fn lexical(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Does the absolute path `p` name the reader's own files -- its fds, its
/// executable? Followed in the daemon, `/dev/fd/N` is the daemon's fd N and
/// `/proc/self/exe` its binary (review F3).
pub(crate) fn reader_relative(p: &str) -> bool {
    let p = lexical(p);
    let under = |dir: &str| p == dir || p.starts_with(&format!("{dir}/"));
    under("/dev/fd")
        || under("/proc/self")
        || under("/proc/thread-self")
        || matches!(p.as_str(), "/dev/stdin" | "/dev/stdout" | "/dev/stderr")
}

/// What a spelling that names the reader's own files means in the process
/// `pid` (thread `tid`): `/dev/fd/N` and `/dev/std*` are its fds,
/// `/proc/self/...` its `/proc/<pid>/...`, `/proc/thread-self/...` its
/// thread's.
fn in_process(p: &str, pid: u32, tid: u32) -> Option<String> {
    let p = lexical(p);
    for (dir, own) in [
        ("/dev/fd", format!("/proc/{pid}/fd")),
        ("/proc/self", format!("/proc/{pid}")),
        ("/proc/thread-self", format!("/proc/{pid}/task/{tid}")),
    ] {
        if p == dir {
            return Some(own);
        }
        if let Some(rest) = p.strip_prefix(&format!("{dir}/")) {
            return Some(format!("{own}/{rest}"));
        }
    }
    let fd = match p.as_str() {
        "/dev/stdin" => 0,
        "/dev/stdout" => 1,
        "/dev/stderr" => 2,
        _ => return None,
    };
    Some(format!("/proc/{pid}/fd/{fd}"))
}

/// The executable a check record (a kernel hit) names, and whether it is
/// resolved -- the file the exec named -- or only the kernel's spelling;
/// `None` when the kernel read no name. As for a commit (review F3), a
/// spelling that names the reader's own files is never followed here: it is
/// read through the process's own `/proc` entries -- its fd, while still
/// open; for a relative one (`./x`), its working directory -- and
/// `/proc/<pid>/exe` vouches once the exec has run: never for a denied exec,
/// unless it re-ran the caller's own image (`/proc/self/exe`). Every
/// candidate is checked against the record's filesystem, the only identity it
/// carries.
///
/// It is never the caller's image that is named for want of better: the
/// alert would blame the shell for what was typed into it.
pub fn check_exe(x: &ExecPayload, h: &EventHeader, src: &dyn ProcSource) -> Option<(String, bool)> {
    let raw = field_str(&x.exe, x.exe_len as usize);
    if raw.is_empty() {
        return None;
    }
    let f = Facts(h.facts);
    if f.has(G_FLAGS, F_MEMFD) || f.has(G_FLAGS, F_DELETED) {
        return Some((raw, true));
    }
    let on_fs = |p: &str| !x.fs.is_set() || src.is_on(p, &x.fs);
    let relative = !raw.starts_with('/');
    if !relative && !reader_relative(&raw) {
        return Some(match src.canonical_path(&raw) {
            Some(p) if on_fs(&p) => (p, true),
            _ => (raw, false),
        });
    }
    let own = if relative {
        Some(format!("/proc/{}/cwd/{raw}", h.pid))
    } else {
        in_process(&raw, h.pid, h.tid)
    };
    if let Some(p) = own.and_then(|own| src.canonical_path(&own)) {
        if on_fs(&p) {
            return Some((p, true));
        }
    }
    let self_exe = matches!(
        lexical(&raw).as_str(),
        "/proc/self/exe" | "/proc/thread-self/exe"
    );
    if h.kverdict != KVerdict::Denied as u8 || self_exe {
        // The name, not the magic link, which is always the image (code
        // scanning alert #87).
        if let Some(p) = src.exe_link(h.pid) {
            if on_fs(&p) {
                return Some((p, true));
            }
        }
    }
    Some((raw, false))
}

/// The executable a commit names, as exec rules match it, and whether it is
/// resolved -- the file the exec ran -- or only the kernel's spelling
/// (review F3: `execveat(AT_EMPTY_PATH)` arrives as `/dev/fd/N`, and
/// followed in the daemon that named the daemon's own fd). `prev` is the
/// image the table holds for the pid: what `/proc/self/exe` re-runs. Every
/// candidate is checked against the image's `FileId`:
/// 1. the path as spelled, followed here, unless it names the reader's own
///    files (a symlink to one fails the check). Of nearly every exec it is the
///    one, and the kernel tells at once;
/// 2. the name of the image the process runs (`ProcSource::exe_link`),
///    when it is that image here: `/proc/<pid>/exe` always is, but the name
///    it shows can be a bind mount's in a mount namespace of the process's
///    own (code scanning alert #87). The process may keep it waiting, or be
///    gone;
/// 3. `prev`;
/// 4. the program of `/usr/bin` with that inode: no process has a say in it.
///
/// When the kernel read no `FileId` nothing can be checked, and the process
/// knows better than the path.
///
/// A memfd or deleted image keeps the kernel's string: there is no path,
/// and the facts say what it is. Otherwise, past all of them, the kernel's
/// string is kept and marked unresolved.
pub fn commit_exe(c: &ExecCommit, src: &dyn ProcSource, prev: Option<&str>) -> (String, bool) {
    let raw = field_str(&c.exe, c.exe_len as usize);
    let f = Facts(c.hdr.facts);
    if f.has(G_FLAGS, F_MEMFD) || f.has(G_FLAGS, F_DELETED) {
        return (raw, true);
    }
    let id = c.exe_id;
    let spelled = || {
        let ours = raw.starts_with('/') && !reader_relative(&raw);
        ours.then(|| src.canonical_path(&raw)).flatten()
    };
    let runs = || src.exe_link(c.hdr.pid);
    let found = if id.is_set() {
        let is_it = |p: &String| src.is_file(p, &id);
        let prev = || prev.filter(|p| p.starts_with('/')).map(str::to_string);
        spelled()
            .filter(is_it)
            .or_else(|| runs().filter(is_it))
            .or_else(|| prev().filter(is_it))
            .or_else(|| src.program_of(&id).filter(is_it))
    } else {
        runs().or_else(spelled)
    };
    match found {
        Some(p) => (p, true),
        None => (raw, false),
    }
}

/// Is the image an exec names a file of the generation's `/usr` (spec
/// 2026-12-23 §3.4)? The kernel compared the image's filesystem with `/usr`'s,
/// and `resolved` says the daemon found the image at `exe`: a path alone is
/// what a look-alike has.
fn is_system(exe: &str, resolved: bool, facts: &Facts) -> bool {
    resolved
        && exe.starts_with("/usr/")
        && ![F_OUTSIDE_USR, F_MEMFD, F_DELETED]
            .iter()
            .any(|f| facts.has(G_FLAGS, *f))
}

/// [`is_system`] for the image a commit names, `exe` as [`commit_exe`] found
/// it. Not without the image's identity: nothing then ties the path to it.
pub fn commit_is_system(c: &ExecCommit, exe: &str, resolved: bool) -> bool {
    c.exe_id.is_set() && is_system(exe, resolved, &Facts(c.hdr.facts))
}

/// Put `by` in an exec's detail (spec 2026-12-23 §3.5): the program that made
/// it, which is the image its process ran before -- after a fork, the
/// parent's.
fn set_by(detail: &mut serde_json::Value, before: Option<(&str, bool)>) {
    if let Some((exe, system)) = before.filter(|(exe, _)| !exe.is_empty()) {
        detail["by"] = exe.into();
        if system {
            detail["by_system"] = true.into();
        }
    }
}

/// A commit's argv, NUL-separated in the record, joined with spaces.
pub fn commit_argv(c: &ExecCommit) -> String {
    argv_from_cmdline(&c.argv[..(c.argv_len as usize).min(c.argv.len())])
}

/// A commit record of `pid` running `exe`, with `env` as its environment
/// window and stdio on a TCP socket when `stdio` -- for the tests.
#[cfg(test)]
pub(crate) fn test_commit(pid: u32, exe: &str, env: &[u8], stdio: bool) -> ExecCommit {
    // SAFETY: ExecCommit is plain data; all-zero is a valid value.
    let mut c: ExecCommit = unsafe { std::mem::zeroed() };
    c.hdr.kind = EventKind::ExecCommit as u8;
    c.hdr.pid = pid;
    c.hdr.ppid = 1;
    c.hdr.uid = 1000;
    c.hdr.matched_rule = -1;
    c.exe[..exe.len()].copy_from_slice(exe.as_bytes());
    c.exe_len = exe.len() as u16;
    c.env[..env.len()].copy_from_slice(env);
    c.env_len = env.len() as u32;
    c.env_total = env.len() as u64;
    if stdio {
        c.stdio_inet = 0b111;
        c.hdr.facts[G_FLAGS] |= F_STDIO_SOCKET;
    }
    c
}

/// A NUL-terminated byte field as a string.
fn cstr(buf: &[u8]) -> String {
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    names::text_of(&buf[..end])
}

impl Resolved {
    /// Resolve one raw event, or `None` if its `kind` byte decodes to no known
    /// [`EventKind`].
    ///
    /// The kernel object is embedded at build time, so the two sides cannot
    /// drift and an unknown kind means a corrupt or forged record. It is
    /// dropped rather than defaulted: calling it an exec would hand the
    /// payload union's bytes to the exec arm and expose it to every
    /// `on = "exec"` rule, including ones whose action is `freeze` or `kill`.
    pub fn from_raw(
        ev: &RawEvent,
        table: &Table,
        src: &dyn ProcSource,
        binds: &HomeBinds,
    ) -> Option<Resolved> {
        let h: &EventHeader = &ev.hdr;
        let kind = EventKind::from_u8(h.kind)?;
        let facts = Facts(h.facts);

        let me = table.get(h.pid);
        let mut exe = me.map(|p| p.exe.clone()).unwrap_or_default();
        let argv = me.map(|p| p.argv.clone()).unwrap_or_default();
        let unit = me.map(|p| p.unit.clone()).unwrap_or_default();
        let system_unit = me.is_some_and(|p| p.system_unit);
        let kthread = me.is_some_and(|p| p.kthread);
        let mut system = me.is_some_and(|p| p.system);
        let chain = table.ancestors(h.pid);
        let parent_exe = chain.first().map(|p| p.exe.clone()).unwrap_or_default();
        let ancestors: Vec<String> = chain.iter().map(|p| p.exe.clone()).collect();
        let ancestor_pids: Vec<u32> = chain.iter().map(|p| p.pid).collect();
        let serial = table.get_any(h.pid).map_or(0, |p| p.serial);

        let mut detail = serde_json::json!({ "on": kind_name(kind) });
        let mut path = String::new();
        let mut bind: Option<String> = None;
        let mut net = None;

        match kind {
            EventKind::Exec => {
                // SAFETY: the kernel wrote the exec variant for this kind.
                let x = unsafe { ev.payload.exec };
                // The executable comes from the kernel's own read of
                // `bprm->filename`, not from `/proc/<pid>/exe`: the hook runs
                // at bprm_check_security, before the new image is installed,
                // so the table's entry for this pid is still the *caller's*
                // image, and resolving from it matched every exec against the
                // forking shell.
                //
                // `bprm->filename` is also the spelling the caller used:
                // `/bin/sh` (a symlink to usr/bin, then to bash on Arch) or
                // `/usr/bin/../bin/bash` would sail past an `exe` glob for
                // `/usr/bin/bash`. So an absolute path is resolved -- in the
                // process's context, never the daemon's (`check_exe`); a
                // memfd or deleted image has no path worth resolving, and
                // what cannot be resolved keeps the raw string, marked.
                let unresolved = match check_exe(&x, h, src) {
                    Some((p, resolved)) => {
                        exe = p;
                        !resolved
                    }
                    None => true,
                };
                system = x.fs.is_set() && is_system(&exe, !unresolved, &facts);
                set_by(&mut detail, me.map(|p| (p.exe.as_str(), p.system)));
                detail["exe_unresolved"] = unresolved.into();
                detail["mnt_id"] = x.mnt_id.into();
                detail["fs"] = format!("{}:{}:{}", x.fs.kind, x.fs.dev, x.fs.id).into();
                detail["memfd"] = facts.has(G_FLAGS, sentinel_common::facts::F_MEMFD).into();
                detail["deleted"] = facts.has(G_FLAGS, sentinel_common::facts::F_DELETED).into();
                detail["outside_usr"] = facts
                    .has(G_FLAGS, sentinel_common::facts::F_OUTSIDE_USR)
                    .into();
                detail["userns_fs"] = facts
                    .has(G_FLAGS, sentinel_common::facts::F_USERNS_FS)
                    .into();
                detail["env_ld"] = facts.has(G_FLAGS, F_ENV_LD).into();
                detail["stdio_socket"] = facts.has(G_FLAGS, F_STDIO_SOCKET).into();
            }
            EventKind::Fork | EventKind::Exit => {
                // SAFETY: the kernel wrote the proc_ variant for these kinds.
                let p = unsafe { ev.payload.proc_ };
                detail["child_pid"] = p.child_pid.into();
                detail["exit_code"] = p.exit_code.into();
            }
            EventKind::Connect | EventKind::Listen => {
                // SAFETY: the kernel wrote the net variant for these kinds.
                let n = unsafe { ev.payload.net };
                let addr = render_addr(n.family, &n.addr);
                detail["family"] = n.family.into();
                detail["addr"] = addr.clone().into();
                detail["port"] = n.port.into();
                detail["proto"] = n.proto.into();
                net = Some((addr, n.port));
            }
            EventKind::Open | EventKind::WriteRefused => {
                // SAFETY: the kernel wrote the open variant for these kinds.
                let o = unsafe { ev.payload.open };
                path = field_str(&o.path, o.path_len as usize);
                detail["path"] = path.clone().into();
                detail["device"] = device_name(o.dev_class).into();
                detail["mode"] = o.mode.into();
                if o.mount_root.is_set() {
                    detail["mount_root"] = file_id_json(&o.mount_root);
                    bind = binds.bind_of(&o.mount_root).map(str::to_string);
                    if let Some(b) = &bind {
                        detail["bind"] = b.clone().into();
                    }
                }
            }
            EventKind::Memfd => {
                // SAFETY: the kernel wrote the memfd variant for this kind.
                let m = unsafe { ev.payload.memfd };
                detail["name"] = cstr(&m.name).into();
                detail["flags"] = m.flags.into();
            }
            EventKind::Ptrace => {
                // SAFETY: the kernel wrote the ptrace variant for this kind.
                let t = unsafe { ev.payload.ptrace };
                detail["target_pid"] = t.target_pid.into();
                detail["target_uid"] = t.target_uid.into();
                detail["mode"] = t.mode.into();
                if let Some(p) = table.get_any(t.target_pid).filter(|p| !p.exe.is_empty()) {
                    detail["target_exe"] = p.exe.clone().into();
                    if p.system {
                        detail["target_system"] = true.into();
                    }
                }
            }
            EventKind::Module => {
                // SAFETY: the kernel wrote the module variant for this kind.
                let m = unsafe { ev.payload.module };
                detail["name"] = cstr(&m.name).into();
                detail["read_id"] = m.read_id.into();
                detail["source"] = match m.source {
                    sentinel_common::wire::MODULE_FROM_FILE => "file",
                    sentinel_common::wire::MODULE_FROM_MEMORY => "memory",
                    sentinel_common::wire::MODULE_REQUEST => "request",
                    _ => "unknown",
                }
                .into();
                detail["outside_usr"] = facts
                    .has(G_FLAGS, sentinel_common::facts::F_OUTSIDE_USR)
                    .into();
                detail["module_request"] = facts
                    .has(G_FLAGS, sentinel_common::facts::F_MODULE_REQUEST)
                    .into();
            }
            EventKind::Bpf => {
                // SAFETY: the kernel wrote the bpf variant for this kind.
                let b = unsafe { ev.payload.bpf };
                detail["cmd"] = b.cmd.into();
                detail["prog_type"] = b.prog_type.into();
                // S5 §1.2: the object a *_GET_FD_BY_ID (13, 14, 30) or a
                // backstop hook asked for.
                if matches!(
                    b.cmd,
                    13 | 14
                        | 30
                        | sentinel_common::wire::BPF_CMD_MAP_FD_HOOK
                        | sentinel_common::wire::BPF_CMD_PROG_FD_HOOK
                ) {
                    detail["id"] = b.id.into();
                }
            }
            EventKind::Signal => {
                // SAFETY: the kernel wrote the signal variant for this kind.
                let s = unsafe { ev.payload.signal };
                detail["target_pid"] = s.target_pid.into();
                detail["sig"] = s.sig.into();
            }
            // A commit is never a RawEvent: it comes off the COMMITS ring as
            // an `ExecCommit`. One claiming the kind here is forged.
            EventKind::ExecCommit => return None,
            // No kernel program emits Dns: the DNS detector synthesizes it in
            // user space from port-53 connects, so the union holds no variant
            // for it and there is nothing here to decode.
            EventKind::Dns => {}
        }

        // S5 §3.3: a refused write is on a home bind when the mount that
        // refused it has a bind's root -- matched by identity, never by the
        // path the writer spelled (a symlink, another namespace).
        let managed_home = kind == EventKind::WriteRefused && bind.is_some();

        Some(Resolved {
            kind,
            commit: false,
            facts,
            pid: h.pid,
            ppid: h.ppid,
            uid: h.uid,
            raised: h.uid != 0 && h.euid == 0,
            cgroup_id: h.cgroup_id,
            ts_ns: h.ts_ns,
            set: h.set,
            matched_rule: h.matched_rule,
            kverdict: match h.kverdict {
                1 => KVerdict::Denied,
                2 => KVerdict::WouldDeny,
                _ => KVerdict::None,
            },
            exe,
            argv,
            parent_exe,
            ancestors,
            ancestor_pids,
            unit,
            system_unit,
            kthread,
            system,
            serial,
            ancestor_serials: chain.iter().map(|p| p.serial).collect(),
            chain_cut: table.is_cut(h.pid, &chain),
            path,
            managed_home,
            net,
            detail,
        })
    }

    /// Resolve an exec-commit record (S5 §3.2). The path and argv come from
    /// the record, read in the kernel as the exec happened; the chain from
    /// the table (`Daemon::on_commit` has already put this exec in it).
    pub fn from_commit(c: &ExecCommit, table: &Table, src: &dyn ProcSource) -> Resolved {
        let before = table.get_any(c.hdr.pid).map(|p| (p.exe.as_str(), p.system));
        let (exe, resolved) = commit_exe(c, src, before.map(|(exe, _)| exe));
        Self::from_commit_with(c, &exe, resolved, before, table)
    }

    /// [`Resolved::from_commit`] with the executable already resolved
    /// ([`commit_exe`]), and `before`: the image the process ran until now and
    /// whether it is the system's. Both from before the table took this exec
    /// in.
    pub fn from_commit_with(
        c: &ExecCommit,
        exe: &str,
        resolved: bool,
        before: Option<(&str, bool)>,
        table: &Table,
    ) -> Resolved {
        let h = &c.hdr;
        let mut facts = Facts(h.facts);
        // A pid whose exit was handled first is a tombstone or gone: its
        // entry is still what the commit names.
        let me = table.get_any(h.pid);
        let exe = if exe.is_empty() {
            me.map(|p| p.exe.clone()).unwrap_or_default()
        } else {
            exe.to_string()
        };
        let argv = commit_argv(c);
        let unit = me.map(|p| p.unit.clone()).unwrap_or_default();
        let system_unit = me.is_some_and(|p| p.system_unit);
        let chain = table.ancestors(h.pid);
        // The window holds every `LD_*` entry the kernel found. One it could
        // not keep may be the preload: that fails closed (code scanning alert
        // #85).
        let env = &c.env[..(c.env_len as usize).min(ENV_WINDOW)];
        let libs = crate::proc::ld_libraries(env);
        let incomplete = c.env_incomplete != 0;
        // Code scanning alert #99: `/usr/...` is the system's `/usr` only to
        // a process that sees the system's file tree. In a mount namespace of
        // its own, or a chroot, a user can put any library at such a name
        // (a bind mount over /usr/lib/x), so every library named counts.
        let foreign = facts.has(G_FLAGS, F_FOREIGN_ROOT);
        if incomplete || (foreign && !libs.is_empty()) || crate::proc::ld_outside_usr(env) {
            facts.set(G_FLAGS, F_ENV_LD);
        }
        let fds: Vec<u32> = (0..3).filter(|i| c.stdio_inet & (1 << i) != 0).collect();
        let mut detail = serde_json::json!({
            "on": "exec",
            "commit": true,
            "argv": argv,
            "exe_id": file_id_json(&c.exe_id),
            "exe_unresolved": !resolved,
            "memfd": facts.has(G_FLAGS, F_MEMFD),
            "deleted": facts.has(G_FLAGS, F_DELETED),
            "outside_usr": facts.has(G_FLAGS, F_OUTSIDE_USR),
            "userns_fs": facts.has(G_FLAGS, F_USERNS_FS),
            "env_ld": facts.has(G_FLAGS, F_ENV_LD),
            "foreign_root": foreign,
            "ld_libraries": libs,
            "env_truncated": incomplete,
            "env_bytes": c.env_total,
            "stdio_socket": facts.has(G_FLAGS, F_STDIO_SOCKET),
            "stdio_inet_fds": fds,
        });
        set_by(&mut detail, before);
        let system = commit_is_system(c, &exe, resolved);
        Resolved {
            kind: EventKind::Exec,
            commit: true,
            facts,
            pid: h.pid,
            ppid: h.ppid,
            uid: h.uid,
            raised: h.uid != 0 && h.euid == 0,
            cgroup_id: h.cgroup_id,
            ts_ns: h.ts_ns,
            set: h.set,
            matched_rule: -1,
            kverdict: KVerdict::None,
            exe,
            argv,
            parent_exe: chain.first().map(|p| p.exe.clone()).unwrap_or_default(),
            ancestors: chain.iter().map(|p| p.exe.clone()).collect(),
            ancestor_pids: chain.iter().map(|p| p.pid).collect(),
            unit,
            system_unit,
            kthread: false,
            system,
            serial: me.map_or(0, |p| p.serial),
            ancestor_serials: chain.iter().map(|p| p.serial).collect(),
            chain_cut: table.is_cut(h.pid, &chain),
            path: String::new(),
            managed_home: false,
            net: None,
            detail,
        }
    }

    /// The borrowed view `sentinel-rules` matches against.
    pub fn as_event(&self) -> ResolvedEvent<'_> {
        ResolvedEvent {
            kind: self.kind,
            facts: self.facts,
            exe: &self.exe,
            argv: &self.argv,
            parent_exe: &self.parent_exe,
            ancestors: &self.ancestors,
            unit: &self.unit,
            path: &self.path,
            managed_home: self.managed_home,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc::{FakeProc, Proc};
    use crate::table::Table;
    use sentinel_common::wire::{EventPayload, ExecPayload, NetPayload, OpenPayload, RawEvent};

    fn hdr(kind: EventKind, pid: u32) -> EventHeader {
        let mut h: EventHeader = unsafe { std::mem::zeroed() };
        h.kind = kind as u8;
        h.pid = pid;
        h.ppid = 100;
        h.uid = 1000;
        h.cgroup_id = 77;
        h.ts_ns = 5_000_000_000;
        h.matched_rule = -1;
        h
    }

    fn exec_payload(mnt_id: u32) -> EventPayload {
        EventPayload {
            exec: ExecPayload {
                exe: [0; 256],
                argv: [0; 256],
                exe_len: 0,
                argv_len: 0,
                mnt_id,
                fs: sentinel_common::wire::FsId::NONE,
            },
        }
    }

    fn open_payload(path_bytes: &[u8], dev_class: u8) -> EventPayload {
        let mut path = [0u8; 256];
        path[..path_bytes.len()].copy_from_slice(path_bytes);
        EventPayload {
            open: OpenPayload {
                path,
                path_len: path_bytes.len() as u16,
                dev_class,
                _pad: 0,
                mode: 0,
                mount_root: FileId::NONE,
            },
        }
    }

    fn fixture() -> (Table, FakeProc) {
        let mut src = FakeProc::default();
        for (pid, ppid, exe) in [
            (1u32, 0u32, "/usr/lib/systemd/systemd"),
            (100, 1, "/usr/bin/sshd"),
            (200, 100, "/usr/bin/bash"),
        ] {
            src.add(Proc {
                pid,
                ppid,
                exe: exe.to_string(),
                argv: format!("{exe} -i"),
                uid: 1000,
                unit: "session-2.scope".to_string(),
                system_unit: true,
                cgroup_id: 77,
                ..Proc::default()
            });
        }
        let mut t = Table::default();
        t.seed(&src);
        (t, src)
    }

    #[test]
    fn exec_fills_exe_and_argv_from_proc_not_the_kernel() {
        let (t, src) = fixture();
        let mut ev = RawEvent {
            hdr: hdr(EventKind::Exec, 200),
            payload: exec_payload(42),
        };
        ev.hdr.facts[G_FLAGS] = F_MEMFD;
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).expect("a known kind");
        assert_eq!(r.exe, "/usr/bin/bash");
        assert_eq!(r.argv, "/usr/bin/bash -i");
        assert_eq!(r.parent_exe, "/usr/bin/sshd");
        assert_eq!(
            r.ancestors,
            vec!["/usr/bin/sshd", "/usr/lib/systemd/systemd"]
        );
        assert_eq!(r.unit, "session-2.scope");
        assert_eq!(r.detail["on"], "exec");
        assert_eq!(r.detail["mnt_id"], 42);
        assert_eq!(r.detail["memfd"], true);
    }

    #[test]
    fn a_kernel_hit_keeps_the_rule_set_and_time_it_was_judged_by() {
        // S5 §1.6: `matched_rule` is a position in the set the hook read, so
        // the set (and the time, which tells two generations in one set
        // apart) travels with it.
        let (t, src) = fixture();
        let mut ev = RawEvent {
            hdr: hdr(EventKind::Exec, 200),
            payload: exec_payload(42),
        };
        ev.hdr.set = 1;
        ev.hdr.matched_rule = 3;
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).expect("a known kind");
        assert_eq!((r.set, r.matched_rule, r.ts_ns), (1, 3, 5_000_000_000));
    }

    /// An exec payload carrying the path the kernel read out of `bprm`.
    fn exec_payload_with_path(path: &[u8]) -> EventPayload {
        let mut exe = [0u8; 256];
        exe[..path.len()].copy_from_slice(path);
        EventPayload {
            exec: ExecPayload {
                exe,
                argv: [0; 256],
                exe_len: path.len() as u16,
                argv_len: 0,
                mnt_id: 0,
                fs: sentinel_common::wire::FsId::NONE,
            },
        }
    }

    #[test]
    fn the_kernels_exec_path_wins_over_the_table() {
        let (t, src) = fixture();
        // The table holds the caller's image, which is what /proc still says
        // at bprm_check_security. The rule has to see the new one.
        let ev = RawEvent {
            hdr: hdr(EventKind::Exec, 200),
            payload: exec_payload_with_path(b"/tmp/marker"),
        };
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).expect("a known kind");
        assert_eq!(r.exe, "/tmp/marker");
        assert_eq!(
            r.as_event().exe,
            "/tmp/marker",
            "the matcher sees the program being executed"
        );
        assert_eq!(
            r.ancestors,
            vec!["/usr/bin/sshd", "/usr/lib/systemd/systemd"],
            "the chain still comes from the table"
        );
    }

    #[test]
    fn an_exec_spelling_resolves_to_the_canonical_path() {
        let (t, mut src) = fixture();
        src.canonical
            .insert("/bin/sh".to_string(), "/usr/bin/bash".to_string());
        src.canonical.insert(
            "/usr/bin/../bin/bash".to_string(),
            "/usr/bin/bash".to_string(),
        );
        for spelling in ["/bin/sh", "/usr/bin/../bin/bash"] {
            let ev = RawEvent {
                hdr: hdr(EventKind::Exec, 200),
                payload: exec_payload_with_path(spelling.as_bytes()),
            };
            let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).expect("a known kind");
            assert_eq!(r.exe, "/usr/bin/bash", "{spelling}");
        }
    }

    #[test]
    fn an_unresolvable_exec_path_keeps_the_raw_spelling() {
        let (t, src) = fixture();
        let ev = RawEvent {
            hdr: hdr(EventKind::Exec, 200),
            payload: exec_payload_with_path(b"/tmp/gone"),
        };
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).expect("a known kind");
        assert_eq!(r.exe, "/tmp/gone");
    }

    #[test]
    fn memfd_and_deleted_execs_are_not_canonicalised() {
        let (t, mut src) = fixture();
        src.canonical
            .insert("/proc/self/fd/3".to_string(), "/usr/bin/bash".to_string());
        for flag in [F_MEMFD, F_DELETED] {
            let mut ev = RawEvent {
                hdr: hdr(EventKind::Exec, 200),
                payload: exec_payload_with_path(b"/proc/self/fd/3"),
            };
            ev.hdr.facts[G_FLAGS] = flag;
            let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).expect("a known kind");
            assert_eq!(r.exe, "/proc/self/fd/3");
        }
    }

    /// `./x` is what a person types: it is named by the caller's working directory, on the
    /// file system the kernel saw the image on, and never after the caller.
    #[test]
    fn a_relative_exec_path_names_the_program_not_its_caller() {
        let (t, mut src) = fixture();
        let fs = FileId::dev(5, 60, 0).fs();
        let named = |src: &FakeProc, v: KVerdict| {
            let ev = check(b"./x", fs, v);
            let r = Resolved::from_raw(&ev, &t, src, &HomeBinds::default()).unwrap();
            (r.exe, r.detail["exe_unresolved"] == false)
        };
        // Nothing left to ask: the spelling is all there is.
        let (denied, ran) = (KVerdict::Denied, KVerdict::WouldDeny);
        assert_eq!(named(&src, denied), ("./x".to_string(), false));
        assert_eq!(named(&src, ran), ("./x".to_string(), false));

        // The image the process runs by now, if the exec happened.
        src.exes.insert(200, "/tmp/h/x".to_string());
        src.files
            .insert("/tmp/h/x".to_string(), FileId::dev(5, 60, 7));
        assert_eq!(named(&src, denied), ("./x".to_string(), false));
        assert_eq!(named(&src, ran), ("/tmp/h/x".to_string(), true));

        // The working directory answers for both.
        src.exes.clear();
        src.canonical
            .insert("/proc/200/cwd/./x".to_string(), "/tmp/h/x".to_string());
        assert_eq!(named(&src, denied), ("/tmp/h/x".to_string(), true));
        assert_eq!(named(&src, ran), ("/tmp/h/x".to_string(), true));

        // The caller has moved on since, to where another x is.
        src.files
            .insert("/tmp/h/x".to_string(), FileId::dev(6, 61, 7));
        assert_eq!(named(&src, denied), ("./x".to_string(), false));
    }

    #[test]
    fn non_exec_kinds_do_not_pay_for_the_proc_fact_reads() {
        let (t, src) = fixture();
        let ev = RawEvent {
            hdr: hdr(EventKind::Connect, 200),
            payload: EventPayload {
                net: NetPayload {
                    family: 2,
                    proto: 6,
                    addr: [10, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    port: 443,
                    _pad: 0,
                },
            },
        };
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).expect("a known kind");
        assert!(
            !r.facts.has(G_FLAGS, F_ENV_LD),
            "env_ld is an exec-only fact"
        );
        assert_eq!(r.net, Some(("10.0.2.2".to_string(), 443)));
        assert_eq!(r.detail["addr"], "10.0.2.2");
        assert_eq!(r.detail["port"], 443);
    }

    #[test]
    fn ipv6_connect_renders_a_bracketed_address() {
        let (t, src) = fixture();
        let mut addr = [0u8; 16];
        addr[0] = 0x20;
        addr[1] = 0x01;
        addr[15] = 1;
        let ev = RawEvent {
            hdr: hdr(EventKind::Connect, 200),
            payload: EventPayload {
                net: NetPayload {
                    family: 10,
                    proto: 6,
                    addr,
                    port: 53,
                    _pad: 0,
                },
            },
        };
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).expect("a known kind");
        assert_eq!(r.net.unwrap().0, "[2001:0:0:0:0:0:0:1]");
    }

    #[test]
    fn open_decodes_the_path_and_the_device_class() {
        let (t, src) = fixture();
        let ev = RawEvent {
            hdr: hdr(EventKind::Open, 200),
            payload: open_payload(b"/dev/video0", 1),
        };
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).expect("a known kind");
        assert_eq!(r.path, "/dev/video0");
        assert_eq!(r.detail["device"], "camera");
    }

    fn refused_by(root: FileId) -> RawEvent {
        let mut p = open_payload(b"", 0);
        // A write to a union field is safe; open_payload built this variant.
        p.open.mount_root = root;
        RawEvent {
            hdr: hdr(EventKind::WriteRefused, 200),
            payload: p,
        }
    }

    #[test]
    fn a_refusal_by_a_home_binds_mount_is_managed_home_and_names_the_bind() {
        let (t, src) = fixture();
        let mut binds = HomeBinds::parse("/home/user/.config/autostart/\n/home/user/.bashrc\n");
        let id = FileId::dev(0, 40, 7);
        binds.set_ids(vec![("/home/user/.bashrc".to_string(), id)]);
        let r = Resolved::from_raw(&refused_by(id), &t, &src, &binds).unwrap();
        assert!(r.managed_home);
        assert_eq!(r.detail["bind"], "/home/user/.bashrc");
        let other =
            Resolved::from_raw(&refused_by(FileId::dev(0, 41, 7)), &t, &src, &binds).unwrap();
        assert!(!other.managed_home, "another read-only mount");
    }

    #[test]
    fn a_path_record_matches_no_bind_by_its_spelling() {
        // The mount-identity record is what says managed_home (S5 §3.3): the
        // path_openat record of the same refusal carries the path only.
        let (t, src) = fixture();
        let binds = HomeBinds::parse("/home/user/.bashrc\n");
        let ev = RawEvent {
            hdr: hdr(EventKind::WriteRefused, 200),
            payload: open_payload(b"/home/user/.bashrc", 0),
        };
        let r = Resolved::from_raw(&ev, &t, &src, &binds).unwrap();
        assert!(!r.managed_home);
        assert_eq!(r.path, "/home/user/.bashrc");
    }

    #[test]
    fn a_refusal_on_a_bind_reaches_persistence_write() {
        let rules_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../manifest/sentinel/rules");
        let rules = sentinel_rules::load_dir(&rules_dir).expect("default pack");
        let (_tables, user) = sentinel_rules::matcher::compile_all(&rules).expect("compiles");
        let rule = user
            .iter()
            .find(|u| rules[u.index as usize].id == "persistence-write")
            .expect("persistence-write is a user rule");
        let (t, src) = fixture();
        let mut binds = HomeBinds::parse("/home/user/.config/autostart/\n");
        let id = FileId::dev(0, 40, 9);
        binds.set_ids(vec![("/home/user/.config/autostart".to_string(), id)]);
        let r = Resolved::from_raw(&refused_by(id), &t, &src, &binds).unwrap();
        assert!(rule.matches(&r.as_event()));
    }

    #[test]
    fn home_binds_list_their_targets_without_comments_or_slashes() {
        let b = HomeBinds::parse(
            "# Written by aios. Do not edit.\n\n  /home/u/.local/bin/  \n/home/u/.bashrc\n   # x\n/\n",
        );
        assert_eq!(b.targets(), vec!["/home/u/.bashrc", "/home/u/.local/bin"]);
    }

    #[test]
    fn as_event_lends_the_matcher_view() {
        let (t, src) = fixture();
        let ev = RawEvent {
            hdr: hdr(EventKind::Exec, 200),
            payload: exec_payload(0),
        };
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).expect("a known kind");
        let view = r.as_event();
        assert_eq!(view.exe, "/usr/bin/bash");
        assert_eq!(view.kind, EventKind::Exec);
        assert_eq!(view.ancestors.len(), 2);
    }

    #[test]
    fn an_unknown_pid_still_resolves_with_header_facts() {
        let (t, src) = fixture();
        let ev = RawEvent {
            hdr: hdr(EventKind::Exec, 9999),
            payload: exec_payload(0),
        };
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).expect("a known kind");
        assert_eq!(r.exe, "");
        assert!(r.ancestors.is_empty());
        assert_eq!(r.pid, 9999);
    }

    #[test]
    fn an_undecodable_kind_is_dropped_rather_than_read_as_an_exec() {
        let (t, src) = fixture();
        let mut ev = RawEvent {
            hdr: hdr(EventKind::Exec, 200),
            payload: exec_payload(0),
        };
        ev.hdr.kind = 200;
        assert!(
            Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).is_none(),
            "an unknown kind must not become an exec: `on = \"exec\"` rules can freeze"
        );
    }

    #[test]
    fn a_dns_kind_carries_no_kernel_payload() {
        let (t, src) = fixture();
        // Nothing in sentinel-ebpf emits Dns; the detector synthesizes it from
        // port-53 connects. Reaching the ring at all, it must decode to no
        // payload rather than to another variant's bytes.
        let ev = RawEvent {
            hdr: hdr(EventKind::Dns, 200),
            payload: exec_payload(42),
        };
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).expect("a known kind");
        assert_eq!(r.detail["on"], "dns");
        assert!(r.detail.get("mnt_id").is_none(), "no payload was decoded");
        assert_eq!(r.path, "");
        assert_eq!(r.net, None);
    }

    #[test]
    fn a_refused_fd_by_id_names_the_object() {
        use sentinel_common::wire::{BpfPayload, BPF_CMD_MAP_FD_HOOK, BPF_CMD_PROG_FD_HOOK};
        let bpf = |cmd: u32, id: u32| RawEvent {
            hdr: hdr(EventKind::Bpf, 200),
            payload: EventPayload {
                bpf: BpfPayload {
                    cmd,
                    prog_type: 0,
                    id,
                    _pad: 0,
                },
            },
        };
        let (t, src) = fixture();
        let b = HomeBinds::default();
        for cmd in [13, 14, 30, BPF_CMD_MAP_FD_HOOK, BPF_CMD_PROG_FD_HOOK] {
            let r = Resolved::from_raw(&bpf(cmd, 42), &t, &src, &b).unwrap();
            assert_eq!(r.detail["id"], 42, "cmd {cmd}");
        }
        let r = Resolved::from_raw(&bpf(5, 0), &t, &src, &b).unwrap();
        assert!(
            r.detail.get("id").is_none(),
            "a program load names no object"
        );
    }

    #[test]
    fn a_raw_event_claiming_to_be_a_commit_is_dropped() {
        let (t, src) = fixture();
        let ev = RawEvent {
            hdr: hdr(EventKind::ExecCommit, 200),
            payload: exec_payload(0),
        };
        assert!(Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).is_none());
    }

    #[test]
    fn a_commit_carries_argv_and_the_environment_facts() {
        let (t, src) = fixture();
        let mut c = test_commit(
            200,
            "/usr/bin/true",
            b"PATH=/usr/bin\0LD_AUDIT=/tmp/a.so\0",
            true,
        );
        let argv = b"/usr/bin/true\0-x\0";
        c.argv[..argv.len()].copy_from_slice(argv);
        c.argv_len = argv.len() as u16;
        let r = Resolved::from_commit(&c, &t, &src);
        assert_eq!(r.kind, EventKind::Exec);
        assert!(r.commit);
        assert_eq!(r.matched_rule, -1);
        assert_eq!(r.exe, "/usr/bin/true");
        assert_eq!(r.argv, "/usr/bin/true -x");
        assert!(
            r.facts.has(G_FLAGS, F_ENV_LD),
            "LD_AUDIT outside /usr counts"
        );
        assert!(r.facts.has(G_FLAGS, F_STDIO_SOCKET));
        assert_eq!(r.detail["commit"], true);
        assert_eq!(r.detail["argv"], "/usr/bin/true -x");
        assert_eq!(r.detail["ld_libraries"], serde_json::json!(["/tmp/a.so"]));
        assert_eq!(r.detail["env_truncated"], false);
        assert_eq!(r.detail["stdio_inet_fds"], serde_json::json!([0, 1, 2]));
    }

    #[test]
    fn a_long_environment_the_kernel_walked_whole_is_judged_by_its_ld_entries() {
        // The window holds only the `LD_*` entries: the rest of a 5000-byte
        // environment is not in it, and nothing is missing.
        let (t, src) = fixture();
        let mut c = test_commit(200, "/usr/bin/true", b"LD_LIBRARY_PATH=/tmp\0", false);
        c.env_total = 5000;
        let r = Resolved::from_commit(&c, &t, &src);
        assert_eq!(r.detail["env_truncated"], false);
        assert_eq!(r.detail["env_bytes"], 5000);
        assert!(
            !r.facts.has(G_FLAGS, F_ENV_LD),
            "LD_LIBRARY_PATH alone loads nothing"
        );
    }

    #[test]
    fn an_environment_the_kernel_could_not_walk_whole_fails_closed() {
        // Code scanning alert #85: an `LD_*` entry the window lacks may be
        // the preload.
        let (t, src) = fixture();
        let mut c = test_commit(200, "/usr/bin/true", b"PATH=/usr/bin\0", false);
        c.env_total = 5000;
        c.env_incomplete = 1;
        let r = Resolved::from_commit(&c, &t, &src);
        assert_eq!(r.detail["env_truncated"], true);
        assert!(r.facts.has(G_FLAGS, F_ENV_LD));
        assert_eq!(r.detail["env_ld"], true);
    }

    /// Code scanning alert #99: a process that sees another file tree than
    /// PID 1's -- its own mount namespace, a chroot -- names no trusted
    /// library by a `/usr/...` path: a bind mount there can put anything at
    /// that name. In the system's tree the same name is quiet.
    #[test]
    fn a_usr_preload_counts_only_in_the_systems_file_tree() {
        let (t, src) = fixture();
        let env = b"LD_PRELOAD=/usr/lib/libgamemodeauto.so.0\0";
        let c = test_commit(200, "/usr/bin/true", env, false);
        let r = Resolved::from_commit(&c, &t, &src);
        assert!(!r.facts.has(G_FLAGS, F_ENV_LD), "the system's /usr");
        assert_eq!(r.detail["foreign_root"], false);

        let mut c = test_commit(200, "/usr/bin/true", env, false);
        c.hdr.facts[G_FLAGS] |= F_FOREIGN_ROOT;
        let r = Resolved::from_commit(&c, &t, &src);
        assert!(r.facts.has(G_FLAGS, F_ENV_LD), "another file tree's /usr");
        assert_eq!(r.detail["foreign_root"], true);
        assert_eq!(r.detail["env_ld"], true);

        // With no library named, a foreign tree alone is nothing.
        let mut c = test_commit(200, "/usr/bin/true", b"LD_LIBRARY_PATH=/usr/lib\0", false);
        c.hdr.facts[G_FLAGS] |= F_FOREIGN_ROOT;
        let r = Resolved::from_commit(&c, &t, &src);
        assert!(!r.facts.has(G_FLAGS, F_ENV_LD));
    }

    /// The file `exe` names on `/usr`'s filesystem in these tests.
    const ON_USR: FileId = FileId::dev(7, 41, 900);

    /// A commit of `exe` whose image has the identity `id`, known here under that name.
    fn commit_of(pid: u32, exe: &str, id: FileId, src: &mut FakeProc) -> ExecCommit {
        src.canonical.insert(exe.to_string(), exe.to_string());
        src.files.insert(exe.to_string(), id);
        let mut c = test_commit(pid, exe, b"", false);
        c.exe_id = id;
        c
    }

    /// Spec 2026-12-23 §3.4: a program is the system's by its file, not by its name.
    #[test]
    fn a_program_is_the_systems_by_its_file_not_its_name() {
        let (t, mut src) = fixture();
        let system = |c: &ExecCommit, src: &FakeProc| Resolved::from_commit(c, &t, src).system;

        let bash = commit_of(200, "/usr/bin/bash", ON_USR, &mut src);
        assert!(system(&bash, &src));

        for flag in [F_OUTSIDE_USR, F_MEMFD, F_DELETED] {
            let mut c = bash;
            c.hdr.facts[G_FLAGS] |= flag;
            assert!(!system(&c, &src), "the kernel says it is not: {flag:#x}");
        }
        // The name is not that file here: a mount namespace of its own shows any name.
        let mut alias = bash;
        alias.exe_id = FileId::dev(8, 42, 901);
        assert!(!system(&alias, &src), "an unresolved name proves nothing");
        // The kernel could not read the file's identity.
        let mut unread = bash;
        unread.exe_id = FileId::NONE;
        assert!(!system(&unread, &src), "nor does an unread file");
        for exe in ["/home/u/usr/bin/bash", "/usrx/bin/bash", "/opt/x/bash"] {
            let c = commit_of(200, exe, ON_USR, &mut src);
            assert!(!system(&c, &src), "{exe} is not under /usr");
        }
    }

    /// Spec 2026-12-23 §3.5: `by` is the program that made the start -- after a fork the
    /// parent's image, which the child still ran.
    #[test]
    fn a_start_names_the_program_that_made_it() {
        let (mut t, mut src) = fixture();
        t.on_commit(200, 100, &src, Some(("/usr/bin/zsh", true)), "", 1);
        t.on_fork_at(200, 300, 2);
        let c = commit_of(300, "/home/u/x", FileId::dev(9, 43, 5), &mut src);
        let r = Resolved::from_commit(&c, &t, &src);
        assert_eq!(r.detail["by"], "/usr/bin/zsh");
        assert_eq!(r.detail["by_system"], true);

        // The same process replaces itself with bash: made by /home/u/x, not the system's.
        t.on_commit(300, 200, &src, Some(("/home/u/x", false)), "", 3);
        let c = commit_of(300, "/usr/bin/bash", ON_USR, &mut src);
        let r = Resolved::from_commit(&c, &t, &src);
        assert_eq!(r.detail["by"], "/home/u/x");
        assert!(r.detail.get("by_system").is_none());

        // A process the table never saw: nobody is named.
        let c = commit_of(999, "/usr/bin/bash", ON_USR, &mut src);
        assert!(Resolved::from_commit(&c, &t, &src)
            .detail
            .get("by")
            .is_none());
    }

    /// The same for a check record, whose process still runs the caller's image.
    #[test]
    fn a_check_record_names_its_caller_and_whose_the_program_is() {
        let (mut t, mut src) = fixture();
        t.on_commit(200, 100, &src, Some(("/usr/bin/zsh", true)), "", 1);
        let fs = ON_USR.fs();
        src.canonical
            .insert("/usr/bin/id".to_string(), "/usr/bin/id".to_string());
        src.files.insert("/usr/bin/id".to_string(), ON_USR);
        let mut ev = check(b"/usr/bin/id", fs, KVerdict::WouldDeny);
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).unwrap();
        assert_eq!((r.exe.as_str(), r.system), ("/usr/bin/id", true));
        assert_eq!(r.detail["by"], "/usr/bin/zsh");
        assert_eq!(r.detail["by_system"], true);
        ev.hdr.facts[G_FLAGS] |= F_OUTSIDE_USR;
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).unwrap();
        assert!(!r.system);
    }

    /// Any other event is about the program its process runs.
    #[test]
    fn an_event_says_whose_program_did_it() {
        let (mut t, src) = fixture();
        let ev = RawEvent {
            hdr: hdr(EventKind::Open, 200),
            payload: open_payload(b"event3", 3),
        };
        let system = |t: &Table| {
            Resolved::from_raw(&ev, t, &src, &HomeBinds::default())
                .unwrap()
                .system
        };
        t.on_commit(200, 100, &src, Some(("/usr/bin/zsh", true)), "", 1);
        assert!(system(&t));
        t.on_commit(200, 100, &src, Some(("/home/u/x", false)), "", 2);
        assert!(!system(&t));
    }

    /// Spec 2026-12-23 §3.5: a debugger's target is named, not only numbered.
    #[test]
    fn a_ptrace_names_its_target() {
        let (mut t, src) = fixture();
        t.on_commit(200, 100, &src, Some(("/usr/bin/zsh", true)), "", 1);
        let attach = |target_pid: u32| {
            let mut payload: EventPayload = unsafe { std::mem::zeroed() };
            payload.ptrace = sentinel_common::wire::PtracePayload {
                target_pid,
                target_uid: 1000,
                mode: 2,
                _pad: 0,
            };
            RawEvent {
                hdr: hdr(EventKind::Ptrace, 100),
                payload,
            }
        };
        let r = Resolved::from_raw(&attach(200), &t, &src, &HomeBinds::default()).unwrap();
        assert_eq!(r.detail["target_pid"], 200);
        assert_eq!(r.detail["target_exe"], "/usr/bin/zsh");
        assert_eq!(r.detail["target_system"], true);
        let r = Resolved::from_raw(&attach(4000), &t, &src, &HomeBinds::default()).unwrap();
        assert!(r.detail.get("target_exe").is_none(), "nobody knows it");
    }

    #[test]
    fn a_commit_path_is_canonicalised_like_a_check_path() {
        let (t, mut src) = fixture();
        src.canonical
            .insert("/bin/sh".to_string(), "/usr/bin/bash".to_string());
        let r = Resolved::from_commit(&test_commit(200, "/bin/sh", b"", false), &t, &src);
        assert_eq!(r.exe, "/usr/bin/bash");
    }

    #[test]
    fn a_memfd_commit_keeps_the_kernels_spelling() {
        let (t, mut src) = fixture();
        src.canonical
            .insert("/dev/fd/7".to_string(), "/memfd:x (deleted)".to_string());
        let mut c = test_commit(200, "/dev/fd/7", b"", false);
        c.hdr.facts[G_FLAGS] |= F_MEMFD;
        let r = Resolved::from_commit(&c, &t, &src);
        assert_eq!(r.exe, "/dev/fd/7");
        assert_eq!(r.detail["memfd"], true);
    }

    /// A name that is no text is no other's: what `/tmp/\xff` looked like led to a harmless
    /// program, and that one was reported.
    #[test]
    fn a_name_that_is_no_text_is_kept_exactly() {
        let (t, mut src) = fixture();
        let odd = names::text_of(b"/tmp/\xff");
        src.canonical
            .insert("/tmp/\u{fffd}".to_string(), "/usr/bin/true".to_string());
        src.canonical.insert(odd.clone(), odd.clone());
        let mut c = test_commit(200, "/tmp/x", b"", false);
        c.exe[5] = 0xff;
        assert_eq!(Resolved::from_commit(&c, &t, &src).exe, odd);

        let mut memfd = sentinel_common::wire::MemfdPayload {
            name: [0; sentinel_common::wire::NAME_LEN],
            flags: 0,
            _pad: 0,
        };
        memfd.name[0] = 0xff;
        let ev = RawEvent {
            hdr: hdr(EventKind::Memfd, 200),
            payload: EventPayload { memfd },
        };
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).unwrap();
        assert_eq!(r.detail["name"], names::text_of(b"\xff"));
    }

    #[test]
    fn a_module_event_says_where_the_module_came_from() {
        let (t, src) = fixture();
        let mut ev = RawEvent {
            hdr: hdr(EventKind::Module, 200),
            payload: EventPayload {
                module: sentinel_common::wire::ModulePayload {
                    name: [0; 64],
                    read_id: 0,
                    source: sentinel_common::wire::MODULE_FROM_MEMORY,
                },
            },
        };
        ev.hdr.facts[G_FLAGS] = sentinel_common::facts::F_OUTSIDE_USR;
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).unwrap();
        assert_eq!(r.detail["source"], "memory");
        assert_eq!(r.detail["outside_usr"], true);
    }

    fn image(ino: u64) -> FileId {
        FileId::dev(0, 30, ino)
    }

    // Review F3: followed in the daemon, /dev/fd/7 is the daemon's own fd 7.
    #[test]
    fn a_fexecve_is_named_by_the_image_the_live_process_runs() {
        let (t, mut src) = fixture();
        let mut c = test_commit(200, "/dev/fd/7", b"", true);
        c.exe_id = image(42);
        src.canonical
            .insert("/dev/fd/7".to_string(), "/run/aios-sentinel".to_string());
        src.exes.insert(200, "/usr/bin/bash".to_string());
        src.files.insert("/usr/bin/bash".to_string(), image(42));
        let r = Resolved::from_commit(&c, &t, &src);
        assert_eq!(r.exe, "/usr/bin/bash");
        assert_eq!(r.detail["exe_unresolved"], false);
    }

    // Code scanning alert #87: in a mount namespace of its own, a bind
    // mount gives /usr/bin/bash any name, and /proc/<pid>/exe shows that
    // one. The magic link is always the image; the name must be, here.
    #[test]
    fn a_name_the_image_does_not_have_here_is_not_vouched_for() {
        let (t, mut src) = fixture();
        let mut c = test_commit(200, "/tmp/x", b"", true);
        c.exe_id = image(42);
        src.exes.insert(200, "/tmp/x".to_string());
        src.files.insert("/proc/200/exe".to_string(), image(42));
        src.files.insert("/tmp/x".to_string(), image(5));
        let r = Resolved::from_commit(&c, &t, &src);
        assert_eq!(r.exe, "/tmp/x");
        assert_eq!(r.detail["exe_unresolved"], true);
        // The name the real source finds by the file's handle, the image's
        // own here, is.
        src.exes.insert(200, "/usr/bin/bash".to_string());
        src.files.insert("/usr/bin/bash".to_string(), image(42));
        let r = Resolved::from_commit(&c, &t, &src);
        assert_eq!(r.exe, "/usr/bin/bash");
        assert_eq!(r.detail["exe_unresolved"], false);
    }

    #[test]
    fn a_path_that_means_the_readers_own_files_is_never_followed_here() {
        let (t, mut src) = fixture();
        for raw in [
            "/dev/fd/7",
            "/proc/self/exe",
            "/proc/thread-self/exe",
            "/proc/./self/exe",
            "//dev/fd/3",
            "/dev/stdin",
        ] {
            // What the daemon would find there -- even its own files, were
            // they the image -- is never looked at.
            src.canonical
                .insert(raw.to_string(), "/usr/lib/aios/sentineld".to_string());
            src.files
                .insert("/usr/lib/aios/sentineld".to_string(), image(42));
            let mut c = test_commit(4242, raw, b"", false);
            c.exe_id = image(42);
            let r = Resolved::from_commit(&c, &t, &src);
            assert_eq!(r.exe, raw, "kept as spelled");
            assert_eq!(r.detail["exe_unresolved"], true, "{raw}");
        }
    }

    #[test]
    fn proc_self_exe_names_the_image_the_process_ran_before() {
        let (t, mut src) = fixture(); // the table: 200 runs /usr/bin/bash
        src.files.insert("/usr/bin/bash".to_string(), image(42));
        let mut c = test_commit(200, "/proc/self/exe", b"", false);
        c.exe_id = image(42);
        let r = Resolved::from_commit(&c, &t, &src);
        assert_eq!(r.exe, "/usr/bin/bash");
        assert_eq!(r.detail["exe_unresolved"], false);
        // Not when that earlier image is another file.
        c.exe_id = image(43);
        let r = Resolved::from_commit(&c, &t, &src);
        assert_eq!(r.exe, "/proc/self/exe");
        assert_eq!(r.detail["exe_unresolved"], true);
    }

    #[test]
    fn a_symlink_into_the_daemons_own_files_fails_the_identity_check() {
        let (t, mut src) = fixture();
        // /tmp/l -> /proc/self/exe: followed here, the daemon's binary.
        src.canonical
            .insert("/tmp/l".to_string(), "/usr/lib/aios/sentineld".to_string());
        src.files
            .insert("/usr/lib/aios/sentineld".to_string(), image(99));
        let mut c = test_commit(4242, "/tmp/l", b"", false);
        c.exe_id = image(42);
        let r = Resolved::from_commit(&c, &t, &src);
        assert_eq!(r.exe, "/tmp/l");
        assert_eq!(r.detail["exe_unresolved"], true);
    }

    #[test]
    fn a_process_that_ran_on_is_named_by_its_path_not_its_new_image() {
        let (t, mut src) = fixture();
        // 200 has exec'd again since: /proc/200/exe is another file.
        src.exes.insert(200, "/usr/bin/python3".to_string());
        src.files.insert("/usr/bin/python3".to_string(), image(7));
        src.canonical
            .insert("/bin/sh".to_string(), "/usr/bin/bash".to_string());
        src.files.insert("/usr/bin/bash".to_string(), image(42));
        let mut c = test_commit(200, "/bin/sh", b"", false);
        c.exe_id = image(42);
        let r = Resolved::from_commit(&c, &t, &src);
        assert_eq!(r.exe, "/usr/bin/bash");
        assert_eq!(r.detail["exe_unresolved"], false);
    }

    /// A program that keeps the daemon waiting, or that has ended by now, cannot hide which of
    /// the system's it is: `cd /usr/bin; ./bash` is no way around a rule on /usr/bin/bash.
    #[test]
    fn a_program_of_the_system_is_known_without_its_process() {
        let (t, mut src) = fixture();
        src.programs.insert(42, "/usr/bin/python3".to_string());
        src.files.insert("/usr/bin/python3".to_string(), image(42));
        for raw in ["./python3", "/dev/fd/7", "/tmp/a-bind-mount-of-its-own"] {
            let mut c = test_commit(200, raw, b"", true);
            c.exe_id = image(42);
            let r = Resolved::from_commit(&c, &t, &src);
            assert_eq!(r.exe, "/usr/bin/python3", "{raw}");
            assert_eq!(r.detail["exe_unresolved"], false, "{raw}");
            assert!(r.system, "{raw}");
            // Every file system has a file with that inode.
            c.exe_id = FileId::dev(0, 31, 42);
            let r = Resolved::from_commit(&c, &t, &src);
            assert_eq!(r.exe, raw);
            assert_eq!(r.detail["exe_unresolved"], true, "{raw}");
            assert!(!r.system, "{raw}");
        }
        // Of two names of one file, the process knows which it is.
        src.exes.insert(200, "/usr/bin/python3.14".to_string());
        src.files
            .insert("/usr/bin/python3.14".to_string(), image(42));
        let mut c = test_commit(200, "./python3.14", b"", true);
        c.exe_id = image(42);
        let r = Resolved::from_commit(&c, &t, &src);
        assert_eq!(r.exe, "/usr/bin/python3.14");
    }

    /// To ask a process what it runs can take long, and nearly every program is started by a
    /// path that says it. Without the image's identity the path proves nothing.
    #[test]
    fn a_process_is_asked_only_when_its_path_is_not_enough() {
        struct Asked(FakeProc, std::sync::atomic::AtomicBool);
        impl ProcSource for Asked {
            fn read(&self, pid: u32) -> Option<crate::proc::Proc> {
                self.0.read(pid)
            }
            fn pids(&self) -> Vec<u32> {
                self.0.pids()
            }
            fn canonical_path(&self, path: &str) -> Option<String> {
                self.0.canonical_path(path)
            }
            fn is_file(&self, path: &str, id: &FileId) -> bool {
                self.0.is_file(path, id)
            }
            fn exe_link(&self, pid: u32) -> Option<String> {
                self.1.store(true, std::sync::atomic::Ordering::Relaxed);
                self.0.exe_link(pid)
            }
        }
        let (_, mut src) = fixture();
        src.canonical
            .insert("/bin/sh".to_string(), "/usr/bin/bash".to_string());
        src.files.insert("/usr/bin/bash".to_string(), image(42));
        src.exes.insert(200, "/usr/bin/dash".to_string());
        src.files.insert("/usr/bin/dash".to_string(), image(43));
        let src = Asked(src, false.into());
        for (id, exe, asked) in [
            (image(42), "/usr/bin/bash", false),
            (image(43), "/usr/bin/dash", true),
            (FileId::NONE, "/usr/bin/dash", true),
        ] {
            let mut c = test_commit(200, "/bin/sh", b"", false);
            c.exe_id = id;
            assert_eq!(commit_exe(&c, &src, None), (exe.to_string(), true));
            assert_eq!(
                src.1.swap(false, std::sync::atomic::Ordering::Relaxed),
                asked
            );
        }
    }

    /// A check record of pid 200 (thread 201) spelling `path`, on `fs`.
    fn check(path: &[u8], fs: sentinel_common::wire::FsId, v: KVerdict) -> RawEvent {
        let mut h = hdr(EventKind::Exec, 200);
        h.tid = 201;
        h.matched_rule = 0;
        h.kverdict = v as u8;
        let mut payload = exec_payload_with_path(path);
        payload.exec.fs = fs; // a write to a union field is safe
        RawEvent { hdr: h, payload }
    }

    // The final §3 cleanup: review F3 for the check record. Followed in the
    // daemon, /dev/fd/7 is the daemon's own fd 7.
    #[test]
    fn a_kernel_hit_spelled_by_fd_is_read_through_the_processs_own_fd() {
        let (t, mut src) = fixture();
        let shm = FileId::dev(0, 26, 9);
        src.canonical
            .insert("/dev/fd/7".to_string(), "/run/aios-sentinel".to_string());
        src.canonical
            .insert("/proc/200/fd/7".to_string(), "/dev/shm/x".to_string());
        src.files.insert("/dev/shm/x".to_string(), shm);
        let ev = check(b"/dev/fd/7", shm.fs(), KVerdict::Denied);
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).unwrap();
        assert_eq!(r.exe, "/dev/shm/x");
        assert_eq!(r.detail["exe_unresolved"], false);
    }

    #[test]
    fn a_denied_exec_is_never_named_after_the_callers_image() {
        let (t, mut src) = fixture();
        let shm = FileId::dev(0, 26, 9);
        // The fd is closed by now; the caller runs on, on the same fs.
        src.canonical
            .insert("/dev/fd/7".to_string(), "/run/aios-sentinel".to_string());
        src.exes.insert(200, "/dev/shm/caller".to_string());
        src.files
            .insert("/dev/shm/caller".to_string(), FileId::dev(0, 26, 10));
        let ev = check(b"/dev/fd/7", shm.fs(), KVerdict::Denied);
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).unwrap();
        assert_eq!(r.exe, "/dev/fd/7", "kept as spelled");
        assert_eq!(r.detail["exe_unresolved"], true);
        // An alert-only hit has run by now: /proc/200/exe is its image.
        let ev = check(b"/dev/fd/7", shm.fs(), KVerdict::None);
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).unwrap();
        assert_eq!(r.exe, "/dev/shm/caller");
        assert_eq!(r.detail["exe_unresolved"], false);
    }

    #[test]
    fn a_denied_exec_of_proc_self_exe_is_the_callers_own_image() {
        let (t, mut src) = fixture();
        let bash = FileId::dev(0, 30, 42);
        src.canonical.insert(
            "/proc/self/exe".to_string(),
            "/usr/lib/aios/sentineld".to_string(),
        );
        src.canonical
            .insert("/proc/200/exe".to_string(), "/usr/bin/bash".to_string());
        src.files.insert("/usr/bin/bash".to_string(), bash);
        let ev = check(b"/proc/self/exe", bash.fs(), KVerdict::Denied);
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).unwrap();
        assert_eq!(r.exe, "/usr/bin/bash");
        assert_eq!(r.detail["exe_unresolved"], false);
    }

    #[test]
    fn a_kernel_hit_followed_off_its_filesystem_keeps_its_spelling() {
        let (t, mut src) = fixture();
        // /tmp/l -> /proc/self/exe: followed here, the daemon's binary, on
        // another filesystem than the exec's.
        src.canonical
            .insert("/tmp/l".to_string(), "/usr/lib/aios/sentineld".to_string());
        src.files.insert(
            "/usr/lib/aios/sentineld".to_string(),
            FileId::dev(0, 40, 99),
        );
        let ev = check(b"/tmp/l", FileId::dev(0, 51, 1).fs(), KVerdict::Denied);
        let r = Resolved::from_raw(&ev, &t, &src, &HomeBinds::default()).unwrap();
        assert_eq!(r.exe, "/tmp/l");
        assert_eq!(r.detail["exe_unresolved"], true);
    }
}
