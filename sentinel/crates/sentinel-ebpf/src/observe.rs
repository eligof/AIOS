use crate::{emit, facts_kern, shim};
use aya_ebpf::{
    cty::c_int,
    helpers::{bpf_probe_read_kernel_str_bytes, bpf_probe_read_user_str_bytes},
    macros::{btf_tracepoint, fentry, fexit, lsm, tracepoint},
    programs::{
        BtfTracePointContext, FEntryContext, FExitContext, LsmContext, TracePointContext,
    },
};
use aya_ebpf::bindings::task_struct;
use core::ffi::c_void;
use sentinel_common::event::EventKind;
use sentinel_common::facts::*;
use sentinel_common::wire::{
    FileId, FsId, GuardReason, KVerdict, RawEvent, GM_GUARD, MODULE_FROM_FILE, MODULE_FROM_MEMORY,
    MODULE_REQUEST,
};

#[lsm(hook = "bprm_check_security")]
pub fn exec(ctx: LsmContext) -> i32 {
    match unsafe { try_exec(&ctx) } {
        Ok(v) => v,
        Err(v) => v,
    }
}

unsafe fn try_exec(ctx: &LsmContext) -> Result<i32, i32> {
    // Read the full 64-bit slot: the verifier tracks the chained verdict as a
    // signed range, and a 32-bit read would zero-extend and lose the sign.
    let ret: i64 = ctx.arg(1);
    if ret != 0 {
        return Err(ret as c_int);
    }
    let bprm: *const c_void = ctx.arg(0);
    // S5 §2.5: decide before the ring -- the lockdown, then the rules over
    // facts on the stack. The reservations below only record: a full ring
    // loses the record, never the verdict.
    let info = shim::exec_info(bprm);
    let (fs, mnt_id) = match &info {
        Some(i) => (i.fs, i.mnt_id),
        None => (FsId::NONE, 0),
    };
    // S5 §2.1: PID 1 running systemd-shutdown is exempt -- the exitrd's
    // shutdown must run however long ago the daemon stopped. PID 1 as the
    // manager is not, nor anything else running that file.
    if info.is_some()
        && crate::engine::lockdown_active()
        && !crate::engine::on_usr(&fs, mnt_id)
        && !crate::guard::pid1_shutting_down()
    {
        crate::engine::count_lockdown(1);
        if let Some(mut e) = emit::reserve() {
            let p = e.as_mut_ptr();
            match facts_kern::fill_header(p, EventKind::Exec as u8) {
                Some(core) => {
                    facts_kern::set_uid_facts(p, core.uid);
                    exec_payload(p, bprm, mnt_id, fs);
                    (*p).hdr.kverdict = KVerdict::Denied as u8;
                    e.submit(0);
                }
                None => e.discard(0),
            }
        }
        return Err(-1);
    }
    let mut j = facts_kern::judge();
    // The image's facts, shared with its exec-commit record (S5 §3.2):
    // env_ld and stdio_socket are the commit's alone.
    if let Some(i) = &info {
        facts_kern::exec_file_facts(&mut j.facts, j.set, i);
    }
    let v = crate::engine::evaluate(EventKind::Exec as u8, &j.facts, j.set);
    let deny = crate::engine::deny_of(&v);
    // S5 §3.2: the exec-commit record reports every exec that happens; the
    // check records only what a kernel rule matched (deny, would-deny or
    // alert), as every hook that can deny does (§2.5).
    if deny.is_some() || v.matched >= 0 {
        if let Some(mut e) = emit::reserve() {
            let p = e.as_mut_ptr();
            if facts_kern::fill_header_judged(p, EventKind::Exec as u8, &j) {
                exec_payload(p, bprm, mnt_id, fs);
                crate::engine::record_verdict(p, &v, deny.is_some());
                e.submit(0);
            } else {
                e.discard(0);
            }
        }
    }
    match deny {
        Some(err) => Err(err),
        None => Ok(0),
    }
}

/// A check record's payload: the path execve was given -- from bprm, since
/// this hook runs before the new image is installed and a /proc read would
/// name the caller's -- its mount and its filesystem (S5 §3.1). argv is the
/// commit's (S5 §3.2).
unsafe fn exec_payload(p: *mut RawEvent, bprm: *const c_void, mnt_id: u32, fs: FsId) {
    (*p).payload.exec.exe_len = shim::exec_path(
        bprm,
        (*p).payload.exec.exe.as_mut_ptr(),
        sentinel_common::wire::EXE_LEN as i32,
    );
    (*p).payload.exec.argv_len = 0;
    (*p).payload.exec.mnt_id = mnt_id;
    (*p).payload.exec.fs = fs;
}

/// sched_process_exec(p, old_pid, bprm) (S5 §3.2): the exec-commit event,
/// the one complete record of an exec that happened -- past the point of no
/// return, after create_elf_tables, in the new image's context. An exec that
/// failed never gets here; a script gets here once. Observe only. Its own
/// program and stack: the 4736-byte record lives in the ring.
#[btf_tracepoint(function = "sched_process_exec")]
pub fn process_exec(ctx: BtfTracePointContext) -> i32 {
    unsafe { try_process_exec(ctx.arg(0), ctx.arg(2)) };
    0
}

/// [`process_exec`] once more, for when the kernel skips that one
/// ([`first_to_tell`]).
#[btf_tracepoint(function = "sched_process_exec")]
pub fn process_exec_2(ctx: BtfTracePointContext) -> i32 {
    unsafe { try_process_exec(ctx.arg(0), ctx.arg(2)) };
    0
}

/// Whether nobody made a record yet of what happens to `task` now, for one of
/// the two programs that every such event has. The kernel runs one after the
/// other, in the order they were attached. It can skip the first (`shim_stay`
/// in core.c), and the second then makes the record. That one is done at once
/// otherwise, and hardly ever skipped as well. An event is lost only if the
/// second was skipped, so that is what counts as lost (`skipped` in the
/// daemon's loader). When in doubt there are two records.
#[inline(always)]
unsafe fn first_to_tell(slot: u32, task: *const c_void) -> bool {
    let Some((pid, moment)) = shim::task_moment(task, slot == 2) else {
        return true;
    };
    let ids = crate::maps::TOLD_IDS;
    let Some(told) = crate::maps::TOLD.get_ptr_mut(slot * ids + (pid & (ids - 1))) else {
        return true;
    };
    if *told == moment {
        return false;
    }
    *told = moment;
    true
}

/// Copy `[start, end)` of user memory into `dst`: at most `cap` bytes (a
/// power of two) and never past `end` (S5 §3.2: a fixed read of a short
/// environment runs past the stack top, fails, and zeroes the buffer). The
/// bytes copied; 0 when the range is empty or unreadable. The mask keeps the
/// size provably in 1..=cap for the verifier.
#[inline(always)]
unsafe fn read_user_window(dst: *mut u8, cap: u64, start: u64, end: u64) -> u64 {
    if end <= start {
        return 0;
    }
    let n = if end - start > cap { cap } else { end - start };
    let size = ((n - 1) & (cap - 1)) + 1;
    if aya_ebpf::helpers::generated::bpf_probe_read_user(
        dst as *mut c_void,
        size as u32,
        start as *const c_void,
    ) == 0
    {
        size
    } else {
        0
    }
}

/// The exec-commit record of the current task, which `bprm` just became.
unsafe fn try_process_exec(task: *const c_void, bprm: *const c_void) {
    if first_to_tell(2, task) {
        shim::undisturbed(|| exec_record(task, bprm));
    }
}

#[inline(always)]
unsafe fn exec_record(task: *const c_void, bprm: *const c_void) {
    let Some(mut e) = emit::reserve_commit() else {
        return;
    };
    let c = e.as_mut_ptr();
    let h = core::ptr::addr_of_mut!((*c).hdr);
    let Some(core) = facts_kern::fill_hdr(h, EventKind::ExecCommit as u8) else {
        e.discard(0);
        return;
    };
    // The header's facts, in place: `Facts` wraps the group array
    // (`facts_kern::set_uid_facts` asserts the layout).
    let f = &mut *(core::ptr::addr_of_mut!((*h).facts) as *mut Facts);
    let set = (*h).set as u32;
    facts_kern::uid_facts(f, set, core.uid);
    (*c).exe_len = shim::exec_path(
        bprm,
        (*c).exe.as_mut_ptr(),
        sentinel_common::wire::EXE_LEN as i32,
    );
    (*c).exe_id = shim::exec_file_id(bprm).unwrap_or(FileId::NONE);
    if let Some(i) = shim::exec_info(bprm) {
        facts_kern::exec_file_facts(f, set, &i);
    }
    (*c).argv_len = 0;
    (*c).env_len = 0;
    (*c).env_total = 0;
    if let Some(mm) = shim::exec_mm(task) {
        (*c).argv_len = read_user_window(
            (*c).argv.as_mut_ptr(),
            sentinel_common::wire::ARGV_LEN as u64,
            mm.arg_start,
            mm.arg_end,
        ) as u16;
        let (len, complete) = env_ld_entries((*c).env.as_mut_ptr(), mm.env_start, mm.env_end);
        (*c).env_len = len;
        (*c).env_incomplete = u32::from(!complete);
        (*c).env_total = mm.env_end.saturating_sub(mm.env_start);
    } else {
        (*c).env_incomplete = 1;
    }
    (*c).stdio_inet = shim::stdio_inet(task);
    if (*c).stdio_inet != 0 {
        f.0[G_FLAGS] |= F_STDIO_SOCKET;
    }
    // Code scanning alert #99: where the dynamic loader will look for an
    // `LD_*` library, `/usr/...` names the system's `/usr` only under PID
    // 1's root. Unknown (not configured, or unreadable) counts as foreign.
    let root = crate::maps::CONFIG.get(0).map(|c| c.root_mnt_id).unwrap_or(0);
    if shim::task_sees_system_root(task, root) != Some(true) {
        f.0[G_FLAGS] |= F_FOREIGN_ROOT;
    }
    e.submit(0);
}

/// Bytes of an environment entry one step of the walk reads: on the
/// callback's stack, which shares the 512 bytes with the program's.
const ENV_STEP: u64 = 128;
/// Steps the walk takes at most (`bpf_loop`'s cap is 8 Mi): an entry takes
/// one per `ENV_STEP - 1` bytes, so 6 MiB of arguments and environment, all
/// an exec takes, are about 50 Ki steps unless split into tiny entries.
const MAX_ENV_STEPS: u32 = 1 << 17;
/// `LD_*` entries the walk keeps. ld.so reads `LD_PRELOAD`, `LD_AUDIT` and
/// `LD_LIBRARY_PATH`; more than this many `LD_*` entries is someone hiding
/// one among them.
const MAX_LD_ENTRIES: usize = 8;
/// Half the window: an entry is copied to an offset below it, at most this
/// many bytes, so the copy provably stays in the window.
const ENV_HALF: u64 = sentinel_common::wire::ENV_WINDOW as u64 / 2;

/// The environment walk's state, in the `bpf_loop` context.
#[repr(C)]
struct EnvWalk {
    /// The next byte to read.
    at: u64,
    /// `env_end`.
    end: u64,
    /// Where each `LD_*` entry starts, in order.
    ld: [u64; MAX_LD_ENTRIES],
    n_ld: u32,
    /// 1: `at` is the start of an entry, not the middle of a long one.
    entry_start: u32,
    /// 0 walking, 1 at `end`, 2 incomplete (unreadable, or more `LD_*`
    /// entries than `ld` holds).
    done: u32,
    _pad: u32,
}

/// `bpf_loop` callback: up to `ENV_STEP - 1` bytes of one entry. An entry
/// that starts with `LD_` has its start recorded.
unsafe extern "C" fn env_walk_one(_i: u64, ctx: *mut c_void) -> i64 {
    let w = &mut *(ctx as *mut EnvWalk);
    if w.at >= w.end {
        w.done = 1;
        return 1;
    }
    let mut buf = [0u8; ENV_STEP as usize];
    let n = aya_ebpf::helpers::generated::bpf_probe_read_user_str(
        buf.as_mut_ptr() as *mut c_void,
        ENV_STEP as u32,
        w.at as *const c_void,
    );
    if n <= 0 {
        w.done = 2;
        return 1;
    }
    let n = n as u64;
    if w.entry_start != 0 && buf[0] == b'L' && buf[1] == b'D' && buf[2] == b'_' {
        if w.n_ld as usize >= MAX_LD_ENTRIES {
            w.done = 2;
            return 1;
        }
        w.ld[(w.n_ld as usize) & (MAX_LD_ENTRIES - 1)] = w.at;
        w.n_ld += 1;
    }
    // `n` counts the NUL the helper wrote: short of `ENV_STEP`, the entry
    // ended there; at it, the entry goes on past the NUL the helper added.
    if n < ENV_STEP {
        w.at += n;
        w.entry_start = 1;
    } else {
        w.at += n - 1;
        w.entry_start = 0;
    }
    0
}

/// Copy every `LD_*` entry of the environment `[start, end)` into `dst` (the
/// record's `ENV_WINDOW`), in order, NUL-separated (code scanning alert #85:
/// the first 4 KiB alone let padding hide an `LD_PRELOAD` past them). The
/// bytes written, and whether `dst` holds every one: false when the walk
/// could not finish, or an entry did not fit -- the caller fails closed.
#[inline(always)]
unsafe fn env_ld_entries(dst: *mut u8, start: u64, end: u64) -> (u32, bool) {
    let mut w = EnvWalk {
        at: start,
        end,
        ld: [0; MAX_LD_ENTRIES],
        n_ld: 0,
        entry_start: 1,
        done: 0,
        _pad: 0,
    };
    aya_ebpf::helpers::bpf_loop(
        MAX_ENV_STEPS,
        env_walk_one as *mut c_void,
        &mut w as *mut EnvWalk as *mut c_void,
        0,
    );
    let mut complete = w.done == 1;
    let mut len: u64 = 0;
    for i in 0..MAX_LD_ENTRIES {
        if i as u32 >= w.n_ld {
            break;
        }
        if len >= ENV_HALF {
            complete = false;
            break;
        }
        // An offset below half the window and a copy of at most half: the
        // verifier sees the write inside it.
        let off = len & (ENV_HALF - 1);
        let m = aya_ebpf::helpers::generated::bpf_probe_read_user_str(
            dst.add(off as usize) as *mut c_void,
            ENV_HALF as u32,
            w.ld[i] as *const c_void,
        );
        // `m` counts the NUL; `ENV_HALF` is an entry cut short.
        if m <= 0 || m as u64 >= ENV_HALF {
            complete = false;
            break;
        }
        len = off + m as u64;
    }
    (len as u32, complete)
}

/// A connect's or a listen's payload.
unsafe fn net_payload(p: *mut RawEvent, a: &shim::SockAddr, port: u16) {
    (*p).payload.net.family = a.family;
    (*p).payload.net.proto = 0;
    (*p).payload.net.addr = a.addr;
    (*p).payload.net.port = port;
    (*p).payload.net._pad = 0;
}

const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const AF_NETLINK: u16 = 16;

/// 127.0.0.0/8, ::1, and ::ffff:127.0.0.0/104 -- an IPv4-mapped loopback
/// address, which the shims already report as IPv4.
fn is_loopback(a: &shim::SockAddr) -> bool {
    if a.family == AF_INET {
        a.addr[0] == 127
    } else if a.family == AF_INET6 {
        let v4_mapped =
            a.addr[..10].iter().all(|b| *b == 0) && a.addr[10] == 0xff && a.addr[11] == 0xff;
        (a.addr[..15].iter().all(|b| *b == 0) && a.addr[15] == 1)
            || (v4_mapped && a.addr[12] == 127)
    } else {
        false
    }
}

#[lsm(hook = "socket_connect")]
pub fn connect(ctx: LsmContext) -> i32 {
    match unsafe { try_connect(&ctx) } {
        Ok(v) => v,
        Err(v) => v,
    }
}

unsafe fn try_connect(ctx: &LsmContext) -> Result<i32, i32> {
    let ret: i64 = ctx.arg(3);
    if ret != 0 {
        return Err(ret as c_int);
    }
    if crate::guard::quarantined() {
        return Err(crate::guard::deny_quarantined(0));
    }
    let address: *const c_void = ctx.arg(1);
    let Some(a) = shim::sockaddr(address) else {
        return Ok(0);
    };
    if a.family == AF_UNIX || is_loopback(&a) {
        return Ok(0);
    }
    // A netlink socket talks to the kernel, not to a network destination, and
    // its sends pass too (`judge_send`). ip(8) connects one since iproute2
    // 7.4: refusing it broke network repair during the lockdown. The socket
    // says what it is; an address only claims it.
    if shim::sock_family(ctx.arg(0)) == Some(AF_NETLINK) {
        return Ok(0);
    }
    decide_dest(&a, 0, true)
}

/// The verdict on traffic to `a`, not loopback (S5 §2.5: the lockdown, then
/// the rules, before the ring), for a connect and for a send that names its
/// destination. `slot` is the hook's `LOCKDOWN_COUNTS` slot. `record_all`
/// records an attempt no rule matched too, as every connect is; a send
/// records only what a rule matched or what is refused -- a busy UDP server
/// sends to every peer.
#[inline(always)]
unsafe fn decide_dest(a: &shim::SockAddr, slot: u32, record_all: bool) -> Result<i32, i32> {
    let port = u16::from_be(a.port_be);
    // S5 §2.1: systemd-shutdown's NFS and iSCSI unmounts reach the network.
    if crate::engine::lockdown_active() && !crate::guard::pid1_shutting_down() {
        crate::engine::count_lockdown(slot);
        if let Some(mut e) = emit::reserve() {
            let p = e.as_mut_ptr();
            match facts_kern::fill_header(p, EventKind::Connect as u8) {
                Some(core) => {
                    facts_kern::set_uid_facts(p, core.uid);
                    net_payload(p, a, port);
                    (*p).hdr.kverdict = KVerdict::Denied as u8;
                    e.submit(0);
                }
                None => e.discard(0),
            }
        }
        return Err(-1);
    }
    let mut j = facts_kern::judge();
    facts_kern::dest_facts(&mut j.facts, j.set, a);
    facts_kern::port_facts(&mut j.facts, j.set, port);
    let v = crate::engine::evaluate(EventKind::Connect as u8, &j.facts, j.set);
    let deny = crate::engine::deny_of(&v);
    if record_all || deny.is_some() || v.matched >= 0 {
        if let Some(mut e) = emit::reserve() {
            let p = e.as_mut_ptr();
            if facts_kern::fill_header_judged(p, EventKind::Connect as u8, &j) {
                net_payload(p, a, port);
                crate::engine::record_verdict(p, &v, deny.is_some());
                e.submit(0);
            } else {
                e.discard(0);
            }
        }
    }
    match deny {
        Some(err) => Err(err),
        None => Ok(0),
    }
}

/// socket_sendmsg's destination check (S5 §2 review, F1). A send that names
/// its destination -- UDP's sendto(2), sendmsg(2) and sendmmsg(2), TCP's
/// MSG_FASTOPEN, which connects without socket_connect, and io_uring's sends
/// -- is judged as a connect to it, and recorded as one: the lockdown, then
/// the connect rules' destinations and ports. A connected socket's send
/// names none and passes. Only IPv4 and IPv6 are judged: a netlink or packet
/// socket's address names no network destination, and refusing netlink
/// during the lockdown would stop systemd. Fails closed: a destination
/// that cannot be read is refused.
#[inline(always)]
pub unsafe fn judge_send(msg: *const c_void) -> i32 {
    let a = match shim::msg_dest(msg) {
        Ok(Some(a)) => a,
        Ok(None) => return 0,
        Err(()) => return -1, // -EPERM
    };
    if (a.family != AF_INET && a.family != AF_INET6) || is_loopback(&a) {
        return 0;
    }
    match decide_dest(&a, 2, false) {
        Ok(v) => v,
        Err(v) => v,
    }
}

#[lsm(hook = "socket_listen")]
pub fn listen(ctx: LsmContext) -> i32 {
    match unsafe { try_listen(&ctx) } {
        Ok(v) => v,
        Err(v) => v,
    }
}

unsafe fn try_listen(ctx: &LsmContext) -> Result<i32, i32> {
    let ret: i64 = ctx.arg(2);
    if ret != 0 {
        return Err(ret as c_int);
    }
    let sock: *const c_void = ctx.arg(0);
    let Some(a) = shim::sock_laddr(sock) else {
        return Ok(0);
    };
    if a.family == AF_UNIX || is_loopback(&a) {
        return Ok(0);
    }
    judge_listener(&a)
}

/// `SOCK_DGRAM`: a UDP (or UDP-Lite) socket.
const SOCK_DGRAM: u16 = 2;

/// socket_bind, for datagram sockets (code scanning alert #102). UDP never
/// calls listen(2): a socket bound to an address is open to datagrams from
/// anywhere the firewall lets them in, so a bind to a non-loopback address
/// on a port of its choosing is judged and recorded as a listen, by the
/// same rules. A stream socket is judged at its listen.
///
/// A bind to port 0 passes (code scanning alert #109, decided by a review
/// council, 2026-12-22). It makes the same socket the kernel makes with no
/// bind at all: a UDP socket's first `sendto` or `connect` binds it to the
/// wildcard address on a port the kernel picks, `getsockname` shows that
/// port, and no `socket_bind` runs. So judging port 0 here would catch only
/// the programs honest enough to bind first -- WebRTC, voice chat, games --
/// and stop no one, and this hook cannot even see the port: the kernel
/// picks it after `security_socket_bind`. What keeps such a socket from
/// being a service is the firewall: AIOS's input chain drops by default and
/// accepts only established and related traffic, so it hears only from
/// peers it has sent to first, and that send is what the connect and
/// sendmsg hooks, the beacon and the DNS-tunnel detectors watch. A firewall
/// that opens the kernel's ephemeral range opens every such socket, chosen
/// or not; that is the firewall's to refuse (base ISO spec, `nftables`).
#[lsm(hook = "socket_bind")]
pub fn bind(ctx: LsmContext) -> i32 {
    match unsafe { try_bind(&ctx) } {
        Ok(v) => v,
        Err(v) => v,
    }
}

unsafe fn try_bind(ctx: &LsmContext) -> Result<i32, i32> {
    let ret: i64 = ctx.arg(3);
    if ret != 0 {
        return Err(ret as c_int);
    }
    let sock: *const c_void = ctx.arg(0);
    if shim::sock_type(sock) != Some(SOCK_DGRAM) {
        return Ok(0);
    }
    let address: *const c_void = ctx.arg(1);
    let Some(a) = shim::sockaddr(address) else {
        return Ok(0);
    };
    if (a.family != AF_INET && a.family != AF_INET6) || is_loopback(&a) || a.port_be == 0 {
        return Ok(0);
    }
    judge_listener(&a)
}

/// The verdict on a listener on `a`, not loopback: a stream socket's listen,
/// or a datagram socket's bind. Decided before the ring (S5 §2.5).
#[inline(always)]
unsafe fn judge_listener(a: &shim::SockAddr) -> Result<i32, i32> {
    let port = u16::from_be(a.port_be);
    let mut j = facts_kern::judge();
    j.facts.0[G_FLAGS] |= F_LISTEN_NON_LOOPBACK;
    // The bound port, as the connect hook fills the destination's: a `port`
    // predicate needs its bits, so without them a listen rule on a port --
    // a deny, or a user-space rule reading these facts off the record --
    // never matched (code scanning alert #75).
    facts_kern::port_facts(&mut j.facts, j.set, port);
    let v = crate::engine::evaluate(EventKind::Listen as u8, &j.facts, j.set);
    let deny = crate::engine::deny_of(&v);
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        if facts_kern::fill_header_judged(p, EventKind::Listen as u8, &j) {
            net_payload(p, a, port);
            crate::engine::record_verdict(p, &v, deny.is_some());
            e.submit(0);
        } else {
            e.discard(0);
        }
    }
    match deny {
        Some(err) => Err(err),
        None => Ok(0),
    }
}

#[btf_tracepoint(function = "sched_process_fork")]
pub fn fork(ctx: BtfTracePointContext) -> i32 {
    unsafe { proc_event(&ctx, EventKind::Fork) };
    0
}

#[btf_tracepoint(function = "sched_process_exit")]
pub fn exit(ctx: BtfTracePointContext) -> i32 {
    unsafe { proc_event(&ctx, EventKind::Exit) };
    0
}

/// [`fork`] once more, for when the kernel skips that one ([`first_to_tell`]).
#[btf_tracepoint(function = "sched_process_fork")]
pub fn fork_2(ctx: BtfTracePointContext) -> i32 {
    unsafe { proc_event(&ctx, EventKind::Fork) };
    0
}

/// [`exit`] once more, for when the kernel skips that one ([`first_to_tell`]).
#[btf_tracepoint(function = "sched_process_exit")]
pub fn exit_2(ctx: BtfTracePointContext) -> i32 {
    unsafe { proc_event(&ctx, EventKind::Exit) };
    0
}

/// DIAGNOSIS ONLY: the record wakes nobody (BPF_RB_NO_WAKEUP), the last program does.
const WAKE_APART: bool = false;

/// DIAGNOSIS ONLY: tells of an event that neither program made a record of.
#[btf_tracepoint(function = "sched_process_fork")]
pub fn fork_3(ctx: BtfTracePointContext) -> i32 {
    unsafe {
        if untold(0, ctx.arg(1)) {
            shim::shim_untold(0);
        }
    }
    if WAKE_APART {
        emit::wake();
    }
    0
}

#[btf_tracepoint(function = "sched_process_exit")]
pub fn exit_3(ctx: BtfTracePointContext) -> i32 {
    unsafe {
        if untold(1, ctx.arg(0)) {
            shim::shim_untold(1);
        }
    }
    if WAKE_APART {
        emit::wake();
    }
    0
}

#[inline(always)]
unsafe fn untold(slot: u32, task: *const c_void) -> bool {
    let Some((pid, moment)) = shim::task_moment(task, false) else {
        return true;
    };
    let ids = crate::maps::TOLD_IDS;
    match crate::maps::TOLD.get(slot * ids + (pid & (ids - 1))) {
        Some(told) => *told != moment,
        None => true,
    }
}

/// fork: arg0 parent task, arg1 child task. exit: arg0 task. Observe only.
///
/// Both tracepoints fire per thread, and these events are about processes
/// (code scanning alert #63): a thread's creation is no fork, and the end of
/// a thread that leaves others running is no exit -- reported, either would
/// break or retire the live process's entry in the daemon's table. A task
/// the check cannot read is reported as before.
unsafe fn proc_event(ctx: &BtfTracePointContext, kind: EventKind) {
    // Before the look at the threads: the kernel counts what it skipped of
    // theirs as well.
    let first = match kind {
        EventKind::Fork => first_to_tell(0, ctx.arg(1)),
        _ => first_to_tell(1, ctx.arg(0)),
    };
    if !first {
        return;
    }
    let process = match kind {
        EventKind::Fork => shim::task_is_leader(ctx.arg(1)),
        _ => shim::task_group_dead(ctx.arg(0)),
    };
    if process != Some(false) {
        shim::undisturbed(|| proc_record(ctx, kind));
    }
}

#[inline(always)]
unsafe fn proc_record(ctx: &BtfTracePointContext, kind: EventKind) {
    let Some(mut e) = emit::reserve() else {
        return;
    };
    let p = e.as_mut_ptr();
    if facts_kern::fill_header(p, kind as u8).is_none() {
        e.discard(0);
        return;
    }
    match kind {
        EventKind::Fork => {
            let child: *const c_void = ctx.arg(1);
            (*p).payload.proc_.child_pid = shim::task_tgid(child).unwrap_or(0);
            (*p).payload.proc_.exit_code = 0;
        }
        _ => {
            let task: *const c_void = ctx.arg(0);
            (*p).payload.proc_.child_pid = 0;
            (*p).payload.proc_.exit_code = shim::task_exit_code(task).unwrap_or(0);
        }
    }
    e.submit(if WAKE_APART { 1 } else { 0 });
}

#[lsm(hook = "file_open")]
pub fn open(ctx: LsmContext) -> i32 {
    match unsafe { try_open(&ctx) } {
        Ok(v) => v,
        Err(v) => v,
    }
}

unsafe fn try_open(ctx: &LsmContext) -> Result<i32, i32> {
    let ret: i64 = ctx.arg(1);
    if ret != 0 {
        return Err(ret as c_int);
    }
    let file: *const c_void = ctx.arg(0);
    // Self-guard: deny write-intent opens of Sentinel's own files (FMODE_WRITE = 2).
    if crate::guard::selfguard_on() {
        // The daemon's oom_score_adj / oom_adj (S5 §1.2): raised, the OOM
        // killer takes the daemon with a SIGKILL that never passes
        // task_kill. Its autogroup and timerslack_ns (§1.5): their writes
        // judge the writer, never the target, and nice 19 or a huge slack
        // starve it. Decided before anything else; fails closed.
        let want = crate::guard::daemon_tgid();
        if want != 0 && !crate::guard::current_is_daemon() {
            if let Some((_, _, fmode)) = shim::file_path(file) {
                if fmode & 2 != 0 {
                    if let Some((class, task)) = shim::proc_task_knob(file) {
                        if task.is_none_or(|t| t == want) {
                            return Err(crate::guard::refuse(match class {
                                shim::ProcKnob::Oom => GuardReason::OomAdj,
                                shim::ProcKnob::Sched => GuardReason::Sched,
                            }));
                        }
                    }
                }
            }
        }
        if let Some((_, dentry, fmode)) = shim::file_path(file) {
            if fmode & 2 != 0 && !crate::guard::exempt() {
                // A kernel kill switch, or a loader file of PID 1 (S5 §1.2).
                if let Some(r) = crate::guard::sysfile_write_refusal(file, dentry) {
                    return Err(crate::guard::refuse(r));
                }
                // The file guard (S5 §1.4): a guarded file, however it was
                // reached -- an old hardlink, open_by_handle_at -- or
                // anything under a guarded directory.
                let m = shim::open_marks(dentry);
                if m & GM_GUARD != 0 {
                    return Err(crate::guard::refuse(GuardReason::File));
                }
                // The cgroup guard (S5 §1.5): any file in the daemon's
                // cgroup, and cgroup.kill/cgroup.freeze of a parent of it --
                // but systemd's executor placing the daemon at a restart.
                if crate::guard::cgroup_open_refused(m, dentry) {
                    return Err(crate::guard::refuse(GuardReason::Cgroup));
                }
            }
        }
    }
    let Some(d) = shim::file_dev(file) else {
        return Ok(0);
    };
    if d.mode & 0o170000 != 0o020000 {
        return Ok(0); // not S_ISCHR
    }
    let len = if d.name_len > 0 { (d.name_len - 1) as usize & 63 } else { 0 };
    let Some((class, bit)) = facts_kern::device_class(d.rdev, &d.name, len) else {
        return Ok(0);
    };
    // S5 §2.5: decide before the ring.
    let mut j = facts_kern::judge();
    j.facts.0[G_DEVICE] |= bit;
    let v = crate::engine::evaluate(EventKind::Open as u8, &j.facts, j.set);
    let deny = crate::engine::deny_of(&v);
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        if facts_kern::fill_header_judged(p, EventKind::Open as u8, &j) {
            (*p).payload.open.dev_class = class;
            (*p).payload.open._pad = 0;
            (*p).payload.open.mode = d.mode;
            (*p).payload.open.mount_root = sentinel_common::wire::FileId::NONE;
            (*p).payload.open.path_len = len as u16;
            let mut i = 0;
            while i < 64 {
                (*p).payload.open.path[i] = d.name[i];
                i += 1;
            }
            crate::engine::record_verdict(p, &v, deny.is_some());
            e.submit(0);
        } else {
            e.discard(0);
        }
    }
    match deny {
        Some(err) => Err(err),
        None => Ok(0),
    }
}

/// sys_enter_memfd_create: args[0] = name (user ptr) at offset 16, args[1] = flags at 24.
#[tracepoint(category = "syscalls", name = "sys_enter_memfd_create")]
pub fn memfd(ctx: TracePointContext) -> u32 {
    unsafe { try_memfd(&ctx) }
}

unsafe fn try_memfd(ctx: &TracePointContext) -> u32 {
    let name_ptr = ctx.read_at::<u64>(16).unwrap_or(0);
    let flags = ctx.read_at::<u64>(24).unwrap_or(0);
    let Some(mut e) = emit::reserve() else {
        return 0;
    };
    let p = e.as_mut_ptr();
    let Some(core) = facts_kern::fill_header(p, EventKind::Memfd as u8) else {
        e.discard(0);
        return 0;
    };
    facts_kern::set_uid_facts(p, core.uid);
    let mut i = 0;
    while i < 64 {
        (*p).payload.memfd.name[i] = 0;
        i += 1;
    }
    if name_ptr != 0 {
        let buf = core::slice::from_raw_parts_mut((*p).payload.memfd.name.as_mut_ptr(), 64);
        let _ = bpf_probe_read_user_str_bytes(name_ptr as *const u8, buf);
    }
    (*p).payload.memfd.flags = flags as u32;
    (*p).payload.memfd._pad = 0;
    (*p).hdr.matched_rule = crate::engine::evaluate_event(p).matched;
    e.submit(0);
    0
}

#[lsm(hook = "ptrace_access_check")]
pub fn ptrace(ctx: LsmContext) -> i32 {
    match unsafe { try_ptrace(&ctx) } {
        Ok(v) => v,
        Err(v) => v,
    }
}

unsafe fn try_ptrace(ctx: &LsmContext) -> Result<i32, i32> {
    let ret: i64 = ctx.arg(2);
    if ret != 0 {
        return Err(ret as c_int);
    }
    let child: *mut task_struct = ctx.arg(0);
    let mode: u32 = ctx.arg(1);
    let me = crate::guard::current_tgid();
    // procfs makes PTRACE_MODE_READ checks whenever anything reads
    // /proc/<pid>/{environ,fd,exe,...} (sentineld itself does, to enrich
    // every event; so do journald for every line a process logs, and
    // ps/htop/lsof). Those are not ptrace: attach (ptrace(2),
    // /proc/<pid>/mem, process_vm_*, pidfd_getfd) is. So a read-mode check
    // emits nothing and the chained verdict passes through, the daemon's
    // included (plan amendment 14); an attach-mode check of the daemon is
    // refused and reported for everyone but the daemon itself. "The daemon"
    // is the trust mark (S5 §1.1), read from the task itself, so it is
    // decided before anything else.
    // PID 1 is kept from attach-mode access too (S5 §1.2): code run inside
    // it inherits what it may do (ptrace, process_vm_writev, /proc/1/mem,
    // pidfd_getfd). Only PID 1 itself and the daemon are exempt.
    let is_attach = (mode & PTRACE_MODE_ATTACH) != 0;
    let target = shim::ptrace_target(child as *const c_void);
    let guard_target = is_attach
        && crate::guard::selfguard_on()
        && !crate::guard::current_is_daemon()
        && (crate::guard::is_daemon(child)
            || match target {
                Some((tgid, _)) => tgid == 1 && me != 1,
                // Fail closed: a target that cannot be read may be either.
                None => true,
            });
    let Some((tgid, uid)) = target else {
        return if guard_target {
            Err(crate::guard::refuse(GuardReason::Ptrace))
        } else {
            Ok(0)
        };
    };
    if tgid == me && !guard_target {
        return Ok(0); // self-ptrace
    }
    if !is_attach && !guard_target {
        return Ok(0);
    }
    // S5 §2.5: the rules decide before the ring, as the guard already did.
    let mut j = facts_kern::judge();
    let mut bits = P_ANY;
    if j.known {
        if uid != j.uid {
            bits |= P_OTHER_UID;
        }
        if !shim::is_descendant(child as *const c_void, j.pid) {
            bits |= P_NON_DESCENDANT;
        }
    }
    j.facts.0[G_PTRACE] |= bits;
    let v = crate::engine::evaluate(EventKind::Ptrace as u8, &j.facts, j.set);
    let deny = crate::engine::deny_of(&v);
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        if facts_kern::fill_header_judged(p, EventKind::Ptrace as u8, &j) {
            (*p).payload.ptrace.target_pid = tgid;
            (*p).payload.ptrace.target_uid = uid;
            (*p).payload.ptrace.mode = mode;
            (*p).payload.ptrace._pad = 0;
            crate::engine::record_verdict(p, &v, deny.is_some());
            if guard_target {
                crate::guard::mark_refused(p, GuardReason::Ptrace);
            }
            e.submit(0);
        } else {
            e.discard(0);
        }
    }
    // The guard refuses whether or not the event could be reported.
    if guard_target {
        return Err(-1); // -EPERM
    }
    match deny {
        Some(err) => Err(err),
        None => Ok(0),
    }
}

/// `PTRACE_MODE_ATTACH` bit of the `mode` argument.
const PTRACE_MODE_ATTACH: u32 = 0x02;

/// `enum kernel_read_file_id`: READING_MODULE.
const READING_MODULE: u32 = 2;
/// READING_MODULE_COMPRESSED: `finit_module(MODULE_INIT_COMPRESSED_FILE)` (e.g. `.ko.zst`).
const READING_MODULE_COMPRESSED: u32 = 7;

/// kernel_read_file(file, id, contents, ret@3).
///
/// Each of the two reads its own arguments: a choice between them becomes one
/// read at an offset that is computed, which Linux 6.18 refuses.
#[lsm(hook = "kernel_read_file")]
pub fn module_read(ctx: LsmContext) -> i32 {
    let ret: i64 = ctx.arg(3);
    if ret != 0 {
        return ret as i32;
    }
    unsafe { report_module(ctx.arg(1), Some(ctx.arg(0))) };
    0
}

/// kernel_load_data(id, contents, ret@2).
#[lsm(hook = "kernel_load_data")]
pub fn module_data(ctx: LsmContext) -> i32 {
    let ret: i64 = ctx.arg(2);
    if ret != 0 {
        return ret as i32;
    }
    unsafe { report_module(ctx.arg(0), None) };
    0
}

/// Report a module that is read from `file`, or from memory. Observe only.
#[inline(always)]
unsafe fn report_module(id: u32, file: Option<*const c_void>) {
    if id != READING_MODULE && id != READING_MODULE_COMPRESSED {
        return;
    }
    let Some(mut e) = emit::reserve() else {
        return;
    };
    let p = e.as_mut_ptr();
    let Some(core) = facts_kern::fill_header(p, EventKind::Module as u8) else {
        e.discard(0);
        return;
    };
    // Module events judge the effective uid (review F6): the privileges the
    // load or the request runs with -- a setuid-root helper's are root's.
    facts_kern::set_uid_facts(p, core.euid);
    let mut i = 0;
    while i < 64 {
        (*p).payload.module.name[i] = 0;
        i += 1;
    }
    // S5 §3.5: where the module comes from. Memory (init_module) is never
    // /usr; a file is outside /usr unless its filesystem is /usr's.
    if let Some(file) = file {
        let _ = shim::file_name(file, (*p).payload.module.name.as_mut_ptr(), 64);
        (*p).payload.module.source = MODULE_FROM_FILE;
        let on_usr = match shim::file_fs(file) {
            Some((fs, mnt_id)) => crate::engine::on_usr(&fs, mnt_id),
            None => false,
        };
        if !on_usr {
            (*p).hdr.facts[G_FLAGS] |= F_OUTSIDE_USR;
        }
    } else {
        (*p).payload.module.source = MODULE_FROM_MEMORY;
        (*p).hdr.facts[G_FLAGS] |= F_OUTSIDE_USR;
    }
    (*p).payload.module.read_id = id;
    (*p).hdr.matched_rule = crate::engine::evaluate_event(p).matched;
    e.submit(0);
}

/// kernel_module_request(char *kmod_name, ret@1) (S5 §3.5): the kernel is
/// about to ask for a module. It runs in the context of the task whose
/// request caused it, so the event's uid is the requester's. Observe only.
#[lsm(hook = "kernel_module_request")]
pub fn module_request(ctx: LsmContext) -> i32 {
    let ret: i64 = ctx.arg(1);
    if ret != 0 {
        return ret as c_int;
    }
    unsafe { emit_module_request(ctx.arg(0)) };
    0
}

/// A Module event for an autoload request of `name` (a kernel string).
unsafe fn emit_module_request(name: *const u8) {
    let Some(mut e) = emit::reserve() else {
        return;
    };
    let p = e.as_mut_ptr();
    let Some(core) = facts_kern::fill_header(p, EventKind::Module as u8) else {
        e.discard(0);
        return;
    };
    // The effective uid (review F6): fusermount3, setuid root, asking for
    // fuse on a user's first mount is root's request, not the user's.
    facts_kern::set_uid_facts(p, core.euid);
    let mut i = 0;
    while i < 64 {
        (*p).payload.module.name[i] = 0;
        i += 1;
    }
    let buf = core::slice::from_raw_parts_mut((*p).payload.module.name.as_mut_ptr(), 64);
    let _ = bpf_probe_read_kernel_str_bytes(name, buf);
    (*p).payload.module.read_id = 0;
    (*p).payload.module.source = MODULE_REQUEST;
    (*p).hdr.facts[G_FLAGS] |= F_MODULE_REQUEST;
    (*p).hdr.matched_rule = crate::engine::evaluate_event(p).matched;
    e.submit(0);
}

#[lsm(hook = "bpf")]
pub fn bpf(ctx: LsmContext) -> i32 {
    match unsafe { try_bpf(&ctx) } {
        Ok(v) => v,
        Err(v) => v,
    }
}

/// bpf(int cmd, union bpf_attr *attr, unsigned int size, bool kernel, ret@4).
unsafe fn try_bpf(ctx: &LsmContext) -> Result<i32, i32> {
    let ret: i64 = ctx.arg(4);
    if ret != 0 {
        return Err(ret as c_int);
    }
    let cmd: u32 = ctx.arg(0);
    let attr: *const c_void = ctx.arg(1);
    let (prog_type, insn_cnt) = if cmd == crate::guard::BPF_PROG_LOAD {
        (
            shim::bpf_prog_type(attr).unwrap_or(0),
            shim::bpf_prog_insn_cnt(attr).unwrap_or(u32::MAX),
        )
    } else {
        (0, u32::MAX)
    };
    let id = if matches!(
        cmd,
        crate::guard::BPF_PROG_GET_FD_BY_ID
            | crate::guard::BPF_MAP_GET_FD_BY_ID
            | crate::guard::BPF_LINK_GET_FD_BY_ID
    ) {
        // start_id/prog_id/map_id/link_id share offset 0 of the kernel's own
        // copy of bpf_attr (UAPI): no user-memory race. Unreadable: None,
        // and the guard refuses.
        aya_ebpf::helpers::bpf_probe_read_kernel(attr as *const u32).ok()
    } else {
        Some(0)
    };
    let refusal = crate::guard::bpf_refusal(cmd, prog_type, insn_cnt, id);
    let id = id.unwrap_or(0);
    // S5 §2.5: the rules decide before the ring, as the guard already did.
    let j = facts_kern::judge();
    let v = crate::engine::evaluate(EventKind::Bpf as u8, &j.facts, j.set);
    let deny = crate::engine::deny_of(&v);
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        if facts_kern::fill_header_judged(p, EventKind::Bpf as u8, &j) {
            (*p).payload.bpf.cmd = cmd;
            (*p).payload.bpf.prog_type = prog_type;
            (*p).payload.bpf.id = id;
            (*p).payload.bpf._pad = 0;
            crate::engine::record_verdict(p, &v, deny.is_some());
            if let Some(r) = refusal {
                crate::guard::mark_refused(p, r);
            }
            e.submit(0);
        } else {
            e.discard(0);
        }
    }
    if refusal.is_some() {
        return Err(-1); // -EPERM
    }
    match deny {
        Some(err) => Err(err),
        None => Ok(0),
    }
}

#[lsm(hook = "task_kill")]
pub fn signal(ctx: LsmContext) -> i32 {
    match unsafe { try_signal(&ctx) } {
        Ok(v) => v,
        Err(v) => v,
    }
}

/// task_kill(struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred, ret@4).
/// Only signals aimed at the daemon (the trust mark, S5 §1.1) are reported,
/// which keeps the ring quiet. One a user other than root aims at a
/// quarantined process is refused without a report.
unsafe fn try_signal(ctx: &LsmContext) -> Result<i32, i32> {
    let ret: i64 = ctx.arg(4);
    if ret != 0 {
        return Err(ret as c_int);
    }
    let target: *mut task_struct = ctx.arg(0);
    let sig: u32 = ctx.arg(2);
    if !crate::guard::is_daemon(target) {
        if sig != 0 && crate::guard::quarantined_from(target as *const c_void) {
            return Err(-1); // -EPERM
        }
        return Ok(0);
    }
    // Signal 0 delivers nothing: it asks whether the process is there, as systemd does at
    // every daemon-reload. A critical alert for that would teach people to ignore them.
    if sig == 0 {
        return Ok(0);
    }
    let target_tgid = shim::task_tgid(target as *const c_void).unwrap_or(0);
    // PID 1 too, unless it is systemd-shutdown (S5 §1.2): the manager
    // signals for `systemctl kill`; the unit's slice keeps it from stopping
    // the daemon at shutdown.
    let refuse = crate::guard::selfguard_on() && !crate::guard::shutdown_exempt();
    // S5 §2.5: the rules decide before the ring, as the guard already did.
    let j = facts_kern::judge();
    let v = crate::engine::evaluate(EventKind::Signal as u8, &j.facts, j.set);
    let deny = crate::engine::deny_of(&v);
    if let Some(mut e) = emit::reserve() {
        let p = e.as_mut_ptr();
        if facts_kern::fill_header_judged(p, EventKind::Signal as u8, &j) {
            (*p).payload.signal.target_pid = target_tgid;
            (*p).payload.signal.sig = sig;
            crate::engine::record_verdict(p, &v, deny.is_some());
            if refuse {
                crate::guard::mark_refused(p, GuardReason::Signal);
            }
            e.submit(0);
        } else {
            e.discard(0);
        }
    }
    if refuse {
        return Err(-1); // -EPERM
    }
    match deny {
        Some(err) => Err(err),
        None => Ok(0),
    }
}

/// -EROFS as an ERR_PTR-encoded `struct file *`.
const EROFS_RET: i64 = -30;
const O_ACCMODE: i32 = 3;
const O_CREAT: i32 = 0o100;
const O_TRUNC: i32 = 0o1000;

/// Hook choice: `do_filp_open` is not BTF-attachable (absent from vmlinux
/// BTF, inlined), so this is the documented fallback `path_openat`. fexit sees
/// the final -EROFS; a write to a read-only mount fails in the VFS before
/// `file_open`, so the LSM hook cannot see it.
#[fexit(function = "path_openat")]
pub fn write_refused(ctx: FExitContext) -> i32 {
    unsafe {
        let _ = try_write_refused(&ctx);
    }
    0
}

/// path_openat(struct nameidata *nd, const struct open_flags *op, unsigned flags) -> struct file *@3.
unsafe fn try_write_refused(ctx: &FExitContext) -> Result<(), ()> {
    let ret: i64 = ctx.arg(3);
    if ret != EROFS_RET {
        return Err(());
    }
    let op: *const c_void = ctx.arg(1);
    let flags = shim::open_flag(op).ok_or(())?;
    if (flags & O_ACCMODE) == 0 && (flags & (O_CREAT | O_TRUNC)) == 0 {
        return Err(());
    }
    let nd: *const c_void = ctx.arg(0);
    let mut e = emit::reserve().ok_or(())?;
    let p = e.as_mut_ptr();
    let Some(core) = facts_kern::fill_header(p, EventKind::WriteRefused as u8) else {
        e.discard(0);
        return Err(());
    };
    facts_kern::set_uid_facts(p, core.uid);
    let path = &mut (*p).payload.open;
    let mut i = 0;
    while i < path.path.len() {
        path.path[i] = 0;
        i += 1;
    }
    path.path_len = 0;
    path.dev_class = 0;
    path._pad = 0;
    path.mode = 0;
    path.mount_root = sentinel_common::wire::FileId::NONE;
    if shim::nd_filename(nd, path.path.as_mut_ptr(), path.path.len() as i32) {
        let mut n = 0;
        while n < path.path.len() && path.path[n] != 0 {
            n += 1;
        }
        path.path_len = n as u16;
    }
    (*p).hdr.matched_rule = crate::engine::evaluate_event(p).matched;
    e.submit(0);
    Ok(())
}

/// fexit vfs_open(const struct path *path, struct file *file) -> int (S5
/// §3.3): an open for writing refused by the read-only mount it opens on --
/// `do_dentry_open`'s write access, the one check a write-open of an
/// existing file meets (`open_last_lookups` takes a cached dentry straight
/// to `do_open`; a single-file bind's parent is writable). Not an fexit on
/// `mnt_get_write_access`: `touch_atime` asks it too, on every read of a
/// file or directory on a read-only mount, and drops its -EROFS (S5 §4
/// gauntlet run 1).
#[fexit(function = "vfs_open")]
pub fn write_refused_open(ctx: FExitContext) -> i32 {
    unsafe {
        // An int return after two arguments: only its low 32 bits count.
        let ret: i64 = ctx.arg(2);
        if ret as i32 == EROFS_RET as i32 {
            let path: *const c_void = ctx.arg(0);
            if let Some((m, _)) = shim::path_parts(path) {
                let _ = report_refusal(m);
            }
        }
    }
    0
}

/// fentry vfs_open_consume(struct path *path, struct file *file): how Linux
/// 7.4 opens the file that a path leads to, in the place of `vfs_open`. It
/// gives the path away, so at its end nothing says any more which mount
/// refused. That one will is certain at its start.
#[fentry(function = "vfs_open_consume")]
pub fn write_refused_consume(ctx: FEntryContext) -> i32 {
    unsafe {
        let path: *const c_void = ctx.arg(0);
        if shim::refuses_write(path, ctx.arg(1)) {
            if let Some((m, _)) = shim::path_parts(path) {
                let _ = report_refusal(m);
            }
        }
    }
    0
}

/// fexit mnt_want_write(struct vfsmount *m) -> int (S5 §3.3, binding
/// amendment 10): every other modification a read-only mount refuses --
/// create, mkdir, unlink, rmdir, rename, chmod, chown, xattrs, truncate,
/// utimes, and the write-open of a name the dentry cache did not have. No
/// read path asks it. The daemon merges a refusal both fexits report.
#[fexit(function = "mnt_want_write")]
pub fn write_refused_want(ctx: FExitContext) -> i32 {
    unsafe {
        let ret: i64 = ctx.arg(1);
        if ret as i32 == EROFS_RET as i32 {
            let _ = report_refusal(ctx.arg(0));
        }
    }
    0
}

/// Report a write the mount `m` refused (-EROFS) when its root is a home
/// bind (`HOME_BINDS`), whatever path, symlink or mount namespace led there.
/// Observe only.
unsafe fn report_refusal(m: *const c_void) -> Result<(), ()> {
    let id = shim::mount_root_id(m).ok_or(())?;
    if crate::maps::HOME_BINDS.get(&id).is_none() {
        return Err(());
    }
    let mut e = emit::reserve().ok_or(())?;
    let p = e.as_mut_ptr();
    let Some(core) = facts_kern::fill_header(p, EventKind::WriteRefused as u8) else {
        e.discard(0);
        return Err(());
    };
    facts_kern::set_uid_facts(p, core.uid);
    let o = &mut (*p).payload.open;
    o.path[0] = 0;
    o.path_len = 0;
    o.dev_class = 0;
    o._pad = 0;
    o.mode = 0;
    o.mount_root = id;
    (*p).hdr.matched_rule = crate::engine::evaluate_event(p).matched;
    e.submit(0);
    Ok(())
}
