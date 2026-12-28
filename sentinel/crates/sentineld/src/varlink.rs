//! The `io.aios.Sentinel` varlink service: framing, access control and the
//! read-only methods (spec §10.1, amendment 7).

use sentinel_sys::names;

use crate::alert::Alert;

/// The interface name every method and error is prefixed with.
pub const INTERFACE: &str = "io.aios.Sentinel";
/// The socket the CLI and the Cockpit connect to (spec §10.1).
pub const SOCKET_PATH: &str = "/run/aios-sentinel/io.aios.Sentinel";

/// Split a read buffer into complete NUL-terminated frames plus the remainder.
pub fn split_frames(buf: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
    let mut frames = Vec::new();
    let mut start = 0;
    for (i, b) in buf.iter().enumerate() {
        if *b == 0 {
            frames.push(buf[start..i].to_vec());
            start = i + 1;
        }
    }
    (frames, buf[start..].to_vec())
}

/// `{"parameters": …}` plus the NUL, with `continues` on a streaming reply.
pub fn encode_reply(parameters: &serde_json::Value, continues: bool) -> Vec<u8> {
    let mut v = serde_json::json!({ "parameters": parameters });
    if continues {
        v["continues"] = true.into();
    }
    let mut out = serde_json::to_vec(&v).unwrap_or_default();
    out.push(0);
    out
}

/// `{"error": "io.aios.Sentinel.<name>", "parameters": …}` plus the NUL.
pub fn encode_error(name: &str, parameters: serde_json::Value) -> Vec<u8> {
    let v = serde_json::json!({
        "error": format!("{INTERFACE}.{name}"),
        "parameters": parameters,
    });
    let mut out = serde_json::to_vec(&v).unwrap_or_default();
    out.push(0);
    out
}

/// The method name without the interface prefix, or `None` for another interface.
pub fn short_method(full: &str) -> Option<&str> {
    full.strip_prefix(INTERFACE)
        .and_then(|r| r.strip_prefix('.'))
        .filter(|m| !m.is_empty() && !m.contains('.'))
}

/// The connected peer, from `SO_PEERCRED` (spec §10.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
    pub gid: u32,
    pub wheel: bool,
}

impl Peer {
    /// Root and `wheel` may read.
    pub fn may_read(&self) -> bool {
        self.uid == 0 || self.wheel
    }
    /// Only root may change anything.
    pub fn may_write(&self) -> bool {
        self.uid == 0
    }
}

/// The gid of the `wheel` line of an `/etc/group` text.
pub fn wheel_gid(group_file: &str) -> Option<u32> {
    for l in group_file.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 3 && f[0] == "wheel" {
            return f[2].parse().ok();
        }
    }
    None
}

/// The member names on the `wheel` line.
pub fn wheel_members(group_file: &str) -> Vec<String> {
    group_file
        .lines()
        .find(|l| l.starts_with("wheel:"))
        .and_then(|l| l.split(':').nth(3))
        .map(|m| {
            m.split(',')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// The login name of `uid`, from an `/etc/passwd` text.
fn passwd_name(passwd_file: &str, uid: u32) -> Option<String> {
    for l in passwd_file.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 3 && f[2].parse::<u32>().ok() == Some(uid) {
            return Some(f[0].to_string());
        }
    }
    None
}

/// Is `(uid, gid)` in `wheel`, by primary group or by secondary membership?
pub fn in_wheel(group_file: &str, passwd_file: &str, uid: u32, gid: u32) -> bool {
    let Some(g) = wheel_gid(group_file) else {
        return false;
    };
    if gid == g {
        return true;
    }
    passwd_name(passwd_file, uid).is_some_and(|n| wheel_members(group_file).contains(&n))
}

/// Read `SO_PEERCRED` off a connected stream and decide `wheel` membership.
pub fn peer_of(stream: &std::os::unix::net::UnixStream) -> std::io::Result<Peer> {
    use std::os::fd::AsRawFd;
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred and len are valid out-pointers of the documented types.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let (uid, gid) = (cred.uid as u32, cred.gid as u32);
    let group_file = names::read("/etc/group").unwrap_or_default();
    let passwd_file = names::read("/etc/passwd").unwrap_or_default();
    Ok(Peer {
        uid,
        gid,
        wheel: in_wheel(&group_file, &passwd_file, uid, gid),
    })
}

/// A read-only snapshot the dispatcher works from, so the methods are pure
/// and testable without a daemon.
pub struct ReadView {
    pub status: Option<crate::status::Status>,
    pub alerts: Vec<Alert>,
    /// In a grouped list: how often each of `alerts` came, by its id, if it
    /// did more than once.
    pub times: std::collections::BTreeMap<String, u64>,
    /// Older matches found no room in the list.
    pub cut: bool,
    pub quarantines: Vec<serde_json::Value>,
    /// `Ok(record count)` or `Err(message)`.
    pub chain: Result<usize, String>,
}

/// What a read method reads from the alert store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreRead {
    /// Nothing: `Status`, `ListQuarantine`.
    Nothing,
    /// The records: `ListAlerts`, `GetAlert`.
    Alerts,
    /// The records and the chain walk: `VerifyChain`.
    Chain,
}

impl StoreRead {
    pub fn of(method: &str) -> StoreRead {
        match method {
            "ListAlerts" | "GetAlert" => StoreRead::Alerts,
            "VerifyChain" => StoreRead::Chain,
            _ => StoreRead::Nothing,
        }
    }
}

/// The most records one `ListAlerts` reply carries: the newest that match
/// (code scanning alert #71). A bigger or missing `limit` gets this many.
pub const MAX_LIST_ALERTS: usize = 1000;

/// And the most bytes of them, at least one record aside. A client takes a
/// reply of 16 MiB, and a user can make one record of more than one: with a
/// deep chain of programs whose paths are long and all control characters.
/// `sentinel explain` then failed on the very alert a terminal named.
pub const MAX_LIST_BYTES: usize = 8 << 20;

/// `ListAlerts`' filter, from its parameters.
struct ListQuery<'a> {
    min: u8,
    since: &'a str,
    /// Only the alerts of this rule.
    rule: Option<&'a str>,
    /// Only this alert and its repeats.
    of: Option<&'a str>,
    /// Each alert once, however often it came (spec 2026-12-23 alert grouping
    /// §6.1).
    grouped: bool,
    /// How many of the newest matches to keep, at most [`MAX_LIST_ALERTS`].
    limit: usize,
}

impl ListQuery<'_> {
    fn of(params: &serde_json::Value) -> ListQuery<'_> {
        ListQuery {
            min: params
                .get("minSeverity")
                .and_then(|s| s.as_str())
                .map(severity_rank)
                .unwrap_or(0),
            since: params.get("since").and_then(|s| s.as_str()).unwrap_or(""),
            rule: params.get("rule").and_then(|r| r.as_str()),
            of: params.get("of").and_then(|i| i.as_str()),
            grouped: params.get("grouped").and_then(|g| g.as_bool()) == Some(true),
            limit: params
                .get("limit")
                .and_then(|l| l.as_u64())
                .map_or(MAX_LIST_ALERTS, |l| {
                    usize::try_from(l).map_or(MAX_LIST_ALERTS, |l| l.min(MAX_LIST_ALERTS))
                }),
        }
    }

    fn keeps(&self, a: &Alert) -> bool {
        severity_rank(&a.severity) >= self.min
            && (self.since.is_empty() || a.ts.as_str() >= self.since)
            && self.rule.is_none_or(|rule| a.rule == rule)
            && self.of.is_none_or(|id| group_id(a) == id)
    }
}

/// The id of the first alert of `a`'s group, which may be `a`.
fn group_id(a: &Alert) -> &str {
    if a.repeat_of.is_empty() {
        &a.id
    } else {
        &a.repeat_of
    }
}

/// The first match of a group, or a single alert.
struct Row {
    alert: Alert,
    /// How many alerts its group has had by now.
    times: u64,
    /// The size of its record.
    bytes: usize,
}

/// The newest matches of a `ListAlerts`, collected in one walk: a row each,
/// or, grouped, a row for each group.
struct Rows<'a> {
    q: &'a ListQuery<'a>,
    rows: std::collections::VecDeque<Row>,
    /// What the rows' records take together.
    bytes: usize,
    /// The newest group that had to make room. Ids are ULIDs, so an older
    /// group's is smaller, but for those of one millisecond or before a step
    /// of the clock: none of those comes back with a late repeat.
    gone: String,
    /// Something had to make room.
    cut: bool,
}

impl<'a> Rows<'a> {
    fn new(q: &'a ListQuery<'a>) -> Rows<'a> {
        Rows {
            q,
            rows: std::collections::VecDeque::with_capacity(q.limit),
            bytes: 0,
            gone: String::new(),
            cut: false,
        }
    }

    /// Take in the next alert of the store, whose record has so many `bytes`.
    fn add(&mut self, mut a: Alert, mut bytes: usize) {
        if self.q.limit == 0 || !self.q.keeps(&a) {
            return;
        }
        if self.q.grouped && a.repeat > 0 {
            // A group ends within minutes, so its row is near the end.
            let mut newest_first = self.rows.iter_mut().rev();
            if let Some(r) = newest_first.find(|r| group_id(&r.alert) == a.repeat_of) {
                r.times = a.repeat;
                return;
            }
            if a.repeat_of <= self.gone {
                return;
            }
        }
        if self.q.grouped {
            // What makes a record long, and a list of many does not show: a
            // few long ones could leave no room for the others.
            a.ancestors = Vec::new();
            a.context = Vec::new();
            bytes = serde_json::to_vec(&a).map_or(bytes, |v| v.len());
        }
        while self.rows.len() == self.q.limit || self.bytes + bytes > MAX_LIST_BYTES {
            let Some(r) = self.rows.pop_front() else {
                break;
            };
            self.cut = true;
            self.bytes -= r.bytes;
            if group_id(&r.alert) > self.gone.as_str() {
                self.gone = group_id(&r.alert).to_string();
            }
        }
        self.bytes += bytes;
        self.rows.push_back(Row {
            times: a.repeat.max(1),
            alert: a,
            bytes,
        });
    }
}

/// Held while a read method walks the store (code scanning alert #71): one
/// walk at a time, whatever the number of connections, so what the read
/// methods hold in memory is that of one walk -- [`MAX_LIST_ALERTS`]
/// records at most.
static STORE_WALK: Mutex<()> = Mutex::new(());

/// What a read method needs, copied under the daemon lock; the store is
/// read and verified by [`ReadSource::view_for`], after it is released.
pub struct ReadSource {
    pub status: Option<crate::status::Status>,
    pub quarantines: Vec<serde_json::Value>,
    pub store: Option<Result<crate::alert::Snapshot, String>>,
}

impl ReadSource {
    /// Walk the store's snapshot for `method`: the slow part, lock-free. The
    /// walk hands over one record at a time and keeps only what the method
    /// answers with (code scanning alert #71): `ListAlerts` the newest
    /// matches, `GetAlert` its record, `VerifyChain` a count.
    pub fn view_for(self, method: &str, params: &serde_json::Value) -> ReadView {
        use std::ops::ControlFlow::{Break, Continue};
        let mut view = ReadView {
            status: self.status,
            quarantines: self.quarantines,
            ..ReadView::default()
        };
        let snap = match self.store {
            None => return view,
            Some(Err(e)) => {
                if method == "VerifyChain" {
                    view.chain = Err(e);
                }
                return view;
            }
            Some(Ok(snap)) => snap,
        };
        let _walk = STORE_WALK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match method {
            "ListAlerts" => {
                let q = ListQuery::of(params);
                let mut newest = Rows::new(&q);
                let read = snap.walk(|a, bytes| {
                    newest.add(a, bytes);
                    Continue(())
                });
                if read.is_ok() {
                    view.cut = newest.cut;
                    for r in newest.rows {
                        if q.grouped && r.times > 1 {
                            view.times.insert(r.alert.id.clone(), r.times);
                        }
                        view.alerts.push(r.alert);
                    }
                }
            }
            "GetAlert" => {
                let id = params.get("id").and_then(|i| i.as_str()).unwrap_or("");
                let mut found = None;
                let read = snap.walk(|a, _| {
                    if a.id == id {
                        found = Some(a);
                        Break(())
                    } else {
                        Continue(())
                    }
                });
                if read.is_ok() {
                    view.alerts.extend(found);
                }
            }
            "VerifyChain" => {
                view.chain = crate::alert::verify_snapshot(snap).map_err(|e| e.to_string());
            }
            _ => {}
        }
        view
    }

    /// Every record and the chain walk, the way the daemon's tests look at
    /// the store.
    #[cfg(test)]
    pub fn view_all(self) -> ReadView {
        let (read, chain) = match self.store {
            Some(Ok(snap)) => {
                let pruned = snap.pruned;
                let read = snap.read_all().map_err(|e| e.to_string());
                let chain = match &read {
                    Ok(all) => crate::alert::verify_chain(all, pruned).map_err(|e| e.to_string()),
                    Err(e) => Err(e.clone()),
                };
                (read.unwrap_or_default(), chain)
            }
            Some(Err(e)) => (Vec::new(), Err(e)),
            None => (Vec::new(), Ok(0)),
        };
        ReadView {
            status: self.status,
            alerts: read,
            quarantines: self.quarantines,
            chain,
            ..ReadView::default()
        }
    }
}

/// Answer a read method (S5 §2.6, review). The daemon lock is held only to
/// copy what the method needs -- Status reads its snapshot, kept by the
/// upkeep thread, and no store at all; the store is read and verified
/// after the lock is released, so however big it grows (an unprivileged
/// user can grow it) the drain goes on, and with it the heartbeat.
pub fn read_reply(
    method: &str,
    params: &serde_json::Value,
    daemon: &Mutex<crate::daemon::Daemon>,
    handover: &crate::handover::Handover,
) -> Vec<u8> {
    let source = {
        let Ok(d) = handover.lock(daemon) else {
            return encode_error("Internal", serde_json::json!({"error": "state poisoned"}));
        };
        d.read_source(StoreRead::of(method))
    };
    dispatch_read(method, params, &source.view_for(method, params))
}

impl Default for ReadView {
    fn default() -> ReadView {
        ReadView {
            status: None,
            alerts: Vec::new(),
            times: std::collections::BTreeMap::new(),
            cut: false,
            quarantines: Vec::new(),
            chain: Ok(0),
        }
    }
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "info" => 0,
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 0,
    }
}

/// Handle one read-only method. Returns the encoded reply or error.
pub fn dispatch_read(method: &str, params: &serde_json::Value, v: &ReadView) -> Vec<u8> {
    match method {
        "Status" => match &v.status {
            Some(s) => encode_reply(
                &serde_json::json!({ "status": serde_json::to_value(s).unwrap_or_default() }),
                false,
            ),
            None => encode_error("NotReady", serde_json::json!({})),
        },
        "ListAlerts" => {
            let q = ListQuery::of(params);
            let mut out: Vec<&Alert> = v.alerts.iter().filter(|a| q.keeps(a)).collect();
            if out.len() > q.limit {
                // Keep the newest.
                out.drain(..out.len() - q.limit);
            }
            let mut reply = serde_json::json!({ "alerts": out });
            if q.grouped {
                reply["times"] = serde_json::json!(v.times);
            }
            if v.cut {
                reply["cut"] = true.into();
            }
            encode_reply(&reply, false)
        }
        "GetAlert" => {
            let id = params.get("id").and_then(|i| i.as_str()).unwrap_or("");
            match v.alerts.iter().find(|a| a.id == id) {
                Some(a) => encode_reply(&serde_json::json!({ "alert": a }), false),
                None => encode_error("NoSuchAlert", serde_json::json!({ "id": id })),
            }
        }
        "ListQuarantine" => {
            encode_reply(&serde_json::json!({ "quarantines": v.quarantines }), false)
        }
        "VerifyChain" => match &v.chain {
            Ok(n) => encode_reply(&serde_json::json!({"ok": true, "records": n}), false),
            Err(e) => encode_reply(&serde_json::json!({"ok": false, "error": e}), false),
        },
        other => encode_error("MethodNotFound", serde_json::json!({ "method": other })),
    }
}

/// One parsed call.
#[derive(Debug, Clone)]
pub struct Call {
    pub method: String,
    pub parameters: serde_json::Value,
    pub more: bool,
}

impl Call {
    pub fn parse(frame: &[u8]) -> Option<Call> {
        let v: serde_json::Value = serde_json::from_slice(frame).ok()?;
        Some(Call {
            method: v.get("method")?.as_str()?.to_string(),
            parameters: v
                .get("parameters")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({})),
            more: v.get("more").and_then(|m| m.as_bool()).unwrap_or(false),
        })
    }
}

/// Methods that change something, and so need root (spec §10.1).
pub fn requires_root(method: &str) -> bool {
    matches!(method, "Release" | "Kill" | "LoadGeneration")
}

/// `Some(error frame)` when the peer may not call this method.
pub fn check_access(method: &str, peer: &Peer) -> Option<Vec<u8>> {
    let allowed = if requires_root(method) {
        peer.may_write()
    } else {
        peer.may_read()
    };
    if allowed {
        None
    } else {
        Some(encode_error(
            "PermissionDenied",
            serde_json::json!({ "method": method, "uid": peer.uid }),
        ))
    }
}

/// One `WatchAlerts` stream item. Always `continues`, because the stream only
/// ends when the client disconnects.
pub fn encode_watch_item(a: &Alert) -> Vec<u8> {
    encode_reply(&serde_json::json!({ "alert": a }), true)
}

/// `WatchAlerts` requires `more: true`; returns the error frame when it is absent.
pub fn dispatch_watch_precheck(more: bool) -> Option<Vec<u8>> {
    if more {
        None
    } else {
        Some(encode_error("ExpectedMore", serde_json::json!({})))
    }
}

/// The reply for `LoadGeneration`: the change summary, or the validation errors.
pub fn load_generation_result(r: Result<Vec<String>, Vec<String>>) -> Vec<u8> {
    match r {
        Ok(changes) => encode_reply(&serde_json::json!({"ok": true, "changes": changes}), false),
        Err(errors) => encode_error("InvalidRules", serde_json::json!({ "errors": errors })),
    }
}

/// Where a `LoadGeneration` call's rules come from: `files` (an object of file
/// name -> TOML text) when present, else `dir`, else the daemon's own rules
/// directory. A malformed `files` or `dir` is an `InvalidParameter` reply.
pub fn load_source(
    params: &serde_json::Value,
    default_dir: &std::path::Path,
) -> Result<crate::daemon::RuleSource, Vec<u8>> {
    use crate::daemon::RuleSource;
    let bad =
        |name: &str| encode_error("InvalidParameter", serde_json::json!({ "parameter": name }));
    if let Some(files) = params.get("files").filter(|f| !f.is_null()) {
        let obj = files.as_object().ok_or_else(|| bad("files"))?;
        let mut map = std::collections::BTreeMap::new();
        for (name, text) in obj {
            let text = text.as_str().ok_or_else(|| bad("files"))?;
            map.insert(name.clone(), text.to_string());
        }
        return Ok(RuleSource::Files(map));
    }
    match params.get("dir").filter(|d| !d.is_null()) {
        Some(d) => Ok(RuleSource::Dir(
            d.as_str().ok_or_else(|| bad("dir"))?.into(),
        )),
        None => Ok(RuleSource::Dir(default_dir.to_path_buf())),
    }
}

/// The optional `config` (rendered `sentinel.toml` text) and `commit`
/// (manifest commit) of a `LoadGeneration` call. A value that is not a string
/// is an `InvalidParameter` reply.
pub fn load_extras(
    params: &serde_json::Value,
) -> Result<(Option<String>, Option<String>), Vec<u8>> {
    let get = |name: &str| -> Result<Option<String>, Vec<u8>> {
        match params.get(name).filter(|v| !v.is_null()) {
            None => Ok(None),
            Some(v) => v.as_str().map(|s| Some(s.to_string())).ok_or_else(|| {
                encode_error("InvalidParameter", serde_json::json!({ "parameter": name }))
            }),
        }
    };
    Ok((get("config")?, get("commit")?))
}

/// The reply for `Release` and `Kill`.
pub fn quarantine_result(r: Result<(), String>, id: &str) -> Vec<u8> {
    match r {
        Ok(()) => encode_reply(&serde_json::json!({"ok": true, "id": id}), false),
        Err(e) => encode_error("ActionFailed", serde_json::json!({"id": id, "error": e})),
    }
}

/// The reply when `Release` or `Kill` names a quarantine that is not there.
pub fn no_such_quarantine(id: &str) -> Vec<u8> {
    encode_error("NoSuchQuarantine", serde_json::json!({ "id": id }))
}

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex};

/// Largest run of bytes a client may send without completing a frame. A
/// `wheel` peer that opens the socket and writes without ever sending a NUL
/// would otherwise grow this buffer without limit (spec §13).
const MAX_PENDING: usize = 1 << 20;

/// Connections `wheel` peers may hold open at once, all of them together
/// (code scanning alert #60). Root's are not counted, so it is never shut out.
pub const MAX_WHEEL_CONNS: usize = 32;

/// A `wheel` connection that sends nothing for this long is closed.
pub const WHEEL_IDLE: std::time::Duration = std::time::Duration::from_secs(60);

/// Largest unfinished frame a `wheel` peer may send: what it may call is
/// reads, with small parameters. Root's `LoadGeneration` carries rule files.
const MAX_PENDING_WHEEL: usize = 64 << 10;

/// Connections one `wheel` user may hold of the [`MAX_WHEEL_CONNS`].
pub const MAX_CONNS_PER_UID: usize = 8;

/// The longest one reply may take to write to a `wheel` peer.
pub const WHEEL_WRITE: std::time::Duration = std::time::Duration::from_secs(10);

/// What one connection may hold: how long it may sit idle between calls, how
/// many bytes of an unfinished frame, and how long one reply may take to
/// write.
#[derive(Debug, PartialEq, Eq)]
pub struct ConnLimits {
    pub idle: Option<std::time::Duration>,
    pub max_pending: usize,
    pub write: Option<std::time::Duration>,
}

/// The limits for `peer`'s connection.
pub fn limits_for(peer: &Peer) -> ConnLimits {
    if peer.uid == 0 {
        ConnLimits {
            idle: None,
            max_pending: MAX_PENDING,
            write: None,
        }
    } else {
        ConnLimits {
            idle: Some(WHEEL_IDLE),
            max_pending: MAX_PENDING_WHEEL,
            write: Some(WHEEL_WRITE),
        }
    }
}

/// The open connections of `wheel` peers: in all, and per user.
#[derive(Default)]
pub struct ConnSlots {
    held: Mutex<Held>,
}

#[derive(Default)]
struct Held {
    total: usize,
    by_uid: std::collections::HashMap<u32, usize>,
}

/// One connection's place; giving it back is dropping it.
pub struct ConnSlot {
    slots: Option<(Arc<ConnSlots>, u32)>,
}

impl ConnSlots {
    /// A place for a new connection of `uid`'s, or `None` when `wheel` peers
    /// hold every one, or `uid` holds its [`MAX_CONNS_PER_UID`] (code
    /// scanning alert #83). Root always gets one.
    pub fn take(self: &Arc<Self>, uid: u32) -> Option<ConnSlot> {
        if uid == 0 {
            return Some(ConnSlot { slots: None });
        }
        let mut h = self.lock();
        let mine = h.by_uid.get(&uid).copied().unwrap_or(0);
        if h.total >= MAX_WHEEL_CONNS || mine >= MAX_CONNS_PER_UID {
            return None;
        }
        h.total += 1;
        h.by_uid.insert(uid, mine + 1);
        Some(ConnSlot {
            slots: Some((self.clone(), uid)),
        })
    }

    /// How many `wheel` connections are open.
    pub fn wheel_in_use(&self) -> usize {
        self.lock().total
    }

    /// The counts, even after a thread panicked holding them: each update
    /// is whole by the time the lock is let go.
    fn lock(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        if let Some((slots, uid)) = &self.slots {
            let mut h = slots.lock();
            h.total = h.total.saturating_sub(1);
            if let Some(n) = h.by_uid.get_mut(uid) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    h.by_uid.remove(uid);
                }
            }
        }
    }
}

/// What a connection thread needs to answer a call. The daemon is behind the
/// same mutex every other thread uses.
pub struct Service {
    pub daemon: Arc<Mutex<crate::daemon::Daemon>>,
    /// The `WatchAlerts` subscribers; the daemon publishes to the same hub.
    pub watchers: Arc<crate::watch::WatchHub>,
    /// The open connections of `wheel` peers, capped (code scanning alert #60).
    pub conns: Arc<ConnSlots>,
    /// The kernel handle, for `Release` and `Kill`.
    pub kernel: Arc<Mutex<Box<dyn crate::kernel::Kernel>>>,
    /// Registers this thread as a waiter the drain makes room for (S5 §2.6).
    pub handover: Arc<crate::handover::Handover>,
    /// The daemon's own rules directory: what `LoadGeneration` reads when the
    /// call names neither `files` nor `dir`.
    pub rules_dir: std::path::PathBuf,
}

/// Bind the socket, replacing a stale one from a previous instance. Mode 0660
/// with the `wheel` group, so a `wheel` member can reach it at all (§10.1);
/// the `SO_PEERCRED` check is still what decides what they may call.
pub fn bind(path: &std::path::Path) -> std::io::Result<UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // A leftover socket file from a killed instance would make bind fail.
    if path.exists() {
        std::fs::remove_file(path)?;
    }
    let l = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    set_socket_group(path);
    Ok(l)
}

/// Give the socket away to the `wheel` group. Best effort: it needs root, and
/// a host with no `wheel` group leaves the socket root-only, which fails
/// closed — `sentinel` run by root still works.
fn set_socket_group(path: &std::path::Path) {
    let group_file = names::read("/etc/group").unwrap_or_default();
    let Some(gid) = wheel_gid(&group_file) else {
        return;
    };
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
        return;
    };
    // SAFETY: `c` is a NUL-terminated path that exists; -1 leaves the owner.
    unsafe {
        libc::chown(c.as_ptr(), u32::MAX, gid);
    }
}

/// Serve one connection until the peer goes away.
pub fn serve_conn(stream: UnixStream, svc: Arc<Service>) {
    if let Some(a) = admit(stream, &svc.conns) {
        serve_admitted(a, svc);
    }
}

/// A connection let in: its peer, and the slot it holds until it closes.
pub struct Admitted {
    stream: UnixStream,
    peer: Peer,
    _slot: ConnSlot,
}

/// Let a new connection in, on the accepting thread, before any thread is
/// made for it (code scanning alerts #60, #61, #65): a connection past
/// [`MAX_WHEEL_CONNS`] is sent an error frame and closed, costing no thread.
/// The frame is written without blocking -- a fresh socket's buffer takes it
/// -- so a client cannot hold up the accepting thread.
pub fn admit(stream: UnixStream, conns: &Arc<ConnSlots>) -> Option<Admitted> {
    let peer = peer_of(&stream).ok()?;
    let Some(slot) = conns.take(peer.uid) else {
        if stream.set_nonblocking(true).is_ok() {
            let _ = (&stream).write_all(&encode_error(
                "TooManyConnections",
                serde_json::json!({ "max": MAX_WHEEL_CONNS, "maxPerUser": MAX_CONNS_PER_UID }),
            ));
        }
        return None;
    };
    Some(Admitted {
        stream,
        peer,
        _slot: slot,
    })
}

/// Serve an admitted connection until it closes, times out or errs.
pub fn serve_admitted(a: Admitted, svc: Arc<Service>) {
    let limits = limits_for(&a.peer);
    let root = a.peer.uid == 0;
    serve_calls(
        a,
        &limits,
        |method, params| handle(method, params, &svc),
        |stream| stream_alerts(stream, &svc.watchers, WATCH_IDLE, root),
    );
}

/// Write all of `bytes`, taking at most `limit` in all when there is one: a
/// per-call timeout alone lets a client that reads a byte now and then hold
/// the write -- and its thread -- for as long as it likes.
pub fn write_within(
    stream: &mut UnixStream,
    bytes: &[u8],
    limit: Option<std::time::Duration>,
) -> std::io::Result<()> {
    let Some(limit) = limit else {
        return stream.write_all(bytes);
    };
    let start = std::time::Instant::now();
    let mut rest = bytes;
    while !rest.is_empty() {
        let left = limit
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or(std::io::ErrorKind::TimedOut)?;
        stream.set_write_timeout(Some(left))?;
        match stream.write(rest) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(n) => rest = &rest[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// The call loop of one admitted connection, within `limits`: `answer`
/// replies to one non-streaming call, `watch` serves `WatchAlerts` to the
/// end of the connection. The connection's slot is given back when this
/// returns.
///
/// Every frame it writes, a reply or an error, must be written within
/// `limits.write`: a client that stops reading is dropped at the first that
/// is not, and its thread and slot go with it (code scanning alert #83).
pub fn serve_calls(
    a: Admitted,
    limits: &ConnLimits,
    mut answer: impl FnMut(&str, &serde_json::Value) -> Vec<u8>,
    watch: impl FnOnce(&mut UnixStream),
) {
    let Admitted {
        mut stream,
        peer,
        _slot,
    } = a;
    // A timed-out read ends the connection like a hang-up does.
    if stream.set_read_timeout(limits.idle).is_err() {
        return;
    }
    let send = |stream: &mut UnixStream, frame: &[u8]| -> bool {
        write_within(stream, frame, limits.write).is_ok()
    };
    let mut pending: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = match stream.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        pending.extend_from_slice(&buf[..n]);
        let (frames, rest) = split_frames(&pending);
        pending = rest;
        if pending.len() > limits.max_pending {
            send(
                &mut stream,
                &encode_error(
                    "InvalidParameter",
                    serde_json::json!({"error": "frame too long"}),
                ),
            );
            return;
        }
        for frame in frames {
            let reply = match Call::parse(&frame) {
                None => encode_error(
                    "InvalidParameter",
                    serde_json::json!({"frame": String::from_utf8_lossy(&frame)}),
                ),
                Some(call) => match short_method(&call.method).map(|m| m.to_string()) {
                    None => encode_error(
                        "InterfaceNotFound",
                        serde_json::json!({"method": call.method}),
                    ),
                    Some(method) => {
                        if let Some(denied) = check_access(&method, &peer) {
                            denied
                        } else if method != "WatchAlerts" {
                            answer(&method, &call.parameters)
                        } else if let Some(e) = dispatch_watch_precheck(call.more) {
                            e
                        } else {
                            watch(&mut stream);
                            return;
                        }
                    }
                },
            };
            if !send(&mut stream, &reply) {
                return;
            }
        }
    }
}

/// How long a quiet `WatchAlerts` stream waits before checking that its
/// client is still there.
pub const WATCH_IDLE: std::time::Duration = std::time::Duration::from_secs(5);

/// How long one alert may take to write before a client that stopped reading
/// is given up on.
const WATCH_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Register a watcher and forward alerts until the client goes (code scanning
/// alert #50): a write that fails or times out, a hang-up noticed while no
/// alert comes, or the hub dropping a subscriber that fell behind. The thread
/// ends with it, and a client cannot hold one, or its queue, past that.
pub fn stream_alerts(
    stream: &mut UnixStream,
    hub: &crate::watch::WatchHub,
    idle: std::time::Duration,
    root: bool,
) {
    use std::sync::mpsc::RecvTimeoutError;
    let limit = Some(WATCH_WRITE_TIMEOUT);
    let Some(sub) = hub.subscribe(root) else {
        let _ = write_within(
            stream,
            &encode_error(
                "TooManyWatchers",
                serde_json::json!({ "max": crate::watch::MAX_WATCHERS }),
            ),
            limit,
        );
        return;
    };
    loop {
        match sub.rx.recv_timeout(idle) {
            Ok(a) => {
                if write_within(stream, &encode_watch_item(&a), limit).is_err() {
                    return;
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if peer_gone(stream) {
                    return;
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// The client has closed its end (or the socket failed), without reading
/// anything it may have sent.
fn peer_gone(stream: &UnixStream) -> bool {
    use std::os::fd::AsRawFd;
    let mut p = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLRDHUP,
        revents: 0,
    };
    // SAFETY: one initialised pollfd for a descriptor this stream owns; a zero
    // timeout never blocks.
    let n = unsafe { libc::poll(&mut p, 1, 0) };
    n > 0 && p.revents & (libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
}

/// Answer one non-streaming method against the live daemon.
fn handle(method: &str, params: &serde_json::Value, svc: &Arc<Service>) -> Vec<u8> {
    use crate::action;

    if !requires_root(method) {
        // It changes nothing: a read, mostly without the lock.
        return read_reply(method, params, &svc.daemon, &svc.handover);
    }
    let mut d = match svc.handover.lock(&svc.daemon) {
        Ok(d) => d,
        Err(_) => return encode_error("Internal", serde_json::json!({"error": "state poisoned"})),
    };

    match method {
        "Release" | "Kill" => {
            let id = params.get("id").and_then(|i| i.as_str()).unwrap_or("");
            let Some(q) = d.quarantines.take(id) else {
                return no_such_quarantine(id);
            };
            let mut k = match svc.kernel.lock() {
                Ok(k) => k,
                Err(_) => {
                    d.quarantines.insert(q);
                    return encode_error("Internal", serde_json::json!({"error": "kernel busy"}));
                }
            };
            let r = if method == "Release" {
                let mut unproven = Vec::new();
                let r = action::release(k.as_mut(), &q, &mut unproven);
                if !unproven.is_empty() {
                    d.report_unproven_release(&q, &unproven, k.wall_ms());
                }
                r
            } else {
                action::kill_quarantine(k.as_mut(), &q)
            };
            match r {
                Ok(()) => {
                    if method == "Kill" {
                        // A killed quarantine stays listed until its cgroup is
                        // gone, so put it back with the flag set, and record
                        // that, so a restart does not freeze it again.
                        let mut q = q;
                        q.killed = true;
                        q.deadline_ns = None;
                        d.record_quarantine(&q);
                        d.quarantines.insert(q);
                    } else {
                        d.forget_quarantine(id);
                    }
                    quarantine_result(Ok(()), id)
                }
                Err(e) => {
                    d.quarantines.insert(q);
                    quarantine_result(Err(e.to_string()), id)
                }
            }
        }
        "LoadGeneration" => {
            let generation = params
                .get("gen")
                .and_then(|g| g.as_str())
                .unwrap_or("")
                .to_string();
            let source = match load_source(params, &svc.rules_dir) {
                Ok(s) => s,
                Err(reply) => return reply,
            };
            let (config, commit) = match load_extras(params) {
                Ok(x) => x,
                Err(reply) => return reply,
            };
            load_generation_result(d.load_generation(
                &generation,
                &source,
                config.as_deref(),
                commit.as_deref(),
                svc.kernel.clone(),
            ))
        }
        other => encode_error("MethodNotFound", serde_json::json!({ "method": other })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_split_on_nul() {
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(br#"{"method":"A"}"#);
        buf.push(0);
        buf.extend_from_slice(br#"{"method":"B"}"#);
        buf.push(0);
        buf.extend_from_slice(br#"{"method":"partial"#);
        let (frames, rest) = split_frames(&buf);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0], br#"{"method":"A"}"#);
        assert_eq!(rest, br#"{"method":"partial"#);
    }

    #[test]
    fn a_reply_is_nul_terminated_json() {
        let out = encode_reply(&serde_json::json!({"ok": true}), false);
        assert_eq!(out.last(), Some(&0u8));
        let text = std::str::from_utf8(&out[..out.len() - 1]).unwrap();
        let v: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(v["parameters"]["ok"], true);
        assert!(v.get("continues").is_none());
    }

    #[test]
    fn a_streaming_reply_sets_continues() {
        let out = encode_reply(&serde_json::json!({}), true);
        let text = std::str::from_utf8(&out[..out.len() - 1]).unwrap();
        let v: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(v["continues"], true);
    }

    #[test]
    fn an_error_names_the_interface() {
        let out = encode_error("PermissionDenied", serde_json::json!({"method": "Release"}));
        let text = std::str::from_utf8(&out[..out.len() - 1]).unwrap();
        let v: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(v["error"], "io.aios.Sentinel.PermissionDenied");
        assert_eq!(v["parameters"]["method"], "Release");
    }

    #[test]
    fn the_method_name_is_stripped_of_the_interface_prefix() {
        assert_eq!(short_method("io.aios.Sentinel.Status"), Some("Status"));
        assert_eq!(short_method("org.varlink.service.GetInfo"), None);
        assert_eq!(short_method("Status"), None);
    }

    #[test]
    fn access_follows_peer_credentials() {
        let root = Peer {
            uid: 0,
            gid: 0,
            wheel: false,
        };
        let wheel = Peer {
            uid: 1000,
            gid: 998,
            wheel: true,
        };
        let user = Peer {
            uid: 1000,
            gid: 1000,
            wheel: false,
        };
        assert!(root.may_read() && root.may_write());
        assert!(wheel.may_read() && !wheel.may_write());
        assert!(!user.may_read() && !user.may_write());
    }

    #[test]
    fn wheel_membership_is_read_from_the_group_file() {
        let text = "root:x:0:\nwheel:x:998:alice,bob\nusers:x:100:\n";
        assert_eq!(wheel_gid(text), Some(998));
        assert!(wheel_members(text).contains(&"alice".to_string()));
        assert!(wheel_members(text).contains(&"bob".to_string()));
        assert_eq!(wheel_gid("root:x:0:\n"), None);
    }

    #[test]
    fn wheel_covers_both_primary_and_secondary_membership() {
        let group = "root:x:0:\nwheel:x:998:alice\nusers:x:100:\n";
        let passwd = "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n\
                      bob:x:1001:1001::/home/bob:/bin/bash\n";
        // Primary group is wheel.
        assert!(in_wheel(group, passwd, 1001, 998));
        // A secondary member, with a primary group of their own.
        assert!(in_wheel(group, passwd, 1000, 1000));
        // Neither.
        assert!(!in_wheel(group, passwd, 1001, 1001));
        // No wheel group at all.
        assert!(!in_wheel("root:x:0:\n", passwd, 1000, 1000));
    }

    #[test]
    fn an_unknown_method_is_an_interface_error() {
        let out = dispatch_read("Nonsense", &serde_json::json!({}), &ReadView::default());
        let v = decode(&out);
        assert_eq!(v["error"], "io.aios.Sentinel.MethodNotFound");
    }

    fn decode(out: &[u8]) -> serde_json::Value {
        serde_json::from_slice(&out[..out.len() - 1]).unwrap()
    }

    /// A store holding `n` alerts with ids `A00000`, `A00001`, ... (oldest first).
    fn stored(n: usize) -> (tempfile::TempDir, crate::alert::Store) {
        let dir = tempfile::tempdir().unwrap();
        let mut s = crate::alert::Store::open(dir.path()).unwrap();
        for i in 0..n {
            s.append(crate::alert::Alert {
                id: format!("A{i:05}"),
                ts: "2026-11-12T10:00:00.000Z".to_string(),
                rule: "r".to_string(),
                severity: "high".to_string(),
                action: "alert".to_string(),
                mode: "enforce".to_string(),
                outcome: "alerted".to_string(),
                event: serde_json::json!({}),
                ..Default::default()
            })
            .unwrap();
        }
        (dir, s)
    }

    fn source(s: &crate::alert::Store) -> ReadSource {
        ReadSource {
            status: None,
            quarantines: Vec::new(),
            store: Some(s.snapshot().map_err(|e| e.to_string())),
        }
    }

    fn ids(v: &ReadView) -> Vec<&str> {
        v.alerts.iter().map(|a| a.id.as_str()).collect()
    }

    /// Code scanning alert #71: a wheel user could have each of the read methods parse the
    /// whole store (up to ~320 MiB of JSON) into memory, on 32 connections at once. Each
    /// method now walks the store a record at a time and keeps only what it answers with,
    /// and a list holds at most MAX_LIST_ALERTS records, the newest.
    #[test]
    fn the_read_methods_keep_only_what_they_answer_with() {
        let (_dir, s) = stored(MAX_LIST_ALERTS + 5);
        let v = source(&s).view_for("ListAlerts", &serde_json::json!({}));
        assert_eq!(v.alerts.len(), MAX_LIST_ALERTS);
        assert_eq!(v.alerts[0].id, "A00005", "the newest are kept");
        let v = source(&s).view_for("ListAlerts", &serde_json::json!({"limit": 3}));
        assert_eq!(ids(&v), ["A01002", "A01003", "A01004"]);
        let v = source(&s).view_for("ListAlerts", &serde_json::json!({"limit": 1_000_000}));
        assert_eq!(v.alerts.len(), MAX_LIST_ALERTS);
        let v = source(&s).view_for("ListAlerts", &serde_json::json!({"limit": 0}));
        assert!(v.alerts.is_empty());
        let v = source(&s).view_for(
            "ListAlerts",
            &serde_json::json!({"minSeverity": "critical"}),
        );
        assert!(v.alerts.is_empty());

        let v = source(&s).view_for("GetAlert", &serde_json::json!({"id": "A00000"}));
        assert_eq!(ids(&v), ["A00000"]);
        let v = source(&s).view_for("GetAlert", &serde_json::json!({"id": "nope"}));
        assert!(v.alerts.is_empty());

        let v = source(&s).view_for("VerifyChain", &serde_json::json!({}));
        assert_eq!(v.chain, Ok(MAX_LIST_ALERTS + 5));
        assert!(v.alerts.is_empty(), "the chain walk keeps no record");
    }

    /// What `ListAlerts` answers for a store of these alerts: `(minute, id, first, number)`,
    /// with no first for one that is not a repeat. The ids are as ordered as ULIDs are.
    fn listed(
        alerts: &[(u32, &str, &str, u64)],
        params: serde_json::Value,
    ) -> (Vec<String>, serde_json::Value) {
        let dir = tempfile::tempdir().unwrap();
        let mut s = crate::alert::Store::open(dir.path()).unwrap();
        for (minute, id, first, number) in alerts {
            s.append(crate::alert::Alert {
                id: id.to_string(),
                ts: format!("2026-12-23T10:{minute:02}:00.000Z"),
                repeat_of: first.to_string(),
                repeat: *number,
                severity: "high".to_string(),
                event: serde_json::json!({}),
                ..Default::default()
            })
            .unwrap();
        }
        let view = source(&s).view_for("ListAlerts", &params);
        let reply = decode(&dispatch_read("ListAlerts", &params, &view))["parameters"].take();
        let ids = reply["alerts"].as_array().unwrap().iter();
        let ids = ids.map(|a| a["id"].as_str().unwrap().to_string()).collect();
        (ids, reply["times"].clone())
    }

    /// Three alerts, of which the first goes on while the others are raised.
    const THREE: [(u32, &str, &str, u64); 7] = [
        (0, "A1", "", 0),
        (1, "A2", "A1", 2),
        (1, "B1", "", 0),
        (2, "A3", "A1", 3),
        (3, "C1", "", 0),
        (3, "C2", "C1", 2),
        (4, "A4", "A1", 4),
    ];

    /// Spec 2026-12-23 alert grouping §6.1.
    #[test]
    fn a_grouped_list_has_each_alert_once_with_how_often_it_came() {
        use serde_json::json;
        let (ids, times) = listed(&THREE, json!({"grouped": true}));
        assert_eq!(ids, ["A1", "B1", "C1"]);
        assert_eq!(times, json!({"A1": 4, "C1": 2}));
        // The limit is on groups, and a late repeat does not bring back an older one.
        let (ids, times) = listed(&THREE, json!({"grouped": true, "limit": 2}));
        assert_eq!(
            (ids, times),
            (vec!["B1".into(), "C1".into()], json!({"C1": 2}))
        );
        let (ids, times) = listed(&THREE, json!({"grouped": true, "limit": 1}));
        assert_eq!((ids, times), (vec!["C1".into()], json!({"C1": 2})));
        let (ids, _) = listed(&THREE, json!({"grouped": true, "limit": 0}));
        assert!(ids.is_empty());
    }

    /// Spec §6.1: a group whose first alert is out of sight is there all the same.
    #[test]
    fn a_group_without_its_first_is_listed_by_its_earliest() {
        use serde_json::json;
        let since = json!({"grouped": true, "since": "2026-12-23T10:02:00.000Z"});
        let (ids, times) = listed(&THREE, since);
        assert_eq!(ids, ["A3", "C1"]);
        assert_eq!(times, json!({"A3": 4, "C1": 2}));
        // A single one says how many there were before it.
        let since = json!({"grouped": true, "since": "2026-12-23T10:04:00.000Z"});
        assert_eq!(listed(&THREE, since), (vec!["A4".into()], json!({"A4": 4})));
        // Pruned from the store, or never stored: the same.
        let (ids, times) = listed(&THREE[1..], json!({"grouped": true}));
        assert_eq!(ids, ["A2", "B1", "C1"]);
        assert_eq!(times, json!({"A2": 4, "C1": 2}));
    }

    /// Records any user can make huge must not make a list too long for its reader: then nothing
    /// was listed at all.
    #[test]
    fn a_list_holds_the_newest_that_fit_a_reply() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = crate::alert::Store::open(dir.path()).unwrap();
        for n in 1..=30u64 {
            s.append(crate::alert::Alert {
                id: format!("A{n:02}"),
                repeat_of: if n == 1 {
                    String::new()
                } else {
                    "A01".to_string()
                },
                repeat: if n == 1 { 0 } else { n },
                severity: "high".to_string(),
                message: "\u{1b}".repeat(150_000),
                event: serde_json::json!({}),
                ..Default::default()
            })
            .unwrap();
        }
        let ask = |params: serde_json::Value| {
            let view = source(&s).view_for("ListAlerts", &params);
            let reply = dispatch_read("ListAlerts", &params, &view);
            assert!(reply.len() < 9 << 20, "{} bytes", reply.len());
            assert_eq!(decode(&reply)["parameters"]["cut"] == true, view.cut);
            let ids: Vec<String> = ids(&view).iter().map(|i| i.to_string()).collect();
            (ids, view.times, view.cut)
        };
        // 0.9 MB each, in JSON. That some are missing is said.
        let last: Vec<String> = (22..=30).map(|n| format!("A{n:02}")).collect();
        for params in [serde_json::json!({"of": "A01"}), serde_json::json!({})] {
            let (ids, _, cut) = ask(params);
            assert_eq!((ids, cut), (last.clone(), true));
        }
        let (ids, times, cut) = ask(serde_json::json!({"grouped": true}));
        assert_eq!(
            (ids, times["A01"], cut),
            (vec!["A01".to_string()], 30, false)
        );
    }

    /// A few records with a deep chain, which any user can make, leave the others their room.
    #[test]
    fn a_grouped_list_leaves_out_what_makes_records_long() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = crate::alert::Store::open(dir.path()).unwrap();
        let telling = crate::alert::ProcRef {
            pid: 7,
            exe: "/tmp/telling".to_string(),
            ..Default::default()
        };
        for n in 0..30 {
            let above = crate::alert::ProcRef {
                exe: "\u{1b}".repeat(4_096),
                ..Default::default()
            };
            s.append(crate::alert::Alert {
                id: format!("A{n:02}"),
                severity: "high".to_string(),
                process: Some(telling.clone()),
                ancestors: if n == 0 { vec![] } else { vec![above; 40] },
                context: vec![serde_json::json!({"on": "exec", "exe": "/x"})],
                event: serde_json::json!({"on": "exec"}),
                ..Default::default()
            })
            .unwrap();
        }
        let v = source(&s).view_for("ListAlerts", &serde_json::json!({"grouped": true}));
        assert_eq!((v.alerts.len(), v.cut), (30, false), "the first one too");
        let a = &v.alerts[1];
        assert!(a.ancestors.is_empty() && a.context.is_empty());
        assert_eq!(a.process.as_ref(), Some(&telling));
        let v = source(&s).view_for("ListAlerts", &serde_json::json!({}));
        assert!(v.cut && v.alerts.iter().all(|a| a.ancestors.len() == 40));
    }

    #[test]
    fn one_alert_is_listed_with_its_repeats() {
        use serde_json::json;
        let (ids, times) = listed(&THREE, json!({"of": "A1"}));
        assert_eq!(ids, ["A1", "A2", "A3", "A4"]);
        assert!(times.is_null());
        assert_eq!(listed(&THREE, json!({"of": "B1"})).0, ["B1"]);
        assert!(listed(&THREE, json!({"of": "D1"})).0.is_empty());
    }

    /// A caller that knows nothing of groups gets what it always got.
    #[test]
    fn a_list_without_the_new_parameters_has_every_record() {
        use serde_json::json;
        for params in [
            json!({}),
            json!({"grouped": false}),
            json!({"grouped": "x"}),
        ] {
            let (ids, times) = listed(&THREE, params);
            assert_eq!(ids, THREE.map(|a| a.1));
            assert!(times.is_null());
        }
        assert_eq!(listed(&THREE, json!({"limit": 2})).0, ["C2", "A4"]);
    }

    /// Code scanning alert #71: however many connections ask, one store walk runs at a
    /// time, so the memory the read methods hold is that of one walk.
    #[test]
    fn store_walks_run_one_at_a_time() {
        use std::sync::mpsc;
        use std::time::Duration;
        let (_dir, s) = stored(3);
        let (first, second) = (source(&s), source(&s));
        let (inside_tx, inside_rx) = mpsc::channel();
        let (go_tx, go_rx) = mpsc::channel::<()>();
        let a = std::thread::spawn(move || {
            crate::alert::READ_HOOK.set(Some(Box::new(move || {
                inside_tx.send(()).unwrap();
                go_rx.recv().unwrap();
            })));
            first.view_for("VerifyChain", &serde_json::json!({})).chain
        });
        inside_rx.recv().unwrap();
        let (done_tx, done_rx) = mpsc::channel();
        let b = std::thread::spawn(move || {
            done_tx
                .send(second.view_for("VerifyChain", &serde_json::json!({})).chain)
                .unwrap();
        });
        assert!(
            done_rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "a second walk ran beside the first"
        );
        go_tx.send(()).unwrap();
        assert_eq!(a.join().unwrap(), Ok(3));
        assert_eq!(
            done_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
            Ok(3)
        );
        b.join().unwrap();
    }

    fn view_with_alerts() -> ReadView {
        let a = |id: &str, sev: &str, ts: &str| crate::alert::Alert {
            id: id.to_string(),
            ts: ts.to_string(),
            rule: "r".to_string(),
            severity: sev.to_string(),
            action: "alert".to_string(),
            mode: "enforce".to_string(),
            outcome: "alerted".to_string(),
            event: serde_json::json!({}),
            prev_hash: crate::alert::GENESIS.to_string(),
            ..Default::default()
        };
        ReadView {
            alerts: vec![
                a("A1", "low", "2026-11-12T10:00:00.000Z"),
                a("A2", "high", "2026-11-12T11:00:00.000Z"),
                a("A3", "critical", "2026-11-12T12:00:00.000Z"),
            ],
            ..ReadView::default()
        }
    }

    #[test]
    fn list_alerts_filters_by_severity() {
        let out = dispatch_read(
            "ListAlerts",
            &serde_json::json!({"minSeverity": "high"}),
            &view_with_alerts(),
        );
        let v = decode(&out);
        let ids: Vec<&str> = v["parameters"]["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, vec!["A2", "A3"]);
    }

    #[test]
    fn list_alerts_honours_since_and_limit() {
        let out = dispatch_read(
            "ListAlerts",
            &serde_json::json!({"since": "2026-11-12T10:30:00.000Z"}),
            &view_with_alerts(),
        );
        assert_eq!(
            decode(&out)["parameters"]["alerts"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        let out = dispatch_read(
            "ListAlerts",
            &serde_json::json!({"limit": 1}),
            &view_with_alerts(),
        );
        let v = decode(&out);
        let arr = v["parameters"]["alerts"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["id"], "A3", "a limit keeps the newest");
    }

    #[test]
    fn get_alert_finds_one_or_errors() {
        let out = dispatch_read(
            "GetAlert",
            &serde_json::json!({"id": "A2"}),
            &view_with_alerts(),
        );
        assert_eq!(decode(&out)["parameters"]["alert"]["id"], "A2");

        let out = dispatch_read(
            "GetAlert",
            &serde_json::json!({"id": "ZZ"}),
            &view_with_alerts(),
        );
        assert_eq!(decode(&out)["error"], "io.aios.Sentinel.NoSuchAlert");
    }

    #[test]
    fn a_non_root_peer_is_refused_a_write_method() {
        let wheel = Peer {
            uid: 1000,
            gid: 998,
            wheel: true,
        };
        assert!(requires_root("Release"));
        assert!(requires_root("Kill"));
        assert!(requires_root("LoadGeneration"));
        assert!(!requires_root("Status"));
        assert!(!wheel.may_write());
        let out = check_access("Release", &wheel).expect("refused");
        assert_eq!(decode(&out)["error"], "io.aios.Sentinel.PermissionDenied");
        assert!(check_access("Status", &wheel).is_none(), "but may read");
    }

    #[test]
    fn a_peer_with_no_access_is_refused_everything() {
        let user = Peer {
            uid: 1000,
            gid: 1000,
            wheel: false,
        };
        let out = check_access("Status", &user).expect("an error is produced");
        assert_eq!(decode(&out)["error"], "io.aios.Sentinel.PermissionDenied");
        assert!(check_access(
            "Status",
            &Peer {
                uid: 0,
                gid: 0,
                wheel: false
            }
        )
        .is_none());
    }

    #[test]
    fn load_generation_rejects_an_invalid_rule_set_and_keeps_the_old_one() {
        let out = load_generation_result(Err(vec![
            "default.toml: rule x: unknown predicate `nope`".to_string(),
        ]));
        let v = decode(&out);
        assert_eq!(v["error"], "io.aios.Sentinel.InvalidRules");
        assert!(
            v["parameters"]["errors"][0]
                .as_str()
                .unwrap()
                .contains("unknown predicate"),
            "the validation error is returned verbatim: {v}"
        );
    }

    #[test]
    fn load_source_prefers_files_over_dir() {
        use crate::daemon::RuleSource;
        let d = std::path::Path::new("/own");
        let p = serde_json::json!({"gen":"g","dir":"/x","files":{"a.toml":"t"}});
        match load_source(&p, d).unwrap() {
            RuleSource::Files(m) => assert_eq!(m["a.toml"], "t"),
            other => panic!("{other:?}"),
        }
        let p = serde_json::json!({"dir":"/x"});
        assert_eq!(
            load_source(&p, d).unwrap(),
            RuleSource::Dir("/x".into()),
            "dir is still a fallback"
        );
        assert_eq!(
            load_source(&serde_json::json!({}), d).unwrap(),
            RuleSource::Dir(d.to_path_buf())
        );
    }

    #[test]
    fn load_source_rejects_malformed_files() {
        let d = std::path::Path::new("/own");
        for files in [
            serde_json::json!(["a.toml"]),
            serde_json::json!("a.toml"),
            serde_json::json!({"a.toml": 3}),
        ] {
            let out = load_source(&serde_json::json!({ "files": files }), d).unwrap_err();
            let v = decode(&out);
            assert_eq!(v["error"], "io.aios.Sentinel.InvalidParameter");
            assert_eq!(v["parameters"]["parameter"], "files");
        }
    }

    #[test]
    fn load_extras_reads_config_and_commit() {
        let (c, m) = load_extras(&serde_json::json!({"config": "x = 1", "commit": "abc"})).unwrap();
        assert_eq!((c.as_deref(), m.as_deref()), (Some("x = 1"), Some("abc")));
        let (c, m) = load_extras(&serde_json::json!({"config": null})).unwrap();
        assert_eq!((c, m), (None, None));
        for bad in [
            serde_json::json!({"config": 3}),
            serde_json::json!({"commit": ["a"]}),
        ] {
            let v = decode(&load_extras(&bad).unwrap_err());
            assert_eq!(v["error"], "io.aios.Sentinel.InvalidParameter");
        }
        let v = decode(&load_extras(&serde_json::json!({"config": {"a": 1}})).unwrap_err());
        assert_eq!(v["parameters"]["parameter"], "config");
    }

    #[test]
    fn load_generation_reports_the_diff_on_success() {
        let out = load_generation_result(Ok(vec![
            "reverse-shell: action freeze -> kill".to_string(),
            "+ exec-shm".to_string(),
        ]));
        let v = decode(&out);
        assert_eq!(v["parameters"]["ok"], true);
        assert_eq!(v["parameters"]["changes"][1], "+ exec-shm");
    }

    fn an_alert(id: &str) -> Alert {
        Alert {
            id: id.to_string(),
            ts: String::new(),
            rule: "r".to_string(),
            severity: "high".to_string(),
            action: "alert".to_string(),
            mode: "enforce".to_string(),
            outcome: "alerted".to_string(),
            event: serde_json::json!({}),
            prev_hash: crate::alert::GENESIS.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn watch_alerts_streams_each_alert_with_continues() {
        let out = encode_watch_item(&an_alert("A1"));
        let v = decode(&out);
        assert_eq!(v["continues"], true, "a stream item always continues");
        assert_eq!(v["parameters"]["alert"]["id"], "A1");
    }

    #[test]
    fn watch_alerts_without_more_is_an_error() {
        let out = dispatch_watch_precheck(false);
        assert_eq!(
            decode(&out.unwrap())["error"],
            "io.aios.Sentinel.ExpectedMore",
            "WatchAlerts only makes sense with more: true"
        );
        assert!(dispatch_watch_precheck(true).is_none());
    }

    /// Run `stream_alerts` on one end of a socket pair; the other end is the client.
    fn watch_stream(
        hub: &std::sync::Arc<crate::watch::WatchHub>,
        idle: std::time::Duration,
    ) -> (UnixStream, std::sync::mpsc::Receiver<()>) {
        let (mut server, client) = UnixStream::pair().unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let theirs = hub.clone();
        std::thread::spawn(move || {
            stream_alerts(&mut server, &theirs, idle, false);
            let _ = done_tx.send(());
        });
        while hub.is_empty() {
            std::thread::yield_now();
        }
        (client, done_rx)
    }

    #[test]
    fn a_watch_stream_forwards_each_published_alert() {
        let hub = std::sync::Arc::new(crate::watch::WatchHub::new());
        let (mut client, _done) = watch_stream(&hub, std::time::Duration::from_secs(5));
        hub.publish(&an_alert("A7"));
        let mut buf = vec![0u8; encode_watch_item(&an_alert("A7")).len()];
        client.read_exact(&mut buf).unwrap();
        assert_eq!(buf, encode_watch_item(&an_alert("A7")));
    }

    fn wheel() -> Peer {
        Peer {
            uid: 1000,
            gid: 1000,
            wheel: true,
        }
    }

    fn root() -> Peer {
        Peer {
            uid: 0,
            gid: 0,
            wheel: false,
        }
    }

    /// Code scanning alert #60: `wheel` peers together hold at most
    /// `MAX_WHEEL_CONNS` connections; root still gets one; a closed one is
    /// given back at once.
    #[test]
    fn wheel_connections_are_capped_and_root_is_never_shut_out() {
        let slots = std::sync::Arc::new(ConnSlots::default());
        // Every one another user's, so no user reaches their own cap.
        let held: Vec<_> = (0..MAX_WHEEL_CONNS as u32)
            .map(|i| slots.take(60_000 + i).expect("a free slot"))
            .collect();
        assert!(slots.take(1000).is_none(), "every slot is taken");
        let r = slots.take(0).expect("root is not counted");
        assert_eq!(slots.wheel_in_use(), MAX_WHEEL_CONNS);
        drop(held);
        assert_eq!(slots.wheel_in_use(), 0);
        assert!(slots.take(1000).is_some());
        drop(r);
    }

    /// Code scanning alerts #61, #65: the cap is checked on the accepting
    /// thread, before any thread is made: a connection past it is refused
    /// with an error frame and closed, and holds nothing.
    #[test]
    fn a_connection_past_the_cap_is_refused_before_a_thread_is_made() {
        let slots = std::sync::Arc::new(ConnSlots::default());
        // The test runs as an unprivileged user: a `wheel`-class peer.
        let (server, client) = UnixStream::pair().unwrap();
        let admitted = admit(server, &slots).expect("a free slot");
        assert_eq!(slots.wheel_in_use(), 1);
        drop(admitted);
        assert_eq!(slots.wheel_in_use(), 0, "the slot goes with the connection");
        drop(client);

        let held: Vec<_> = (0..MAX_WHEEL_CONNS as u32)
            .map(|i| slots.take(60_000 + i).unwrap())
            .collect();
        let (server, mut client) = UnixStream::pair().unwrap();
        assert!(admit(server, &slots).is_none());
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        let text = String::from_utf8_lossy(&reply);
        assert!(
            text.contains("io.aios.Sentinel.TooManyConnections"),
            "{text}"
        );
        assert_eq!(slots.wheel_in_use(), MAX_WHEEL_CONNS);
        drop(held);
    }

    /// Code scanning alert #60: a `wheel` connection cannot sit idle forever or
    /// park a megabyte of unfinished frame; root's keep what they had.
    #[test]
    fn a_wheel_connection_has_an_idle_timeout_and_a_small_frame_limit() {
        assert_eq!(
            limits_for(&wheel()),
            ConnLimits {
                idle: Some(WHEEL_IDLE),
                max_pending: 64 << 10,
                write: Some(WHEEL_WRITE),
            }
        );
        assert_eq!(
            limits_for(&root()),
            ConnLimits {
                idle: None,
                max_pending: MAX_PENDING,
                write: None,
            }
        );
    }

    /// Code scanning alert #83: one `wheel` user holds at most
    /// `MAX_CONNS_PER_UID` of the slots, so another can still get in.
    #[test]
    fn one_wheel_user_cannot_take_every_slot() {
        let slots = std::sync::Arc::new(ConnSlots::default());
        let mine: Vec<_> = (0..MAX_CONNS_PER_UID)
            .map(|_| slots.take(1000).expect("a free slot"))
            .collect();
        assert!(slots.take(1000).is_none(), "1000 holds its share");
        let theirs = slots.take(1001).expect("another user still gets in");
        assert_eq!(slots.wheel_in_use(), MAX_CONNS_PER_UID + 1);
        drop(mine);
        assert!(slots.take(1000).is_some(), "a closed one is given back");
        drop(theirs);
    }

    /// Serve `server` (admitted as the test's own, unprivileged, user) on a
    /// thread, every reply being `reply`, each write limited to `write`.
    fn serve_with(
        slots: &std::sync::Arc<ConnSlots>,
        server: UnixStream,
        reply: Vec<u8>,
        write: std::time::Duration,
    ) -> std::sync::mpsc::Receiver<()> {
        let mut a = admit(server, slots).expect("a free slot");
        // A wheel peer whatever the test's user is: these tests are about the
        // write limit, and a user outside wheel (CI's runner) would get a short
        // access-denied error instead of `reply` and never fill the socket.
        a.peer.wheel = true;
        let limits = ConnLimits {
            write: Some(write),
            ..limits_for(&a.peer)
        };
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            serve_calls(a, &limits, |_, _| reply.clone(), |_| {});
            let _ = done_tx.send(());
        });
        done_rx
    }

    /// Code scanning alert #83: a client that makes calls and never reads the
    /// replies does not hold its thread, or its slot, past the write limit.
    #[test]
    fn a_client_that_never_reads_its_replies_is_dropped_and_frees_its_slot() {
        let slots = std::sync::Arc::new(ConnSlots::default());
        let (server, mut client) = UnixStream::pair().unwrap();
        // Far past what any socket buffer takes.
        let big = vec![b'x'; 8 << 20];
        let done = serve_with(&slots, server, big, std::time::Duration::from_millis(100));
        assert_eq!(slots.wheel_in_use(), 1);
        client
            .write_all(b"{\"method\":\"io.aios.Sentinel.Status\"}\0")
            .unwrap();
        assert!(
            done.recv_timeout(std::time::Duration::from_secs(5)).is_ok(),
            "the connection thread is still blocked writing its reply"
        );
        assert_eq!(slots.wheel_in_use(), 0, "the slot was given back");
        drop(client);
    }

    /// Code scanning alert #83: the error frames are writes too. A client that
    /// sends a run of bad frames and reads nothing is dropped at the first
    /// write that runs out of time, not tried again frame after frame.
    #[test]
    fn a_client_that_never_reads_its_error_frames_is_dropped() {
        let slots = std::sync::Arc::new(ConnSlots::default());
        let (server, mut client) = UnixStream::pair().unwrap();
        let done = serve_with(
            &slots,
            server,
            Vec::new(),
            std::time::Duration::from_millis(100),
        );
        // 20 000 bad frames: 40 KiB to send, megabytes of errors to answer.
        client.write_all(&b"x\0".repeat(20_000)).unwrap();
        assert!(
            done.recv_timeout(std::time::Duration::from_secs(5)).is_ok(),
            "the connection thread is still writing error frames"
        );
        assert_eq!(slots.wheel_in_use(), 0);
        drop(client);
    }

    /// Review of #50: once `wheel` peers hold every slot, another is refused
    /// with an error frame instead of a stream.
    #[test]
    fn a_watch_stream_past_the_cap_is_refused() {
        let hub = crate::watch::WatchHub::new();
        let _held: Vec<_> = (0..crate::watch::MAX_WATCHERS)
            .map(|_| hub.subscribe(false).unwrap())
            .collect();
        let (mut server, mut client) = UnixStream::pair().unwrap();
        stream_alerts(&mut server, &hub, std::time::Duration::from_secs(5), false);
        drop(server);
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).unwrap();
        let text = String::from_utf8_lossy(&reply);
        assert!(text.contains("io.aios.Sentinel.TooManyWatchers"), "{text}");
    }

    /// Code scanning alert #50: a client that hangs up on a quiet system does not
    /// leave its thread waiting for the next alert, however long that takes.
    #[test]
    fn a_watch_stream_ends_when_its_client_hangs_up_while_no_alert_comes() {
        let hub = std::sync::Arc::new(crate::watch::WatchHub::new());
        let (client, done) = watch_stream(&hub, std::time::Duration::from_millis(20));
        drop(client);
        assert!(
            done.recv_timeout(std::time::Duration::from_secs(5)).is_ok(),
            "the stream thread is still waiting"
        );
    }

    #[test]
    fn a_call_is_parsed_into_method_parameters_and_more() {
        let c = Call::parse(
            br#"{"method":"io.aios.Sentinel.GetAlert","parameters":{"id":"A1"},"more":true}"#,
        )
        .expect("parses");
        assert_eq!(c.method, "io.aios.Sentinel.GetAlert");
        assert_eq!(c.parameters["id"], "A1");
        assert!(c.more);

        assert!(Call::parse(b"not json").is_none());
    }

    #[test]
    fn a_call_without_parameters_defaults_to_an_empty_object() {
        let c = Call::parse(br#"{"method":"io.aios.Sentinel.Status"}"#).unwrap();
        assert!(c.parameters.is_object());
        assert!(!c.more);
    }

    #[test]
    fn the_socket_is_group_readable_so_wheel_can_reach_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/io.aios.Sentinel");
        let l = bind(&path).expect("binds");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660, "0660 plus the wheel group, not root-only");
        // Binding again over a leftover socket must work: a killed instance
        // leaves the file behind and systemd restarts us.
        drop(l);
        assert!(bind(&path).is_ok());
    }

    #[test]
    fn verify_chain_reports_the_count() {
        let v = ReadView {
            chain: Ok(12),
            ..ReadView::default()
        };
        let out = dispatch_read("VerifyChain", &serde_json::json!({}), &v);
        let r = decode(&out);
        assert_eq!(r["parameters"]["ok"], true);
        assert_eq!(r["parameters"]["records"], 12);

        let v = ReadView {
            chain: Err("record 3 hash mismatch".to_string()),
            ..ReadView::default()
        };
        let out = dispatch_read("VerifyChain", &serde_json::json!({}), &v);
        let r = decode(&out);
        assert_eq!(r["parameters"]["ok"], false);
        assert_eq!(r["parameters"]["error"], "record 3 hash mismatch");
    }
}
