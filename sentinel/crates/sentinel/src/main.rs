//! The `sentinel` CLI: status, alerts, explain, watch, quarantine, rules,
//! verify (spec §10.2).

mod client;
mod explain;
mod guide;
mod state;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

use client::{alert_line, group_id, json_text, number, since_to_ts, times, Client, SOCKET_PATH};

#[derive(Parser)]
#[command(about = "AIOS Sentinel control and inspection")]
struct Cli {
    /// The daemon's varlink socket.
    #[arg(long, default_value = SOCKET_PATH, global = true)]
    socket: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Programs, heartbeat, lockdown, rules, quarantines.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Recent alerts, at most the last thousand. One that came again and again
    /// is one line, with how often (×74, or ×800+ for at least so many).
    Alerts {
        #[arg(long)]
        since: Option<String>,
        #[arg(long = "min")]
        min_severity: Option<String>,
        #[arg(long)]
        limit: Option<u64>,
        /// Each time an alert came, as far as stored, on a line of its own.
        #[arg(long)]
        all: bool,
        /// The alert ID and every time it came again.
        #[arg(long, value_name = "ID")]
        of: Option<String>,
        /// The same in full, as JSON.
        #[arg(long)]
        json: bool,
    },
    /// What happened, what it means and what to do: one alert in words, the
    /// newest without an id.
    Explain { id: Option<String> },
    /// One alert in full.
    Show { id: String },
    /// Stream alerts as they are raised, each once.
    Watch,
    /// Quarantines.
    #[command(subcommand)]
    Quarantine(QuarantineCmd),
    /// Rules.
    #[command(subcommand)]
    Rules(RulesCmd),
    /// Check the whole alert chain.
    Verify,
    /// Send the daemon the `*.toml` files in DIR as generation GEN (root).
    /// What `aios apply` does after a commit; use it to reload by hand.
    LoadGeneration {
        /// The generation name, e.g. gen-0007.
        gen: String,
        /// A directory of rule files; they are read here and sent, not named.
        dir: std::path::PathBuf,
        /// The rendered sentinel.toml for this generation. A change that only
        /// tightens takes effect at once, every other after a reboot into it.
        #[arg(long)]
        config: Option<std::path::PathBuf>,
        /// The manifest commit, named in the config-changed alert.
        #[arg(long)]
        commit: Option<String>,
    },
}

#[derive(Subcommand)]
enum QuarantineCmd {
    List,
    /// Thaw a quarantine and restore its processes (root).
    Release {
        id: String,
    },
    /// Kill a quarantined process tree (root).
    Kill {
        id: String,
    },
}

#[derive(Subcommand)]
enum RulesCmd {
    /// The rules the daemon has loaded.
    List,
    /// Validate a rule directory offline, like `aios plan` does.
    Check { dir: std::path::PathBuf },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    // `rules check` is offline: it never touches the daemon (spec §10.2).
    if let Cmd::Rules(RulesCmd::Check { dir }) = &cli.cmd {
        return rules_check(dir);
    }

    let mut c = Client::connect(&cli.socket)?;
    match cli.cmd {
        Cmd::Status { json } => {
            let p = c.call("Status", serde_json::json!({}))?;
            let s = p.get("status").cloned().unwrap_or_default();
            if json {
                println!("{}", json_text(&s)?);
            } else {
                print_status(&s);
            }
        }
        Cmd::Alerts {
            since,
            min_severity,
            limit,
            all,
            of,
            json,
        } => {
            let mut params = serde_json::Map::new();
            if let Some(s) = since {
                match since_to_ts(&s, now_ms()) {
                    Some(ts) => {
                        params.insert("since".to_string(), ts.into());
                    }
                    None => bail!("--since {s:?} is not a duration (1h, 30m, 2d) or a timestamp"),
                }
            }
            if let Some(m) = min_severity {
                params.insert("minSeverity".to_string(), m.into());
            }
            if let Some(l) = limit {
                params.insert("limit".to_string(), l.into());
            }
            let limited = params.contains_key("limit");
            let grouped = !(all || json || of.is_some());
            if grouped {
                params.insert("grouped".to_string(), true.into());
            }
            if let Some(id) = of {
                let p = c.call("GetAlert", serde_json::json!({ "id": id }))?;
                params.insert("of".to_string(), group_id(&p["alert"]).into());
            }
            let p = c.call("ListAlerts", serde_json::Value::Object(params))?;
            let alerts = list(&p, "alerts");
            if p["cut"] == true && !limited {
                eprintln!("(older alerts are not listed: --since and --min ask for fewer)");
            }
            if json {
                println!("{}", json_text(&serde_json::Value::Array(alerts))?);
            } else if alerts.is_empty() {
                println!("no alerts");
            } else {
                for a in &alerts {
                    let how_often = if grouped {
                        let id = a["id"].as_str().unwrap_or("");
                        times(p["times"][id].as_u64().unwrap_or(1))
                    } else {
                        number(a)
                    };
                    println!("{}", alert_line(a, &how_often));
                }
            }
        }
        Cmd::Explain { id } => {
            let id = match id {
                Some(id) => id,
                None => {
                    let newest = serde_json::json!({ "limit": 1, "grouped": true });
                    let newest = list(&c.call("ListAlerts", newest)?, "alerts").pop();
                    let Some(newest) = newest else {
                        println!("no alerts");
                        return Ok(());
                    };
                    explain::text(&newest, "id").to_string()
                }
            };
            let alert = c.call("GetAlert", serde_json::json!({ "id": id }))?["alert"].take();
            let of = serde_json::json!({ "of": group_id(&alert) });
            let mut group = list(&c.call("ListAlerts", of)?, "alerts");
            if group.iter().all(|a| a["id"] != alert["id"]) {
                // Its records are too long for one list: this one is in none.
                group.insert(0, alert);
            }
            let quarantines = list(
                &c.call("ListQuarantine", serde_json::json!({}))?,
                "quarantines",
            );
            let here = state::ThisMachine {
                same_pids: c.same_pids(),
            };
            // One told in the hour before the alert was still going on, or has only just ended.
            const AN_HOUR: u64 = 60 * 60 * 1000;
            let at = |a: &serde_json::Value| {
                sentinel_rules::record::parse_ts(explain::text(a, "ts")).unwrap_or(0)
            };
            let floods = serde_json::json!({ "rule": "alert-flood" });
            let floods = list(&c.call("ListAlerts", floods)?, "alerts");
            let flooded = floods
                .iter()
                .any(|f| f["event"]["rule"] == group[0]["rule"] && at(f) + AN_HOUR > at(&group[0]));
            let page = explain::explain(&group, &quarantines, &here, now_ms(), width(), flooded);
            print!("{page}");
        }
        Cmd::Show { id } => {
            let p = c.call("GetAlert", serde_json::json!({ "id": id }))?;
            println!(
                "{}",
                json_text(&p.get("alert").cloned().unwrap_or_default())?
            );
        }
        Cmd::Watch => {
            // The groups a line was printed for.
            let mut told = std::collections::HashSet::new();
            c.call_more("WatchAlerts", serde_json::json!({}), |p| {
                if let Some(a) = p.get("alert") {
                    if told.insert(group_id(a).to_string()) {
                        println!("{}", alert_line(a, &number(a)));
                    }
                }
            })?;
        }
        Cmd::Quarantine(QuarantineCmd::List) => {
            let p = c.call("ListQuarantine", serde_json::json!({}))?;
            let qs = p
                .get("quarantines")
                .and_then(|q| q.as_array())
                .cloned()
                .unwrap_or_default();
            if qs.is_empty() {
                println!("no quarantines");
            }
            for q in qs {
                println!(
                    "{:<26}  root pid {:<7}  {} pid(s){}",
                    q.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                    q.get("rootPid").and_then(|v| v.as_u64()).unwrap_or(0),
                    q.get("pids")
                        .and_then(|v| v.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0),
                    if q.get("killed").and_then(|v| v.as_bool()) == Some(true) {
                        "  (killed)"
                    } else {
                        ""
                    }
                );
            }
        }
        Cmd::Quarantine(QuarantineCmd::Release { id }) => {
            c.call("Release", serde_json::json!({ "id": id }))?;
            println!("released {id}");
        }
        Cmd::Quarantine(QuarantineCmd::Kill { id }) => {
            c.call("Kill", serde_json::json!({ "id": id }))?;
            println!("killed {id}");
        }
        Cmd::Rules(RulesCmd::List) => {
            let p = c.call("Status", serde_json::json!({}))?;
            let s = p.get("status").cloned().unwrap_or_default();
            println!(
                "{} kernel rule(s), {} user-space rule(s), generation {}",
                s.get("kernelRules").and_then(|v| v.as_u64()).unwrap_or(0),
                s.get("userRules").and_then(|v| v.as_u64()).unwrap_or(0),
                s.get("generation").and_then(|v| v.as_str()).unwrap_or("-")
            );
        }
        Cmd::Rules(RulesCmd::Check { .. }) => unreachable!("handled above"),
        Cmd::LoadGeneration {
            gen,
            dir,
            config,
            commit,
        } => {
            let files = sentinel_client::read_rule_files(&dir)?;
            let mut params = serde_json::json!({ "gen": gen, "files": files });
            if let Some(path) = config {
                let text = std::fs::read_to_string(&path)
                    .with_context(|| format!("cannot read {}", path.display()))?;
                params["config"] = text.into();
            }
            if let Some(commit) = commit {
                params["commit"] = commit.into();
            }
            let p = c.call("LoadGeneration", params)?;
            let changes = p
                .get("changes")
                .and_then(|c| c.as_array())
                .cloned()
                .unwrap_or_default();
            if changes.is_empty() {
                println!("no rule changes");
            }
            for ch in changes.iter().filter_map(|c| c.as_str()) {
                println!("{ch}");
            }
        }
        Cmd::Verify => {
            let p = c.call("VerifyChain", serde_json::json!({}))?;
            if p.get("ok").and_then(|o| o.as_bool()) == Some(true) {
                println!(
                    "alert chain is intact ({} record(s))",
                    p.get("records").and_then(|r| r.as_u64()).unwrap_or(0)
                );
            } else {
                bail!(
                    "alert chain is broken: {}",
                    p.get("error").and_then(|e| e.as_str()).unwrap_or("unknown")
                );
            }
        }
    }
    Ok(())
}

/// The list `key` of a reply's parameters.
fn list(p: &serde_json::Value, key: &str) -> Vec<serde_json::Value> {
    p.get(key)
        .and_then(|l| l.as_array())
        .cloned()
        .unwrap_or_default()
}

/// The columns of the terminal on stdout; a page's own when it is none.
fn width() -> usize {
    // SAFETY: plain data; all-zero is a valid value.
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: `size` is a valid out-pointer for this request.
    let r = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) };
    match size.ws_col {
        columns if r == 0 && columns > 0 => columns.into(),
        _ => sentinel_rules::words::WIDTH,
    }
}

/// The wall clock, in ms since the epoch.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// One `Status` field as plain text. `Value`'s own `Display` is JSON, so it
/// would print `health "ok"` with the quotes, and a list as `["exec","bpf"]`.
fn field(s: &serde_json::Value, key: &str) -> String {
    match s.get(key) {
        None | Some(serde_json::Value::Null) => "-".to_string(),
        Some(serde_json::Value::String(v)) => v.clone(),
        Some(serde_json::Value::Array(a)) => a
            .iter()
            .map(|v| match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join(", "),
        Some(other) => other.to_string(),
    }
}

fn print_status(s: &serde_json::Value) {
    let g = |k: &str| field(s, k);
    println!("version        {}", g("version"));
    println!("health         {}", g("health"));
    println!("programs       {}", g("programs"));
    println!("heartbeat age  {} ms", g("heartbeatAgeMs"));
    println!("lockdown       {}", g("lockdownActive"));
    println!(
        "rules          {} kernel, {} user",
        g("kernelRules"),
        g("userRules")
    );
    println!("generation     {}", g("generation"));
    println!("ring drops     {}", g("drops"));
    println!("quarantines    {}", g("quarantines"));
    println!("dns monitor    {}", g("dnsMonitor"));
    if let Some(e) = s.get("storeError").and_then(|e| e.as_str()) {
        println!("store error    {e}");
    }
    if let Some(w) = s.get("trustWarning").and_then(|w| w.as_str()) {
        println!("trust warning  {w}");
    }
}

/// Offline validation: the same load + validate + `compile_all` that sentineld runs.
fn rules_check(dir: &std::path::Path) -> Result<()> {
    match sentinel_rules::load_dir(dir) {
        Ok(rules) => match sentinel_rules::matcher::compile_all(&rules) {
            Ok((tables, user)) => {
                println!(
                    "{} rule(s) valid: {} kernel, {} user-space",
                    rules.len(),
                    tables.rules.len(),
                    user.len()
                );
                Ok(())
            }
            Err(errs) => {
                for e in &errs {
                    eprintln!("{e}");
                }
                bail!("{} rule(s) do not compile", errs.len())
            }
        },
        Err(errs) => {
            for e in &errs {
                eprintln!("{e}");
            }
            bail!("{} problem(s) in {}", errs.len(), dir.display())
        }
    }
}
