use crate::cli::{Command, EnrollCommand, GenCommand, HomeCommand, KeysCommand};
use crate::context::{Context, MANIFEST_FILE};
use crate::failure::Failure;
use crate::passphrase;
use aios_ask::{NoPick, Topic};
use aios_exec::{apply, keystore, ops, run_ok, ApplyCtx, Cmd, Mode};
use aios_fix::client::{NoGuard, Prompt};
use aios_fix::{Repair, Reply, Request};
use aios_gen::GenId;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub fn run(command: Command) -> Result<(), Failure> {
    let cx = Context::new()?;
    if let Command::Ask {
        question,
        get_model: false,
        check_model,
    } = &command
    {
        return match check_model {
            Some(file) => Ok(aios_ask::check_model(file, &aios_ask::MODEL, 0)?),
            None => ask(&cx, question),
        };
    }
    if let Command::Fix { repair, log: false } = &command {
        return fix(&cx, repair);
    }
    cx.require_root()?;
    if command.needs_private_mounts() {
        cx.private_mounts()?;
    }
    match command {
        // A question was answered above: it needs no root.
        Command::Ask { .. } => get_model(&cx),
        // A repair was asked for above: the guard is root, not this.
        Command::Fix { .. } => fix_log(&cx),
        Command::Plan => plan(&cx),
        Command::Apply { yes, upgrade } => apply_cmd(&cx, yes, upgrade),
        Command::Status => status(&cx),
        Command::Gen {
            command: GenCommand::List,
        } => gen_list(&cx),
        Command::Rollback { gen, force } => rollback(&cx, gen, force),
        Command::Gc { keep } => gc(&cx, keep),
        Command::Passwd { user } => passwd(&cx, &user),
        Command::Secureboot {
            command: EnrollCommand::Enroll,
        } => secureboot_enroll(&cx),
        Command::Tpm {
            command: EnrollCommand::Enroll,
        } => tpm_enroll(&cx),
        Command::Keys {
            command: KeysCommand::Seal { from, store },
        } => {
            let _lock = cx.lock(true)?;
            let pass = passphrase::read("Signing passphrase: ")?;
            keystore::seal(cx.runner(), &store, &pass, &from)?;
            println!("signing keys sealed in {}", store.display());
            Ok(())
        }
        Command::Keys {
            command: KeysCommand::Passwd,
        } => {
            let _lock = cx.lock(true)?;
            keystore::change_passphrase(cx.runner(), &cx.layout.keystore)?;
            println!("signing passphrase changed");
            Ok(())
        }
        Command::Home {
            command: HomeCommand::Bind,
        } => home_bind(),
        Command::Bootstrap {
            target,
            esp,
            manifest,
            luks_uuid,
            keys,
        } => bootstrap(cx, &target, esp, &manifest, luks_uuid, &keys),
    }
}

/// The list `aios ask` prints without a question.
fn topics() -> String {
    let rows = Topic::ALL.map(|t| format!("\n  {:<12} {}", t.name(), t.about()));
    format!("Topics, for `aios ask TOPIC`:{}", rows.concat())
}

/// How long a question waits for the model, which may have to be read from the disk first.
const MODEL_PATIENCE: Duration = Duration::from_secs(90);

/// `aios ask` (spec 2026-12-26 §3): a topic, a question the local model finds topics for, or
/// the list of them.
fn ask(cx: &Context, question: &[String]) -> Result<(), Failure> {
    let first = question.first().and_then(|w| Topic::from_name(w));
    let picked = match (question, first) {
        ([], _) => {
            println!("{}", topics());
            return Ok(());
        }
        ([_], Some(topic)) => vec![topic],
        _ => pick(cx, &question.join(" "), first)?,
    };
    if question.len() > 1 {
        let names: Vec<&str> = picked.iter().map(|t| t.name()).collect();
        println!("Looked at: {}\n", names.join(", "));
    }
    let machine = cx.machine();
    let mut shown = false;
    for (at, topic) in picked.into_iter().enumerate() {
        let report = aios_ask::look(&machine, topic, question);
        print!("{}{report}", if at == 0 { "" } else { "\n" });
        shown |= report.shows_something();
    }
    if shown {
        Ok(())
    } else {
        Err(Failure::op("aios: nothing could be checked"))
    }
}

/// The topics the model finds for `question`. Without the model a question that starts with
/// the name of a topic, `first`, still shows that one.
fn pick(cx: &Context, question: &str, first: Option<Topic>) -> Result<Vec<Topic>, Failure> {
    let failed = |why: &str| Failure::op(format!("aios: {why}\n\n{}", topics()));
    say_wait();
    match (
        aios_ask::pick(&cx.model_socket, question, MODEL_PATIENCE),
        first,
    ) {
        (Ok(picked), _) if picked.is_empty() => Err(failed("no topic fits this question")),
        (Ok(picked), _) => Ok(picked),
        (Err(NoPick::Off), Some(topic)) => Ok(vec![topic]),
        (Err(no), _) => Err(failed(&no_model(no))),
    }
}

fn say_wait() {
    if io::stderr().is_terminal() {
        eprintln!("Looking for what fits (the first question takes longer) ...");
    }
}

/// Why the model did not pick.
fn no_model(no: NoPick) -> String {
    match no {
        NoPick::Off => "questions in your own words need the local AI model, which is not \
                        running. To turn it on:\n  \
                        1. add to /persist/aios/config/manifest.toml:  [ask]\n     \
                        and below it:                                model = true\n  \
                        2. run0 aios ask --get-model   (downloads 2.7 GB)\n  \
                        3. run0 aios apply, then restart"
            .to_string(),
        NoPick::Refused => {
            "only root and administrators (wheel) may ask the local model".to_string()
        }
        NoPick::Failed(why) => why,
    }
}

/// `aios fix` (spec 2026-12-27): ask the guard for a repair, or for what is possible now.
fn fix(cx: &Context, words: &[String]) -> Result<(), Failure> {
    if let Some(repair) = Repair::from_words(words) {
        return repair_it(cx, repair);
    }
    let (offers, problems) = match ask_guard(cx, Request::List)? {
        Reply::Possible { offers, problems } => (offers, problems),
        _ => return Err(Failure::op("aios: the guard's answer is not understood")),
    };
    if words.is_empty() {
        print_offers(&offers, &problems);
        return Ok(());
    }
    // `restart nftables` is a repair there is none of, not a description of a problem.
    if words.len() <= 2 && ["restart", "network", "usb"].contains(&words[0].as_str()) {
        return Err(Failure::op(
            "aios: no such repair; `aios fix` lists what is possible now",
        ));
    }
    say_wait();
    let problem = words.join(" ");
    let chosen = crate::choose::choose(&cx.model_socket, &problem, &offers, MODEL_PATIENCE)
        .map_err(|no| {
            let why = no_model(no);
            Failure::op(format!(
                "aios: {why}\n\n`aios fix` lists what is possible now"
            ))
        })?;
    let Some(offer) = chosen else {
        return Err(Failure::op(
            "aios: none of the repairs that are possible now fits this; `aios fix` lists them, \
             `aios ask` may show what is wrong",
        ));
    };
    // The model may be wrong, and root is asked for no password.
    println!("{}", aios_exec::escape_unprintable(&offer.prompt()));
    if !confirm()? {
        return Err(Failure::op("aios: nothing was done"));
    }
    repair_it(cx, offer.repair)
}

fn repair_it(cx: &Context, repair: Repair) -> Result<(), Failure> {
    // Root is not asked, and without a terminal only a desktop can ask.
    let here = io::stdin().is_terminal() && !rustix::process::geteuid().is_root();
    let prompt = here.then(Prompt::start);
    let reply = ask_guard(cx, Request::Do(repair));
    drop(prompt);
    let clean = aios_exec::escape_unprintable;
    match reply? {
        Reply::Done(what) => {
            println!("{}", clean(&what));
            Ok(())
        }
        Reply::Refused(why) => Err(Failure::op(format!(
            "aios: nothing was done: {}",
            clean(&why)
        ))),
        Reply::Failed(why) => Err(Failure::op(format!("aios: it failed: {}", clean(&why)))),
        Reply::Possible { .. } => Err(Failure::op("aios: the guard's answer is not understood")),
    }
}

fn ask_guard(cx: &Context, request: Request) -> Result<Reply, Failure> {
    aios_fix::client::ask(&cx.guard_socket, request).map_err(|no| match no {
        NoGuard::Off => Failure::op(
            "aios: repairs are not turned on. To turn them on:\n  \
             1. add \"aios-guard.socket\" to `enable` in the [services] of \
             /persist/aios/config/manifest.toml\n  \
             2. run0 aios apply, then restart",
        ),
        NoGuard::Refused => {
            Failure::op("aios: only root and administrators (wheel) may ask for a repair")
        }
        NoGuard::Failed(why) => {
            Failure::op(format!("aios: {}", aios_exec::escape_unprintable(&why)))
        }
    })
}

fn print_offers(offers: &[aios_fix::Offer], problems: &[String]) {
    let clean = |text: &str| aios_exec::escape_unprintable(text);
    println!(
        "Possible now:{}",
        if offers.is_empty() { " nothing" } else { "" }
    );
    for offer in offers {
        println!("  aios fix {}", offer.repair.words());
        println!("      {}", clean(&offer.what));
        if let Some(warning) = &offer.warning {
            println!("      Careful: {}", clean(warning));
        }
    }
    for problem in problems {
        println!("Could not check: {}", clean(problem));
    }
    println!(
        "\nEach asks for an administrator's password. `run0 aios fix --log` shows what was done."
    );
}

/// `aios fix --log` (spec 2026-12-27 §5).
fn fix_log(cx: &Context) -> Result<(), Failure> {
    let path = &cx.guard_log;
    let text = match std::fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            println!("no repair was asked for yet");
            return Ok(());
        }
        Err(e) => return Err(Failure::op(format!("aios: {}: {e}", path.display()))),
    };
    let (entries, problems) = aios_fix::log::check(&text);
    for e in &entries {
        let event = format!("{:?}", e.event).to_lowercase();
        let line = format!("{}  {event:<8}  user {}  {}", e.at, e.uid, e.what);
        let detail = if e.detail.is_empty() {
            String::new()
        } else {
            format!(" [{}]", e.detail)
        };
        println!("{}", aios_exec::escape_unprintable(&(line + &detail)));
    }
    if text.len() as u64 >= aios_fix::log::FULL {
        println!(
            "The log is full: what was refused since is only in the journal (`journalctl _UID=0 \
             -t aios-guard`)."
        );
    }
    if problems.is_empty() {
        println!("{} entries, none changed", entries.len());
        Ok(())
    } else {
        // A line that was changed can hold anything.
        let problems: Vec<String> = problems
            .iter()
            .map(|p| aios_exec::escape_unprintable(p))
            .collect();
        Err(Failure::op(format!(
            "aios: the log was changed or damaged; the journal has a copy (`journalctl \
             _UID=0 -t aios-guard`):\n  {}",
            problems.join("\n  ")
        )))
    }
}

/// `aios ask --get-model` (spec 2026-12-26 §6).
fn get_model(cx: &Context) -> Result<(), Failure> {
    let dir = cx.layout.persist.join("aios/models");
    if aios_ask::get_model(cx.runner(), &dir, &aios_ask::MODEL)? {
        // One that turned another file down runs on for a while. Not running is fine too.
        let _ = cx
            .runner()
            .run(&Cmd::new("systemctl").args(["stop", "aios-model.service"]));
        println!("the model is in {}", dir.display());
    } else {
        println!("the model is there already");
    }
    // The socket's condition was false at boot, when the file was not there yet.
    let systemctl = |args: [&str; 2]| cx.runner().run(&Cmd::new("systemctl").args(args));
    let enabled = systemctl(["is-enabled", aios_manifest::MODEL_UNIT])?;
    if enabled.stdout_text().trim() == "enabled" {
        let start = Cmd::new("systemctl").args(["start", aios_manifest::MODEL_UNIT]);
        run_ok(cx.runner(), &start)?;
        println!("ready: aios ask why is it so slow");
    } else {
        println!(
            "to use it, set `model = true` in the manifest's [ask], run `aios apply` and restart"
        );
    }
    Ok(())
}

/// `aios home bind` (base ISO spec §4.4): each displaced object is a warning, each target
/// left unbound an error; the unit fails if any is, and the boot goes on, but each user
/// with a target left unbound can't log in until a run binds them all (code scanning
/// alert #95). A run that can't read the targets refuses every user but root.
fn home_bind() -> Result<(), Failure> {
    use aios_exec::home;
    let access = std::path::Path::new(home::ACCESS_FILE);
    let refuse_all = |why: String| match home::write_access(access, home::REFUSE_ALL) {
        Ok(()) => Failure::op(format!("{why}; every login but root's is refused")),
        Err(e) => Failure::op(format!("{why}; cannot write {}: {e}", home::ACCESS_FILE)),
    };
    let text = std::fs::read_to_string(home::TARGETS_FILE)
        .map_err(|e| refuse_all(format!("aios: cannot read {}: {e}", home::TARGETS_FILE)))?;
    let targets = home::parse_targets(&text).map_err(|e| refuse_all(format!("aios: {e}")))?;
    let r = home::bind_all(&home::Roots::system(), &targets, &home::RealMounter);
    if let Err(e) = home::write_access(access, &home::access_rules(&r.refused)) {
        return Err(refuse_all(format!(
            "aios: home: cannot write {}: {e}",
            home::ACCESS_FILE
        )));
    }
    for line in &r.done {
        println!("aios: home: {line}");
    }
    for line in &r.displaced {
        eprintln!("aios: home: warning: displaced {line}");
    }
    for (target, why) in &r.failed {
        eprintln!("aios: home: {target}: not bound: {why}");
    }
    for user in &r.refused {
        eprintln!("aios: home: {user} cannot log in until every managed path is bound");
    }
    if r.failed.is_empty() {
        Ok(())
    } else {
        Err(Failure::op(format!(
            "aios: home: {} of {} managed path(s) not bound",
            r.failed.len(),
            targets.len()
        )))
    }
}

fn plan(cx: &Context) -> Result<(), Failure> {
    let _lock = cx.lock(false)?;
    let manifest = cx.load_manifest()?;
    let facts = cx.facts(None)?;
    let plan = ops::plan(
        cx.runner(),
        &cx.layout,
        &cx.layout.config,
        &manifest,
        &facts,
        SystemTime::now(),
    )?;
    print!("{plan}");
    Ok(())
}

/// Show the plan, confirm and build. "no changes" ends here unless `upgrade`: then the
/// same manifest is built again, which upgrades every package (`pacman -Syu`). The plan, the
/// build and the commit all come from the manifest tree fixed at the start, so an edit made
/// while the question waits is left for the next apply.
fn apply_cmd(cx: &Context, yes: bool, upgrade: bool) -> Result<(), Failure> {
    let _lock = cx.lock(true)?;
    let (tree, manifest) = cx.freeze_manifest(MANIFEST_FILE.as_ref())?;
    let facts = cx.facts(None)?;
    let booted = cx.booted()?;
    let plan = ops::plan(
        cx.runner(),
        &cx.layout,
        &tree.dir,
        &manifest,
        &facts,
        SystemTime::now(),
    )?;
    print!("{plan}");
    if plan.is_empty() {
        if !upgrade {
            return Ok(());
        }
        println!("upgrading: no manifest changes");
    }
    if !yes && !confirm()? {
        return Err(Failure::op("aios: aborted"));
    }
    // The signing keys (spec 2026-12-18 §3.2): unlocked before anything is mounted, so a
    // wrong passphrase costs nothing; the tmpfs goes when `keys` is dropped.
    let keys = unlock(cx)?;
    let outcome = apply(&ApplyCtx {
        runner: cx.runner(),
        layout: &cx.layout,
        tree: &tree,
        manifest: &manifest,
        facts: &facts,
        now: SystemTime::now(),
        mode: Mode::Apply { booted },
        trusted_uid: cx.trusted_uid(),
        keys: keys.dir(),
    })?;
    note(&outcome.notices);
    warn(&outcome.warnings);
    if outcome.warnings.is_empty() {
        println!("reboot to activate gen-{}", outcome.gen);
    } else {
        println!(
            "gen-{} is installed; check the warnings above, then reboot to activate it",
            outcome.gen
        );
    }
    Ok(())
}

/// Notices of a build (spec §4.3 step 5): information, not problems.
fn note(notices: &[String]) {
    for notice in notices {
        eprintln!("aios: note: {notice}");
    }
}

/// Warnings of a build that succeeded (spec §4.3 step 5, §7).
fn warn(warnings: &[String]) {
    for warning in warnings {
        eprintln!("aios: warning: {warning}");
    }
}

/// Ask for the signing passphrase and unlock the keystore into this command's private
/// mount namespace (spec 2026-12-18 §3.1, code scanning alerts #57 and #67).
fn unlock(cx: &Context) -> Result<keystore::Unlocked<'_>, Failure> {
    let pass = passphrase::read("Signing passphrase: ")?;
    Ok(keystore::unlock(cx.runner(), &cx.layout, &pass)?)
}

/// `aios secureboot enroll`: the passphrase is asked only when there is work to do.
fn secureboot_enroll(cx: &Context) -> Result<(), Failure> {
    let _lock = cx.lock(true)?;
    if let Some(message) = ops::secureboot_ready(cx.runner())? {
        println!("{message}");
        return Ok(());
    }
    let keys = unlock(cx)?;
    println!(
        "{}",
        ops::secureboot_enroll(cx.runner(), &cx.layout, keys.dir())?
    );
    Ok(())
}

/// `aios tpm enroll`: bound to PCR 7 and the PCR 11 policy of the keystore's PCR key, once
/// that key is strong enough and this machine's TPM can load it.
fn tpm_enroll(cx: &Context) -> Result<(), Failure> {
    let _lock = cx.lock(true)?;
    let device = ops::tpm_target(cx.runner(), &cx.layout)?;
    let keys = unlock(cx)?;
    println!(
        "{}",
        ops::tpm_enroll(cx.runner(), &cx.layout, &device, &keys.pcr_public())?
    );
    Ok(())
}

/// `Proceed? [y/N]` on stdout; anything but y/yes declines.
fn confirm() -> Result<bool, Failure> {
    print!("Proceed? [y/N] ");
    io::stdout().flush().ok();
    let answer = passphrase::stdin_line()
        .map_err(|e| Failure::op(format!("aios: reading the answer: {e}")))?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn status(cx: &Context) -> Result<(), Failure> {
    use aios_exec::home;
    let _lock = cx.lock(false)?;
    print!("{}", ops::status(&cx.layout)?);
    // The managed home paths (base ISO spec §4.4). This namespace is a copy of the host's,
    // so it holds the same mounts.
    let check = std::fs::read_to_string(home::TARGETS_FILE)
        .map_err(|e| format!("cannot read {}: {e}", home::TARGETS_FILE))
        .and_then(|text| home::parse_targets(&text))
        .map(|targets| home::check_all(&home::Roots::system(), &targets, &home::RealMounter));
    print!("{}", home::render_check(&check));
    Ok(())
}

fn gen_list(cx: &Context) -> Result<(), Failure> {
    let _lock = cx.lock(false)?;
    let rows = ops::gen_list(cx.runner(), &cx.layout)?;
    print!("{}", ops::render_gen_list(&rows));
    Ok(())
}

fn rollback(cx: &Context, gen: u32, force: bool) -> Result<(), Failure> {
    let _lock = cx.lock(true)?;
    let gen = GenId::new(gen).ok_or_else(|| Failure::op("aios: generation out of range"))?;
    let entry = ops::rollback(cx.runner(), &cx.layout, gen, force)?;
    println!("gen-{gen} boots next ({entry}); reboot to activate it");
    Ok(())
}

fn gc(cx: &Context, keep: usize) -> Result<(), Failure> {
    let _lock = cx.lock(true)?;
    let deleted = ops::gc(cx.runner(), &cx.layout, keep)?;
    if deleted.is_empty() {
        println!("nothing to delete");
    } else {
        let names: Vec<String> = deleted.iter().map(|g| format!("gen-{g}")).collect();
        println!("deleted {}", names.join(" "));
    }
    Ok(())
}

fn passwd(cx: &Context, user: &str) -> Result<(), Failure> {
    let _lock = cx.lock(true)?;
    let password = read_password(cx, user)?;
    let path = ops::passwd(cx.runner(), &cx.layout, user, &password, cx.trusted_uid())?;
    println!("wrote {}; run `aios apply` to use it", path.display());
    Ok(())
}

/// Prompt twice on the terminal. Under `AIOS_FAKE_RUNNER`, `AIOS_TEST_PASSWORD` instead.
fn read_password(cx: &Context, user: &str) -> Result<String, Failure> {
    if let Some(password) = cx.test_password() {
        return password;
    }
    let prompt = |text: String| {
        rpassword::prompt_password(text)
            .map_err(|e| Failure::op(format!("aios: reading the password: {e}")))
    };
    let first = prompt(format!("New password for {user}: "))?;
    let second = prompt("Retype the password: ".to_string())?;
    if first != second {
        return Err(Failure::op("aios: the passwords do not match"));
    }
    Ok(first)
}

/// Installer only: everything lives below the target's subvolumes. `manifest` is loaded
/// as given; its directory is the manifest repo.
fn bootstrap(
    mut cx: Context,
    target: &Path,
    esp: PathBuf,
    manifest: &Path,
    luks_uuid: String,
    keys: &Path,
) -> Result<(), Failure> {
    let config = manifest
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .ok_or_else(|| {
            Failure::op(
                "aios: --manifest must be a path to a file in the manifest repo, such as \
                 <target>/@persist/aios/config/manifest.toml",
            )
        })?;
    let l = &mut cx.layout;
    l.top = target.to_path_buf();
    l.esp = esp;
    l.config = config.to_path_buf();
    l.persist = target.join("@persist");
    l.secrets = l.persist.join("aios/secrets");
    l.home = target.join("@home");
    l.log = target.join("@log");
    let _lock = cx.lock(true)?;
    let name = manifest
        .file_name()
        .ok_or_else(|| Failure::op("aios: --manifest names no file"))?;
    let (tree, manifest) = cx.freeze_manifest(name)?;
    let facts = cx.facts(Some(luks_uuid))?;
    let outcome = apply(&ApplyCtx {
        runner: cx.runner(),
        layout: &cx.layout,
        tree: &tree,
        manifest: &manifest,
        facts: &facts,
        now: SystemTime::now(),
        mode: Mode::Bootstrap,
        trusted_uid: cx.trusted_uid(),
        keys,
    })?;
    note(&outcome.notices);
    warn(&outcome.warnings);
    println!("gen-{} built in {}", outcome.gen, target.display());
    Ok(())
}
