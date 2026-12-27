//! The repairs (spec §3): what is possible now, and how each is done. A request can only name
//! one of these; no text of it reaches a command.

use aios_exec::{Cmd, CommandRunner};
use serde::{Deserialize, Serialize};

/// Longest a command may take, in seconds.
const SECONDS: &str = "60";
const NETWORK: &str = "NetworkManager";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Repair {
    /// Restart a service that failed.
    Restart(Service),
    /// Restart NetworkManager.
    Network,
    /// Allow the blocked USB device with this USBGuard number until it is unplugged.
    Usb(u32),
}

/// Services that may be restarted. None of them guards the system: not Sentinel, the firewall,
/// USBGuard, AppArmor or SSH.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Service {
    Bluetooth,
    Cups,
    Fwupd,
    SystemdResolved,
    SystemdTimesyncd,
}

impl Service {
    pub const ALL: [Service; 5] = [
        Service::Bluetooth,
        Service::Cups,
        Service::Fwupd,
        Service::SystemdResolved,
        Service::SystemdTimesyncd,
    ];

    /// When a restart helps, for the model. A change needs the picking test (spec §7).
    fn hint(self) -> &'static str {
        match self {
            Service::Bluetooth => {
                "Bluetooth has failed; restart it. Wireless headphones, speakers, mice, controllers"
            }
            Service::Cups => "The printing service has failed; restart it. Printers",
            Service::Fwupd => {
                "The firmware update service has failed; restart it. BIOS and device firmware updates"
            }
            Service::SystemdResolved => {
                "The DNS service has failed; restart it. Without it websites are not found by name"
            }
            Service::SystemdTimesyncd => {
                "The clock service has failed; restart it. Wrong time or date"
            }
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Service::Bluetooth => "bluetooth",
            Service::Cups => "cups",
            Service::Fwupd => "fwupd",
            Service::SystemdResolved => "systemd-resolved",
            Service::SystemdTimesyncd => "systemd-timesyncd",
        }
    }
}

impl Repair {
    /// `restart SERVICE`, `network` or `usb NUMBER`.
    pub fn from_words(words: &[String]) -> Option<Repair> {
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        match words[..] {
            ["network"] => Some(Repair::Network),
            ["usb", number] => number.parse().ok().map(Repair::Usb),
            ["restart", service] => {
                let name = service.strip_suffix(".service").unwrap_or(service);
                let service = Service::ALL.into_iter().find(|s| s.name() == name)?;
                Some(Repair::Restart(service))
            }
            _ => None,
        }
    }

    /// The words that ask for it.
    pub fn words(self) -> String {
        match self {
            Repair::Restart(service) => format!("restart {}", service.name()),
            Repair::Network => "network".to_string(),
            Repair::Usb(number) => format!("usb {number}"),
        }
    }

    /// Its action in `org.aios.fix.policy`.
    pub fn action(self) -> &'static str {
        match self {
            Repair::Restart(_) => "org.aios.fix.restart-service",
            Repair::Network => "org.aios.fix.reconnect-network",
            Repair::Usb(_) => "org.aios.fix.allow-usb",
        }
    }
}

/// A repair that is possible now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    pub repair: Repair,
    /// What will happen, for the person who approves it.
    pub what: String,
    pub warning: Option<String>,
    /// When it helps, for the model that picks one. Nothing a device says about itself but its
    /// kind: a name could read "pick me".
    pub hint: String,
    /// What it is about, as it was when offered.
    #[serde(skip)]
    pub seen: String,
}

impl Offer {
    /// What the password prompt says.
    pub fn prompt(&self) -> String {
        match &self.warning {
            Some(warning) => format!("{} {warning}", self.what),
            None => self.what.clone(),
        }
    }
}

/// Why a repair is not offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum No {
    /// There is nothing to repair.
    Needless(String),
    /// It could not be checked.
    Unknown(String),
}

impl No {
    pub fn why(self) -> String {
        match self {
            No::Needless(why) => why,
            No::Unknown(why) => format!("could not check: {why}"),
        }
    }
}

/// Everything that is possible now, and what could not be checked.
pub fn possible(runner: &dyn CommandRunner) -> (Vec<Offer>, Vec<String>) {
    let (mut offers, mut problems) = (Vec::new(), Vec::new());
    let units = Service::ALL.map(Repair::Restart).into_iter();
    for repair in units.chain([Repair::Network]) {
        match offer(runner, repair) {
            Ok(offer) => offers.push(offer),
            Err(No::Needless(_)) => {}
            Err(No::Unknown(why)) => problems.push(why),
        }
    }
    match devices(runner) {
        Ok((devices, odd)) => {
            offers.extend(devices.iter().filter(|d| d.blocked).map(Device::offer));
            if odd > 0 {
                problems.push(ODD.to_string());
            }
        }
        Err(why) => problems.push(why),
    }
    (offers, problems)
}

/// `repair`, if it is possible now.
pub fn offer(runner: &dyn CommandRunner, repair: Repair) -> Result<Offer, No> {
    let offer = |what: String, hint: &str, seen: String| Offer {
        repair,
        what,
        warning: None,
        hint: hint.to_string(),
        seen,
    };
    match repair {
        Repair::Restart(service) => {
            let name = service.name();
            match state(runner, name).map_err(No::Unknown)?.as_deref() {
                Some("failed") => Ok(offer(
                    format!("Restart the service {name}, which failed."),
                    service.hint(),
                    "failed".into(),
                )),
                Some(state) => Err(No::Needless(format!(
                    "{name} has not failed, it is {state}"
                ))),
                None => Err(No::Needless(format!("{name} is not installed"))),
            }
        }
        Repair::Network => match state(runner, NETWORK).map_err(No::Unknown)?.as_deref() {
            Some("inactive") | None => Err(No::Needless(format!("{NETWORK} is turned off"))),
            Some(_) => Ok(offer(
                format!(
                    "Reconnect the network: restart {NETWORK}. Connections may break for some \
                     seconds."
                ),
                "Reconnect the network. Wifi or cable has no connection, drops, is slow or stuck",
                String::new(),
            )),
        },
        Repair::Usb(number) => {
            let (devices, odd) = devices(runner).map_err(No::Unknown)?;
            match devices.iter().find(|d| d.number == number) {
                Some(device) if device.blocked => Ok(device.offer()),
                Some(_) => Err(No::Needless(format!("USB device {number} is not blocked"))),
                None if odd > 0 => Err(No::Unknown(ODD.to_string())),
                None => Err(No::Needless(format!("there is no USB device {number}"))),
            }
        }
    }
}

/// Do it, and check that it helped: what happened, or why it did not work.
pub fn carry_out(runner: &dyn CommandRunner, repair: Repair) -> Result<String, String> {
    let restart = |name: &str| {
        let unit = format!("{name}.service");
        // Without this, systemd refuses one that failed several times in a row.
        run(runner, &["systemctl", "reset-failed", &unit])?;
        run(runner, &["systemctl", "restart", &unit])?;
        match state(runner, name)?.as_deref() {
            Some("active") => Ok(format!("{name} runs again")),
            state => Err(format!(
                "{name} was restarted and is {}; `aios ask service` may show why",
                state.unwrap_or("gone")
            )),
        }
    };
    match repair {
        Repair::Restart(service) => restart(service.name()),
        Repair::Network => restart(NETWORK),
        Repair::Usb(number) => {
            run(runner, &["usbguard", "allow-device", &number.to_string()])?;
            match devices(runner)?.0.iter().find(|d| d.number == number) {
                Some(device) if !device.blocked => {
                    Ok(format!("USB device {number} works until it is unplugged"))
                }
                Some(_) => Err(format!("USBGuard still blocks USB device {number}")),
                None => Err(format!("USB device {number} is gone")),
            }
        }
    }
}

/// What the command printed, or what went wrong.
fn run(runner: &dyn CommandRunner, argv: &[&str]) -> Result<String, String> {
    let cmd = Cmd::new("timeout").arg(SECONDS).args(argv.iter().copied());
    let out = runner.run(&cmd).map_err(|e| e.to_string())?;
    match (out.signal, out.status) {
        (None, 0) => Ok(out.stdout_text()),
        (None, 124) => Err(format!("{} took longer than {SECONDS} s", argv[0])),
        _ => {
            let stderr = out.stderr_text();
            let last = stderr.lines().rfind(|l| !l.trim().is_empty());
            let why: String = last.unwrap_or("failed").trim().chars().take(300).collect();
            Err(format!("{}: {why}", argv[0]))
        }
    }
}

/// systemd's ActiveState of a service; `None` if there is no such service.
fn state(runner: &dyn CommandRunner, name: &str) -> Result<Option<String>, String> {
    let unit = format!("{name}.service");
    let show = ["systemctl", "show", "--property=LoadState,ActiveState"];
    let text = run(runner, &[&show[..], &[&unit]].concat())?;
    let value = |key: &str| text.lines().find_map(|l| l.strip_prefix(key));
    match (value("LoadState="), value("ActiveState=")) {
        (Some("not-found"), _) => Ok(None),
        (Some(_), Some(active)) => Ok(Some(active.to_string())),
        _ => Err(format!("systemctl: no state for {name}")),
    }
}

/// A device as USBGuard describes it.
#[derive(Debug, PartialEq)]
struct Device {
    number: u32,
    blocked: bool,
    /// The whole line, to notice a change.
    line: String,
    id: String,
    /// What the device calls itself.
    name: String,
    /// `CLASS:SUBCLASS:PROTOCOL`, in hex.
    interfaces: Vec<String>,
}

const ODD: &str = "a USB device whose description is not understood";

/// The devices, and how many more there are whose description is not understood: such a one
/// is never allowed, and does not stand in the way of the others.
fn devices(runner: &dyn CommandRunner) -> Result<(Vec<Device>, usize), String> {
    let text = run(runner, &["usbguard", "list-devices"])?;
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let devices: Vec<Device> = lines.iter().filter_map(|l| device(l)).collect();
    let odd = lines.len() - devices.len();
    Ok((devices, odd))
}

#[derive(Debug, PartialEq)]
enum Token {
    Word(String),
    /// Something in quotation marks, its escapes as they are.
    Text(String),
}

fn tokens(line: &str) -> Option<Vec<Token>> {
    let (mut tokens, mut chars) = (Vec::new(), line.chars().peekable());
    while let Some(c) = chars.next() {
        if c == '"' {
            let mut text = String::new();
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => text.extend(['\\', chars.next()?]),
                    c => text.push(c),
                }
            }
            tokens.push(Token::Text(text));
        } else if !c.is_whitespace() {
            let mut word = String::from(c);
            while let Some(c) = chars.next_if(|c| !c.is_whitespace() && *c != '"') {
                word.push(c);
            }
            tokens.push(Token::Word(word));
        }
    }
    Some(tokens)
}

/// `13: block id 046d:c31c serial "" name "USB Keyboard" … with-interface { 03:01:01 03:00:00 } …`
fn device(line: &str) -> Option<Device> {
    let tokens = tokens(line)?;
    let word = |at: usize| match tokens.get(at) {
        Some(Token::Word(word)) => Some(word.as_str()),
        _ => None,
    };
    // Only outside of quotation marks: a device could call itself `with-interface`.
    let after = |key: &str| {
        let at = tokens
            .iter()
            .position(|t| matches!(t, Token::Word(w) if w == key))?;
        Some(at + 1)
    };
    let interface = |word: &str| {
        let parts: Vec<&str> = word.split(':').collect();
        let hex = |p: &&str| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit());
        parts.len() == 3 && parts.iter().all(hex)
    };
    let from = after("with-interface")?;
    let interfaces: Vec<String> = (from..tokens.len())
        .map_while(word)
        .skip_while(|w| *w == "{")
        .take_while(|w| interface(w))
        .map(str::to_lowercase)
        .collect();
    let id = word(after("id")?)?;
    let hex = |c: char| c.is_ascii_hexdigit() || c == ':';
    let name = after("name").and_then(|at| match tokens.get(at) {
        Some(Token::Text(name)) => Some(plain(name)),
        _ => None,
    });
    let blocked = match word(1)? {
        "allow" => false,
        "block" | "reject" => true,
        _ => return None,
    };
    let known = !interfaces.is_empty() && id.chars().all(hex);
    known.then_some(Device {
        number: word(0)?.strip_suffix(':')?.parse().ok()?,
        blocked,
        line: line.to_string(),
        id: id.to_string(),
        name: name.unwrap_or_default(),
        interfaces,
    })
}

/// A device's name cut down to what cannot do anything in a prompt: no markup, no `$(…)`, no
/// line break, no look-alike letters.
fn plain(name: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || " .-_+".contains(c);
    let kept = name.chars().map(|c| if safe(c) { c } else { '?' });
    kept.take(40).collect::<String>().trim().to_string()
}

impl Device {
    fn has(&self, classes: &[&str]) -> bool {
        self.interfaces.iter().any(|i| classes.contains(&&i[..2]))
    }

    /// What the kernel would use it as.
    fn kinds(&self) -> String {
        let kinds: [(&[&str], &str); 11] = [
            (&["03"], "keyboard, mouse or other input"),
            (&["02", "0a"], "network card or modem"),
            (&["e0"], "wireless adapter"),
            (&["08"], "storage"),
            (&["01"], "sound"),
            (&["0e"], "video camera"),
            (&["06"], "photo camera"),
            (&["07"], "printer"),
            (&["0b"], "smart card reader"),
            (&["09"], "hub"),
            (&["ff"], "of a kind only its driver knows"),
        ];
        let found: Vec<&str> = kinds
            .iter()
            .filter(|(classes, _)| self.has(classes))
            .map(|(_, kind)| *kind)
            .collect();
        if found.is_empty() {
            "of an unknown kind".to_string()
        } else {
            found.join("; ")
        }
    }

    fn offer(&self) -> Offer {
        let types =
            "It can type commands: allow it only if you just plugged in something to type, \
                     point or press on.";
        let network = "It can take over your internet traffic: allow it only if you just plugged \
                       in a network device.";
        let warnings: Vec<&str> = [(&["03"][..], types), (&["02", "0a", "e0", "ff"], network)]
            .into_iter()
            .filter(|(classes, _)| self.has(classes))
            .map(|(_, warning)| warning)
            .collect();
        let name = match self.name.as_str() {
            "" => "without a name".to_string(),
            name => format!("called \"{name}\""),
        };
        Offer {
            repair: Repair::Usb(self.number),
            what: format!(
                "Allow USB device {} until it is unplugged. It says it is {} ({}), {name}.",
                self.number,
                self.id,
                self.kinds()
            ),
            warning: (!warnings.is_empty()).then(|| warnings.join(" ")),
            hint: format!("Allow a USB device that is blocked: {}", self.kinds()),
            seen: self.line.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aios_exec::{FakeRunner, Output};

    const KEYBOARD: &str = r#"13: block id 046d:c31c serial "" name "USB Keyboard" hash "abc=" parent-hash "def=" via-port "1-2" with-interface { 03:01:01 03:00:00 } with-connect-type "hotplug""#;
    const STICK: &str = r#"7: allow id 0781:5567 serial "4C53" name "Cruzer Blade" hash "x" parent-hash "y" via-port "1-1" with-interface 08:06:50 with-connect-type "hotplug""#;

    fn words(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    /// Every service is `other` but `unit`, which is `state`.
    fn machine(unit: &str, state: &str, other: &str, usb: &str) -> FakeRunner {
        let mut fake = FakeRunner::new();
        let show = "timeout 60 systemctl show --property=LoadState,ActiveState";
        let show: Vec<&str> = show.split(' ').collect();
        fake.respond(&show, Output::ok(other));
        let unit = format!("{unit}.service");
        let answer = format!("LoadState=loaded\nActiveState={state}\n");
        fake.respond(&[&show[..], &[&unit]].concat(), Output::ok(answer));
        let list = ["timeout", "60", "usbguard", "list-devices"];
        fake.respond(&list, Output::ok(usb));
        fake
    }

    const ABSENT: &str = "LoadState=not-found\nActiveState=inactive\n";

    #[test]
    fn a_request_names_a_repair_of_the_list_and_nothing_else() {
        for repair in Service::ALL
            .map(Repair::Restart)
            .into_iter()
            .chain([Repair::Network, Repair::Usb(13)])
        {
            assert_eq!(Repair::from_words(&words(&repair.words())), Some(repair));
        }
        assert_eq!(
            Repair::from_words(&words("restart cups.service")),
            Some(Repair::Restart(Service::Cups))
        );
        for other in [
            "",
            "restart",
            "restart aios-sentinel",
            "restart nftables",
            "restart usbguard",
            "restart sshd",
            "restart --all",
            "usb -1",
            "usb 13 14",
            "network is dead",
        ] {
            assert_eq!(Repair::from_words(&words(other)), None, "{other}");
        }
        assert!(serde_json::from_str::<Repair>(r#"{"restart":"aios-sentinel"}"#).is_err());
    }

    #[test]
    fn every_repair_has_its_action_and_none_is_approved_for_later() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../packaging/aios-cli/org.aios.fix.policy"
        );
        let policy = std::fs::read_to_string(path).unwrap();
        for repair in [
            Repair::Network,
            Repair::Usb(1),
            Repair::Restart(Service::Cups),
        ] {
            let action = format!("<action id=\"{}\">", repair.action());
            assert!(policy.contains(&action), "{action}");
        }
        assert_eq!(policy.matches("<action id=").count(), 3);
        assert_eq!(policy.matches(">auth_admin</allow_").count(), 9);
        assert_eq!(policy.matches("<allow_").count(), 9);
    }

    #[test]
    fn only_what_failed_is_restarted() {
        let cups = Repair::Restart(Service::Cups);
        for (state, offered) in [("failed", true), ("active", false), ("inactive", false)] {
            let fake = machine("cups", state, ABSENT, "");
            assert_eq!(offer(&fake, cups).is_ok(), offered, "{state}");
        }
        let fake = machine("cups", "failed", ABSENT, "");
        let (offers, problems) = possible(&fake);
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0].what, "Restart the service cups, which failed.");
        assert!(problems.is_empty());
        assert_eq!(
            offer(&fake, Repair::Restart(Service::Fwupd)),
            Err(No::Needless("fwupd is not installed".into()))
        );
    }

    #[test]
    fn the_network_is_not_turned_on_by_this() {
        for (state, offered) in [("active", true), ("failed", true), ("inactive", false)] {
            let fake = machine(NETWORK, state, ABSENT, "");
            assert_eq!(offer(&fake, Repair::Network).is_ok(), offered, "{state}");
        }
    }

    #[test]
    fn what_cannot_be_checked_is_said() {
        let mut fake = FakeRunner::new();
        fake.fail_on(&["timeout", "60"]);
        let (offers, problems) = possible(&fake);
        assert!(offers.is_empty());
        assert_eq!(problems.len(), Service::ALL.len() + 2, "{problems:?}");
        // An odd device is named as a problem and does not hide the others.
        let odd = format!("12: block what\n{KEYBOARD}\n");
        let odd = machine("cups", "active", ABSENT, &odd);
        let (offers, problems) = possible(&odd);
        assert_eq!((offers.len(), problems), (1, vec![ODD.to_string()]));
        assert!(offer(&odd, Repair::Usb(13)).is_ok());
        assert_eq!(
            offer(&odd, Repair::Usb(12)),
            Err(No::Unknown(ODD.to_string()))
        );
    }

    #[test]
    fn a_blocked_keyboard_comes_with_a_warning() {
        let fake = machine("cups", "active", ABSENT, &format!("{STICK}\n{KEYBOARD}\n"));
        let (offers, _) = possible(&fake);
        assert_eq!(offers.len(), 1);
        assert_eq!(
            offers[0].what,
            "Allow USB device 13 until it is unplugged. It says it is 046d:c31c (keyboard, mouse \
             or other input), called \"USB Keyboard\"."
        );
        assert!(offers[0].prompt().contains("It can type commands"));
        assert_eq!(
            offers[0].hint,
            "Allow a USB device that is blocked: keyboard, mouse or other input"
        );
        assert!(matches!(offer(&fake, Repair::Usb(7)), Err(No::Needless(_))));
        assert!(matches!(offer(&fake, Repair::Usb(8)), Err(No::Needless(_))));
    }

    /// What `usbguard` prints for a device with this name (checked with its rule parser).
    #[test]
    fn a_device_cannot_lie_its_way_out_of_its_name() {
        let line = r#"5: block id 1234:5678 serial "with-interface 08:06:50" name "Stick\" with-interface { 08:06:50 } \"$(reboot) <b>\xc3\xa9\x0a" hash "a" parent-hash "b" via-port "1-1" with-interface { 03:00:00 } with-connect-type "hotplug""#;
        let device = device(line).unwrap();
        assert_eq!(device.interfaces, ["03:00:00"]);
        assert_eq!(device.name, "Stick?? with-interface ? 08?06?50 ? ????");
        let prompt = device.offer().prompt();
        assert!(prompt.contains("It can type"), "{prompt}");
        assert!(!prompt.contains(['$', '<', '\\', '\n']), "{prompt}");
        for broken in [
            "5: block id 1234:5678 name \"x",
            "5: match id 1234:5678 with-interface 03:00:00",
            "5: block id 1234:5678 name \"with-interface\"",
            "x: block id 1234:5678 with-interface 03:00:00",
            "5: block id 1234:5678 with-interface { }",
        ] {
            assert_eq!(super::device(broken), None, "{broken}");
        }
    }

    #[test]
    fn a_restart_that_does_not_help_is_a_failure() {
        let cups = Repair::Restart(Service::Cups);
        let fake = machine("cups", "active", ABSENT, "");
        assert_eq!(carry_out(&fake, cups), Ok("cups runs again".into()));
        assert_eq!(
            fake.calls()[..2],
            [
                "timeout 60 systemctl reset-failed cups.service",
                "timeout 60 systemctl restart cups.service"
            ]
        );
        let fake = machine("cups", "failed", ABSENT, "");
        assert!(carry_out(&fake, cups).unwrap_err().contains("is failed"));
        let mut fake = machine("cups", "active", ABSENT, "");
        fake.fail_on(&["timeout", "60", "systemctl", "restart"]);
        assert_eq!(
            carry_out(&fake, cups),
            Err("systemctl: injected failure".into())
        );
    }

    #[test]
    fn a_device_is_allowed_for_now_only() {
        let allowed = KEYBOARD.replace("block", "allow");
        let fake = machine("cups", "active", ABSENT, &allowed);
        assert!(carry_out(&fake, Repair::Usb(13)).is_ok());
        assert_eq!(fake.calls()[0], "timeout 60 usbguard allow-device 13");
        let fake = machine("cups", "active", ABSENT, KEYBOARD);
        assert!(carry_out(&fake, Repair::Usb(13)).is_err());
        assert!(carry_out(&fake, Repair::Usb(14)).is_err());
    }
}
