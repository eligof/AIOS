/// What `aios ask` can look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Topic {
    Storage,
    Activity,
    Service,
    Log,
    Security,
    Logins,
    Listening,
    Connections,
    Network,
    Software,
    System,
    Devices,
}

impl Topic {
    pub const ALL: [Topic; 12] = [
        Topic::Storage,
        Topic::Activity,
        Topic::Service,
        Topic::Log,
        Topic::Security,
        Topic::Logins,
        Topic::Listening,
        Topic::Connections,
        Topic::Network,
        Topic::Software,
        Topic::System,
        Topic::Devices,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Topic::Storage => "storage",
            Topic::Activity => "activity",
            Topic::Service => "service",
            Topic::Log => "log",
            Topic::Security => "security",
            Topic::Logins => "logins",
            Topic::Listening => "listening",
            Topic::Connections => "connections",
            Topic::Network => "network",
            Topic::Software => "software",
            Topic::System => "system",
            Topic::Devices => "devices",
        }
    }

    /// One line on what the topic shows.
    pub fn about(self) -> &'static str {
        match self {
            Topic::Storage => "how full the disks are, and the biggest folders and files",
            Topic::Activity => "what uses the processor and memory now, and the temperature",
            Topic::Service => "system services that failed, and why: bluetooth, sound, printing",
            Topic::Log => "errors in the system log: crashes, disk and hardware errors",
            Topic::Security => "what Sentinel saw, blocked or froze, and whether it runs",
            Topic::Logins => "who logged in, and who tried to",
            Topic::Listening => "programs that wait for connections: open ports, servers",
            Topic::Connections => "programs connected to other computers now, and to whom",
            Topic::Network => "whether the network works: devices, addresses, DNS",
            Topic::Software => "installed programs and their versions",
            Topic::System => "the running generation and kernel, and since when",
            Topic::Devices => "USB devices, blocked ones too, battery, graphics",
        }
    }

    /// What the model reads to choose it. After a change the picking test (spec §7) must pass.
    pub fn hint(self) -> &'static str {
        match self {
            Topic::Storage => "How full the disks are and what takes the space, down to the big folders and files",
            Topic::Activity => "What uses the processor and memory now: slowness, noise, heat, low memory",
            Topic::Service => "Whether system services work, and the log of those that failed: bluetooth, sound, printing and so on",
            Topic::Log => "Errors in the system log: crashes, freezes, sudden restarts, a disk that is broken, failing or dying",
            Topic::Security => "What Sentinel, the security guard, saw or blocked, its alerts and warnings about programs and scripts, and whether it is still running: attacks, malware, suspicious programs, camera, microphone and keyboard spying",
            Topic::Logins => "Who logged in or tried to, on this computer or over SSH",
            Topic::Listening => "Which programs accept connections from other computers: open ports, servers",
            Topic::Connections => "Which programs talk to the internet now, and to whom",
            Topic::Network => "Whether the network works: addresses, wifi, DNS, VPN",
            Topic::Software => "Which programs are installed, and their versions",
            Topic::System => "Which version (generation) of the system and kernel runs and since when, updates, going back",
            Topic::Devices => "Connected and blocked hardware: USB devices, graphics card, battery",
        }
    }

    pub fn from_name(name: &str) -> Option<Topic> {
        Topic::ALL.into_iter().find(|t| t.name() == name)
    }
}

#[cfg(test)]
mod tests {
    use super::Topic;

    #[test]
    fn every_topic_is_found_by_its_name() {
        for topic in Topic::ALL {
            assert_eq!(Topic::from_name(topic.name()), Some(topic));
        }
        assert_eq!(Topic::from_name("Storage"), None);
        assert_eq!(Topic::from_name("weather"), None);
    }
}
