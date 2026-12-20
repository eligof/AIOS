//! Char devices' classes by number (code scanning alert #105), for the
//! kernel's `DEV_CLASSES`. The open hook used to class a device by the name
//! it was opened under: an ALSA node ending in `c` was a microphone, one
//! named `hidraw*` or `uinput*` was that. A node's name is anyone's to
//! choose whom root lets `mknod` -- any name, any place, the same device --
//! so a renamed node or an alias opened the microphone, hidraw or uinput
//! unclassed, and no device rule saw it. The kernel's own names, in sysfs,
//! are not: `/sys/class/sound/<name>/dev` holds the number of the device
//! the kernel named `<name>`.

use std::collections::BTreeMap;
use std::path::Path;

use sentinel_common::wire::{
    dev_key, DEV_HIDRAW, DEV_MIC, DEV_MINOR_ANY, DEV_NONE, DEV_UINPUT, MAX_DEV_CLASSES,
};

/// The `DEV_CLASSES` entries for the devices under `sys` (`/sys`), by key:
/// - every ALSA device (`class/sound`): a PCM capture device
///   (`pcmC<card>D<device>c`) is a microphone, any other none -- so a name
///   ending in `c` given to a playback or control node classes nothing;
/// - every hidraw major (`class/hidraw`), all its minors;
/// - uinput (`class/misc/uinput`).
///
/// A directory that cannot be read gives nothing, so a kernel without the
/// class keeps the hook's fallback. At most `MAX_DEV_CLASSES`, microphones,
/// hidraw and uinput first.
pub fn scan(sys: &Path) -> BTreeMap<u32, u8> {
    let mut found = Vec::new();
    for (name, dev) in class_devs(&sys.join("class/sound")) {
        let class = if is_pcm_capture(&name) {
            DEV_MIC
        } else {
            DEV_NONE
        };
        found.push((dev_key(dev.0, dev.1), class));
    }
    for (_, dev) in class_devs(&sys.join("class/hidraw")) {
        found.push((dev_key(dev.0, DEV_MINOR_ANY), DEV_HIDRAW));
    }
    if let Some(dev) = read_dev(&sys.join("class/misc/uinput/dev")) {
        found.push((dev_key(dev.0, dev.1), DEV_UINPUT));
    }
    // What a full map keeps: the entries that class something first.
    found.sort_by_key(|&(key, class)| (class == DEV_NONE, key));
    found.dedup();
    found.truncate(MAX_DEV_CLASSES);
    found.into_iter().collect()
}

/// `(name, (major, minor))` of each entry of a sysfs class directory with a
/// readable `dev`.
fn class_devs(dir: &Path) -> Vec<(String, (u32, u32))> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            Some((name, read_dev(&e.path().join("dev"))?))
        })
        .collect()
}

fn read_dev(path: &Path) -> Option<(u32, u32)> {
    parse_dev(&std::fs::read_to_string(path).ok()?)
}

/// A sysfs `dev` file, `MAJOR:MINOR\n`.
pub fn parse_dev(text: &str) -> Option<(u32, u32)> {
    let (major, minor) = text.trim_end_matches('\n').split_once(':')?;
    let (major, minor) = (major.parse().ok()?, minor.parse::<u32>().ok()?);
    (minor <= DEV_MINOR_ANY && major < 1 << 12).then_some((major, minor))
}

/// ALSA's name for a PCM capture device: `pcmC<card>D<device>c`.
pub fn is_pcm_capture(name: &str) -> bool {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    name.strip_prefix("pcmC")
        .and_then(|r| r.strip_suffix('c'))
        .and_then(|r| r.split_once('D'))
        .is_some_and(|(card, dev)| digits(card) && digits(dev))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(root: &Path, rel: &str, text: &str) {
        let d = root.join(rel);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("dev"), text).unwrap();
    }

    #[test]
    fn the_kernels_names_class_the_devices() {
        let t = tempfile::tempdir().unwrap();
        let sys = t.path();
        dev(sys, "class/sound/pcmC0D0c", "116:7\n");
        dev(sys, "class/sound/pcmC1D10c", "116:20\n");
        dev(sys, "class/sound/pcmC0D0p", "116:6\n");
        dev(sys, "class/sound/controlC0", "116:5\n");
        dev(sys, "class/sound/timer", "116:33\n");
        // A card's directory has no dev file.
        std::fs::create_dir_all(sys.join("class/sound/card0")).unwrap();
        dev(sys, "class/hidraw/hidraw0", "240:0\n");
        dev(sys, "class/hidraw/hidraw1", "240:1\n");
        dev(sys, "class/misc/uinput", "10:223\n");
        let m = scan(sys);
        let want: BTreeMap<u32, u8> = [
            (dev_key(116, 7), DEV_MIC),
            (dev_key(116, 20), DEV_MIC),
            (dev_key(116, 6), DEV_NONE),
            (dev_key(116, 5), DEV_NONE),
            (dev_key(116, 33), DEV_NONE),
            (dev_key(240, DEV_MINOR_ANY), DEV_HIDRAW),
            (dev_key(10, 223), DEV_UINPUT),
        ]
        .into_iter()
        .collect();
        assert_eq!(m, want);
    }

    #[test]
    fn a_missing_class_gives_nothing() {
        let t = tempfile::tempdir().unwrap();
        assert!(scan(t.path()).is_empty());
    }

    #[test]
    fn a_full_map_keeps_what_classes_something() {
        let t = tempfile::tempdir().unwrap();
        let sys = t.path();
        for i in 0..MAX_DEV_CLASSES as u32 + 10 {
            dev(
                sys,
                &format!("class/sound/controlC{i}"),
                &format!("116:{}\n", 100 + i),
            );
        }
        dev(sys, "class/sound/pcmC9D9c", "116:1\n");
        dev(sys, "class/misc/uinput", "10:223\n");
        let m = scan(sys);
        assert_eq!(m.len(), MAX_DEV_CLASSES);
        assert_eq!(m.get(&dev_key(116, 1)), Some(&DEV_MIC));
        assert_eq!(m.get(&dev_key(10, 223)), Some(&DEV_UINPUT));
    }

    #[test]
    fn pcm_capture_names() {
        for n in ["pcmC0D0c", "pcmC12D3c"] {
            assert!(is_pcm_capture(n), "{n}");
        }
        for n in [
            "pcmC0D0p",
            "pcmCD0c",
            "pcmC0Dc",
            "pcmC0D0",
            "controlC0",
            "pcmCxD0c",
            "xpcmC0D0c",
        ] {
            assert!(!is_pcm_capture(n), "{n}");
        }
    }

    #[test]
    fn dev_files() {
        assert_eq!(parse_dev("116:7\n"), Some((116, 7)));
        assert_eq!(parse_dev("10:223"), Some((10, 223)));
        for bad in [
            "",
            "116",
            "116:",
            ":7",
            "a:b",
            "116:7:1",
            "116:1048576",
            "4096:0",
        ] {
            assert_eq!(parse_dev(bad), None, "{bad:?}");
        }
    }
}
