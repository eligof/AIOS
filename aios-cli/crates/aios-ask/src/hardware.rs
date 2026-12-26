//! Hardware, from `/sys`.

use crate::Found;
use std::fs;
use std::path::{Path, PathBuf};

fn entries(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let read = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut paths: Vec<PathBuf> = read.flatten().map(|e| e.path()).collect();
    paths.sort();
    Ok(paths)
}

fn value(dir: &Path, name: &str) -> Option<String> {
    let bytes = fs::read(dir.join(name)).ok()?;
    let text = String::from_utf8_lossy(&bytes).trim().to_string();
    (!text.is_empty()).then_some(text)
}

/// USB devices, the machine's own hubs aside. A device names itself: it can claim anything.
pub fn usb(root: &Path) -> Found {
    let devices = match entries(&root.join("sys/bus/usb/devices")) {
        Ok(devices) => devices,
        Err(e) => return Found::failed(e),
    };
    let line = |dir: &PathBuf| {
        let id = format!("{}:{}", value(dir, "idVendor")?, value(dir, "idProduct")?);
        let hub = dir.file_name()?.to_str()?.starts_with("usb");
        let names = [value(dir, "manufacturer"), value(dir, "product")];
        let name = names.into_iter().flatten().collect::<Vec<_>>().join(" ");
        let state = match value(dir, "authorized").as_deref() {
            Some("1") => "allowed",
            Some("0") => "BLOCKED",
            _ => "not known",
        };
        (!hub).then(|| format!("{state}  {id}  {name}"))
    };
    Found::all(devices.iter().filter_map(line).collect())
}

pub fn battery(root: &Path) -> Found {
    let supplies = match entries(&root.join("sys/class/power_supply")) {
        Ok(supplies) => supplies,
        Err(e) => return Found::failed(e),
    };
    let line = |dir: &PathBuf| {
        // A mouse's battery has the scope "Device".
        let ours = value(dir, "type")? == "Battery";
        let whose = match value(dir, "scope").as_deref() {
            Some("Device") => value(dir, "model_name").unwrap_or_else(|| "a device".into()),
            _ => "this computer".into(),
        };
        let charge = value(dir, "capacity").map_or("charge not known".into(), |c| format!("{c} %"));
        let status = value(dir, "status").unwrap_or_else(|| "state not known".into());
        ours.then(|| format!("{whose}: {charge}, {}", status.to_lowercase()))
    };
    Found::all(supplies.iter().filter_map(line).collect())
}

/// The driver of each graphics card.
pub fn graphics(root: &Path) -> Found {
    let cards = match entries(&root.join("sys/class/drm")) {
        Ok(cards) => cards,
        Err(e) => return Found::failed(e),
    };
    let line = |dir: &PathBuf| {
        let name = dir.file_name()?.to_str()?;
        // card1, not its outputs such as card1-HDMI-A-1.
        name.strip_prefix("card")?.parse::<u32>().ok()?;
        let uevent = value(dir, "device/uevent")?;
        let driver = uevent.lines().find_map(|l| l.strip_prefix("DRIVER="))?;
        Some(format!("{name}: driver {driver}"))
    };
    Found::all(cards.iter().filter_map(line).collect())
}

/// The hottest sensor of each chip.
pub fn temperature(root: &Path) -> Found {
    let chips = match entries(&root.join("sys/class/hwmon")) {
        Ok(chips) => chips,
        Err(e) => return Found::failed(e),
    };
    let line = |dir: &PathBuf| {
        let sensors = entries(dir).ok()?;
        let hottest = sensors.iter().filter_map(|s| {
            let name = s.file_name()?.to_str()?;
            let sensor = name.starts_with("temp") && name.ends_with("_input");
            sensor.then(|| value(dir, name)?.parse::<i64>().ok())?
        });
        Some(format!(
            "{} °C  {}",
            hottest.max()? / 1000,
            value(dir, "name")?
        ))
    };
    Found::all(chips.iter().filter_map(line).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn machine(files: &[(&str, &str)]) -> TempDir {
        let d = TempDir::new().unwrap();
        for (path, text) in files {
            let path = d.path().join("sys").join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, format!("{text}\n")).unwrap();
        }
        d
    }

    #[test]
    fn a_blocked_usb_device_is_marked() {
        let m = machine(&[
            ("bus/usb/devices/usb1/idVendor", "1d6b"),
            ("bus/usb/devices/usb1/idProduct", "0002"),
            ("bus/usb/devices/1-1/idVendor", "0781"),
            ("bus/usb/devices/1-1/idProduct", "5581"),
            ("bus/usb/devices/1-1/product", "Ultra"),
            ("bus/usb/devices/1-1/manufacturer", "SanDisk"),
            ("bus/usb/devices/1-1/authorized", "0"),
            ("bus/usb/devices/1-1:1.0/bInterfaceClass", "08"),
        ]);
        assert_eq!(usb(m.path()).lines, ["BLOCKED  0781:5581  SanDisk Ultra"]);
    }

    #[test]
    fn battery_graphics_and_temperature() {
        let m = machine(&[
            ("class/power_supply/AC/type", "Mains"),
            ("class/power_supply/BAT0/type", "Battery"),
            ("class/power_supply/BAT0/capacity", "81"),
            ("class/power_supply/BAT0/status", "Discharging"),
            ("class/power_supply/hid/type", "Battery"),
            ("class/power_supply/hid/scope", "Device"),
            ("class/power_supply/hid/model_name", "Mouse"),
            ("class/drm/card1/device/uevent", "DRIVER=i915\nPCI_ID=1"),
            ("class/drm/card1-eDP-1/status", "connected"),
            ("class/hwmon/hwmon3/name", "coretemp"),
            ("class/hwmon/hwmon3/temp1_input", "61000"),
            ("class/hwmon/hwmon3/temp2_input", "64000"),
            ("class/hwmon/hwmon3/temp2_max", "100000"),
        ]);
        assert_eq!(
            battery(m.path()).lines,
            [
                "this computer: 81 %, discharging",
                "Mouse: charge not known, state not known",
            ]
        );
        assert_eq!(graphics(m.path()).lines, ["card1: driver i915"]);
        assert_eq!(temperature(m.path()).lines, ["64 °C  coretemp"]);
    }

    #[test]
    fn a_missing_sys_is_a_failure() {
        let d = TempDir::new().unwrap();
        for found in [
            usb(d.path()),
            battery(d.path()),
            graphics(d.path()),
            temperature(d.path()),
        ] {
            assert!(found.problem.is_some());
        }
    }
}
