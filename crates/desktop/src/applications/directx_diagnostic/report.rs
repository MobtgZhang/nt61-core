use super::{Diagnostic, Environment};
use alloc::{format, string::String};
use core::fmt::{self, Write};

fn section(report: &mut String, title: &str) {
    if !report.is_empty() {
        report.push_str("\r\n");
    }
    let border = "-".repeat(title.len());
    let _ = write!(report, "{border}\r\n{title}\r\n{border}\r\n");
}

fn field(report: &mut String, width: usize, name: &str, value: impl fmt::Display) {
    let _ = write!(report, "{name:>width$}: {value}\r\n");
}

pub(super) fn format(diagnostic: &Diagnostic, env: &Environment) -> String {
    let mut report = String::new();
    section(&mut report, "System Information");
    let timestamp =
        diagnostic
            .timestamp_parts()
            .map_or_else(String::new, |(year, month, day, time)| {
                let (hour, rest) = time.split_once(':').unwrap_or(("", time));
                format!("{month:0>2}/{day:0>2}/{year}, {hour:0>2}:{rest}")
            });
    let architecture = usize::BITS;
    let processors = env.processes.as_ref().map_or_else(
        || "Unknown".into(),
        |snapshot| format!("{} logical processors", snapshot.cpu_count),
    );
    let (memory, os_memory) = env.monitor.as_ref().map_or_else(
        || ("Unknown".into(), "Unknown".into()),
        |sample| {
            let mib = 1024 * 1024;
            (
                format!("{}MB RAM", sample.installed.unwrap_or(sample.total) / mib),
                format!("{}MB RAM", sample.total / mib),
            )
        },
    );
    for (name, value) in [
        ("Time of this report", timestamp),
        ("Machine name", "NT61".into()),
        (
            "Operating System",
            format!("NT61 {architecture}-bit (6.1, Build 7601)"),
        ),
        ("Language", "English (Regional Setting: English)".into()),
        ("System Manufacturer", "Unknown".into()),
        ("System Model", "Unknown".into()),
        ("BIOS", "Unknown".into()),
        ("Processor", processors),
        ("Memory", memory),
        ("Available OS Memory", os_memory),
        ("Page File", "Unknown".into()),
        ("Windows Dir", r"C:\Windows".into()),
        ("DirectX Version", "Unknown".into()),
        ("DX Setup Parameters", "Not found".into()),
    ] {
        field(&mut report, 19, name, value);
    }

    let audio = diagnostic
        .active_devices()
        .find(|device| device.class() == 3);
    section(&mut report, "DxDiag Notes");
    if let Some(status) = diagnostic.device_error {
        field(
            &mut report,
            18,
            "Display Tab 1",
            format_args!("Device enumeration failed (0x{status:08X})."),
        );
    }
    if !env.audio && audio.is_none() && diagnostic.device_error.is_none() {
        field(
            &mut report,
            18,
            "Sound Tab 1",
            "No sound card was found.  If one is expected, you should install a sound driver provided by the hardware manufacturer.",
        );
    }

    section(&mut report, "Display Devices");
    let display = diagnostic
        .active_devices()
        .find(|device| device.class() == 1);
    let monitor = diagnostic
        .active_devices()
        .find(|device| device.class() == 13);
    for (name, value) in [
        ("Card name", display.map_or_else(String::new, |d| d.name())),
        ("Manufacturer", "Unknown".into()),
        ("Chip type", "Unknown".into()),
        ("DAC type", "Unknown".into()),
        (
            "Device Key",
            display.map_or_else(String::new, |d| format!("Enum\\{}", d.hardware)),
        ),
        ("Display Memory", "n/a".into()),
        ("Dedicated Memory", "n/a".into()),
        ("Shared Memory", "n/a".into()),
        (
            "Current Mode",
            format!("{} x {} (32 bit)", env.width, env.height),
        ),
        (
            "Monitor Name",
            monitor.map_or_else(String::new, |d| d.name()),
        ),
        ("DDraw Status", "Not Available".into()),
        ("D3D Status", "Not Available".into()),
        ("AGP Status", "Not Available".into()),
    ] {
        field(&mut report, 19, name, value);
    }

    section(&mut report, "Sound Devices");
    let audio_name = audio.map(|d| d.name());
    let description =
        audio_name
            .as_deref()
            .unwrap_or(if env.audio { "System Audio Device" } else { "" });
    for (name, value) in [
        ("Description", description),
        (
            "Default Sound Playback",
            if env.audio { "Yes" } else { "No" },
        ),
        ("Hardware ID", audio.map_or("", |d| &d.hardware)),
    ] {
        field(&mut report, 22, name, value);
    }
    section(&mut report, "Sound Capture Devices");

    section(&mut report, "DirectInput Devices");
    for device in diagnostic
        .active_devices()
        .filter(|device| matches!(device.class(), 4 | 10 | 11))
    {
        let name = match device.class() {
            10 => "Keyboard".into(),
            11 => "Mouse".into(),
            _ => device.name(),
        };
        field(&mut report, 18, "Device Name", name);
        field(&mut report, 18, "Attached", u8::from(device.bound));
        field(&mut report, 18, "Controller ID", "n/a");
        field(&mut report, 18, "Vendor/Product ID", "n/a");
        field(&mut report, 18, "FF Driver", "n/a");
        report.push_str("\r\n");
    }

    for (group, title) in ["USB Devices", "PS/2 Devices"].into_iter().enumerate() {
        section(&mut report, title);
        for device in diagnostic.input_devices(group) {
            let _ = write!(
                report,
                "+ {}\r\n| Hardware ID: {}\r\n",
                device.name(),
                device.hardware
            );
        }
    }
    report
}
