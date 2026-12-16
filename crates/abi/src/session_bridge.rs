//! Private desktop/session protocol. These are not NT system call ordinals.
pub const SESSION: u32 = 64;
pub const HOTKEYS: u32 = 65;
pub const MONITOR: u32 = 66;
pub const TASK_CONTROL: u32 = 67;
pub const SERVICES: u32 = 68;
pub const SERVICE_CONTROL: u32 = 69;
pub const DISPLAY_MODES: u32 = 70;
pub const DISPLAY_SET: u32 = 71;
pub const DEFAULT_WALLPAPER: &str = "C:\\Windows\\Web\\Wallpaper\\Windows\\img0.jpg";
/// Persisted visual styles supported by the non-composited desktop.
pub const VISUAL_STYLES: [&str; 6] = [
    "C:\\Windows\\Resources\\Ease of Access Themes\\basic.theme",
    "C:\\Windows\\Resources\\Ease of Access Themes\\classic.theme",
    "C:\\Windows\\Resources\\Ease of Access Themes\\hcblack.theme",
    "C:\\Windows\\Resources\\Ease of Access Themes\\hc1.theme",
    "C:\\Windows\\Resources\\Ease of Access Themes\\hc2.theme",
    "C:\\Windows\\Resources\\Ease of Access Themes\\hcwhite.theme",
];
pub const SYSTEM_COLOR_COUNT: usize = 31;
pub const SYSTEM_COLOR_BYTES: usize = SYSTEM_COLOR_COUNT * 4;

pub fn decode_system_colors(bytes: &[u8]) -> Option<[u32; SYSTEM_COLOR_COUNT]> {
    if bytes.len() != SYSTEM_COLOR_BYTES {
        return None;
    }
    let mut colors = [0; SYSTEM_COLOR_COUNT];
    for (color, bytes) in colors.iter_mut().zip(bytes.chunks_exact(4)) {
        *color = u32::from_le_bytes(bytes.try_into().ok()?);
        if *color > 0xFFFFFF {
            return None;
        }
    }
    Some(colors)
}
/// Desktop namespace icons in the same order as the Personalization dialog.
pub const DESKTOP_ICONS: [&str; 5] = [
    "{20D04FE0-3AEA-1069-A2D8-08002B30309D}", // Computer
    "{59031A47-3F72-44A7-89C5-5595FE6B30EE}", // User's Files
    "{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}", // Network
    "{645FF040-5081-101B-9F08-00AA002F954E}", // Recycle Bin
    "{5399E694-6CE5-4D6C-8FCE-1D8870FDCBA0}", // Control Panel
];
pub const DESKTOP_ICONS_MASK: u8 = (1 << DESKTOP_ICONS.len()) - 1;
pub const DESKTOP_ICONS_RECYCLE_BIN: u8 = 1 << 3;
/// Preserve the icons that were visible before the settings dialog was added.
pub const DESKTOP_ICONS_UNCONFIGURED: u8 = 0b11101;
pub const SECURITY: u32 = 1;
pub const CLOSE: u32 = 2;
pub const TASK_MANAGER: u32 = 4;
pub const LOCK: u32 = 8;
pub const WINDOW_LEFT: u32 = 16;
pub const WINDOW_RIGHT: u32 = 32;
pub const WINDOW_UP: u32 = 64;
pub const WINDOW_DOWN: u32 = 128;
pub const OPEN_RUN: u32 = 256;
/// Fixed monitor header, little endian u64 values: uptime ms, physical total,
/// physical available, thread count, pool bytes, CPU total ticks, CPU idle ticks.
pub const MONITOR_BYTES: usize = 56;
/// Bounded local SAM account enumeration and authorized account management.
pub const ACCOUNTS: u32 = 72;
pub const ACCOUNT_CONTROL: u32 = 73;

/// Play an installed default-scheme sound through the real audio device.
pub const SOUND: u32 = 74;
/// NET1 header + bounded physical-adapter records (50 bytes each).
/// Each record: index, flags, MTU, IPv4, mask, gateway, DNS (u32 LE),
/// MAC (6 bytes), kernel interface name (16 bytes, zero padded).
pub const NETWORK: u32 = 75;

/// Independent desktop media stream: stereo PCM16 at 48 kHz. Status is four
/// LE u32 values: queued samples, available, paused, media volume (0..100).
pub const MEDIA: u32 = 76;
pub const MEDIA_STATUS_BYTES: usize = 16;
pub const MEDIA_MAX_SAMPLES: usize = 9600;

/// Read-only PnP snapshot: DEV1, count (u32 LE), at most 64 records of 88 bytes.
/// Record: bus, address, function, state, reserved, driver-bound (u32 LE each),
/// hardware ID and compatible ID (32 ASCII bytes, NUL padded each). No pointers.
pub const DEVICES: u32 = 77;

/// Desktop audio input control. Reads return interleaved 48 kHz PCM16 stereo.
pub const RECORDING: u32 = 78;
pub const RECORDING_READ_BYTES: usize = 32 * 1024;
/// Read-only configuration of one service, addressed by SCM service name.
pub const SERVICE_QUERY: u32 = 79;

/// "clock" returns the current FILETIME (u64 LE).
/// "counts" returns five u32 channel counts. A channel name returns EVL1,
/// a u32 record count and records in reverse chronological insertion order.
/// Each record has FILETIME and record ID (u64), event ID, level, task and
/// four field sizes (u32). UTF-8 source, user, computer and event data follow.
/// Integers are little endian. Channel order is Application, Security,
/// Setup, System and ForwardedEvents.
pub const EVENT_LOG: u32 = 80;
/// Maximum records in a manifest channel plus the classic Application log.
pub const EVENT_LOG_LIMIT: usize = 64 + 256;
/// During a session the classic and manifest logs have separate record numbers.
pub const EVENT_LOG_CLASSIC_RECORD: u64 = 1 << 63;
pub const EVENT_LOG_CHANNELS: [&str; 5] = [
    "Application",
    "Security",
    "Setup",
    "System",
    "ForwardedEvents",
];

/// DSK1 followed by a LE u32 disk count. Each disk has its index, flags and
/// partition count (u32 each), total sectors, first usable sector and
/// exclusive usable end (u64 each). Partition records carry
/// number and flags (u32), start and length in sectors, free bytes (u64),
/// type and drive
/// (u8), then byte-sized UTF-8 lengths for the filesystem and volume name.
/// An all-ones free byte count means the volume has no free-space reading.
pub const DISK_MANAGEMENT: u32 = 81;
pub const DISK_GPT: u32 = 1;
pub const DISK_LAYOUT_UNKNOWN: u32 = 2;
pub const DISK_LIMIT: usize = 32;
pub const DISK_PARTITION_LIMIT: usize = 128;
pub const PARTITION_ACTIVE: u32 = 1;
pub const PARTITION_SYSTEM: u32 = 2;
pub const PARTITION_BOOT: u32 = 4;
pub const PARTITION_TYPE_EFI: u8 = 0xef;
pub const PARTITION_TYPE_RESERVED: u8 = 0xfe;
pub const PARTITION_TYPE_RECOVERY: u8 = 0x27;

/// Boot menu snapshot from the active BCD. Header: timeout in seconds
/// (u64::MAX if absent) and entry count (u32). Each entry has an is-default
/// flag and two UTF-8 byte lengths (u32 each), then description and system root.
/// All integers are little endian.
pub const BOOT_MENU: u32 = 82;

/// Run key entries for the current account and both machine registry views.
/// Each record contains source, name length and command length (LE u32),
/// followed by the name and unexpanded command in UTF-8.
pub const STARTUP_REGISTRY: u32 = 83;
pub const STARTUP_RUN_HEADER: usize = 12;
pub const STARTUP_RUN_USER: u32 = 0;
pub const STARTUP_RUN_MACHINE: u32 = 1;
pub const STARTUP_RUN_MACHINE_32: u32 = 2;

/// Mounted system-volume NTFS analysis. Reply is seven LE u64 counters:
/// total bytes, free bytes, file records, nonresident streams, fragmented
/// streams, skipped records, and inspected MFT slots.
pub const DISK_FRAGMENTATION: u32 = 84;
/// Enumerate a key in the caller's native registry view. Reply starts with
/// subkey and value counts (u32), followed by length-prefixed UTF-8 key names,
/// then value type, length-prefixed UTF-8 name and length-prefixed raw data.
pub const REGISTRY_BROWSE: u32 = 85;
/// Input is a LE u32 action followed by length-prefixed name and raw data.
pub const REGISTRY_EDIT: u32 = 86;
pub const REGISTRY_CREATE_KEY: u32 = 1;
pub const REGISTRY_DELETE_VALUE: u32 = 2;
pub const REGISTRY_SET_VALUE: u32 = 3;
pub const REGISTRY_CREATE_VALUE: u32 = 4;
pub const REGISTRY_DELETE_KEY: u32 = 5;
/// Effective local security policy for interactive sign-in. Reply is [0] or [1].
pub const LOCAL_SECURITY_POLICY: u32 = 87;
/// Release a desktop command's result slot when the owning window closes.
pub const COMMAND_DISCARD: u32 = 88;
/// Start an iSCSI SendTargets discovery job at the named portal.
/// The u64 job identifier uses the command poll and discard operations.
pub const ISCSI_DISCOVER: u32 = 89;
/// List machine SOFTWARE restore points or create one using "create:<description>".
/// Each list record is a FILETIME ID (u64 LE), description length (u16 LE),
/// and UTF-8 description. Apply takes place at the end of an authorized restart.
pub const SYSTEM_RESTORE: u32 = 90;
pub const RESTORE_POINT_LIMIT: usize = 32;
pub const RESTORE_DESCRIPTION_LIMIT: usize = 96;
/// Read the UAC slider position with "get" or persist a position with "0" through "3".
pub const UAC_SETTINGS: u32 = 91;
pub const UAC_DEFAULT_LEVEL: u8 = 1;
/// Read the installed TFTP Client state ("get") or set it ("on"/"off").
pub const TFTP_CLIENT_FEATURE: u32 = 92;
/// "get" returns the enabled bit mask. "set" takes [changed, enabled] atomically.
pub const OPTIONAL_WINDOWS_FEATURES: u32 = 93;
pub const OPTIONAL_CLIENT_FEATURES: u32 = OPTIONAL_WINDOWS_FEATURES;
pub const FEATURE_TFTP_CLIENT: u8 = 1;
pub const FEATURE_TELNET_CLIENT: u8 = 2;
pub const FEATURE_TELNET_SERVER: u8 = 4;
pub const FEATURE_XPS_SERVICES: u8 = 8;
pub const FEATURE_IIS_WEB_SERVER: u8 = 16;
/// Start an interactive Telnet job with the command's arguments. Reply is a LE u64 ticket.
pub const TELNET_START: u32 = 94;
/// Exchange console input and output for a ticket. Input begins with a LE u16 byte count.
pub const TELNET_IO: u32 = 95;
pub const TELNET_INPUT_MAX: usize = 256;
pub const TELNET_OUTPUT_MAX: usize = 4096;
pub const TELNET_FINISHED: u32 = 1;
pub const TELNET_INPUT_ACCEPTED: u32 = 2;
/// Read the active IPv4 firewall state with "get" or persist it with "on"/"off".
pub const FIREWALL_SETTINGS: u32 = 96;
/// "list:<offset>" returns a has-more byte followed by rows. Each row has two
/// LE u16 code-unit lengths and the UTF-16LE target and user name. "remove"
/// accepts a UTF-16LE target. "save" accepts three LE u16 code-unit lengths
/// followed by the UTF-16LE target, user name and password. Replies omit secrets.
pub const SESSION_CREDENTIALS: u32 = 97;
pub const CREDENTIAL_PAGE_SIZE: usize = 8;
pub const CREDENTIAL_TARGET_LIMIT: usize = 32767;
pub const CREDENTIAL_USERNAME_LIMIT: usize = 513;
pub const CREDENTIAL_PASSWORD_LIMIT: usize = 1280;
pub const CREDENTIAL_SAVE_MAX_BYTES: usize =
    6 + 2 * (CREDENTIAL_TARGET_LIMIT + CREDENTIAL_USERNAME_LIMIT + CREDENTIAL_PASSWORD_LIMIT);
/// "list" returns consecutive rule records. "add" and "remove" take one
/// exact record. Each record contains direction, block, IP protocol, UTF-8
/// name length, two LE u16 ports (local then remote), then the name bytes.
/// Zero protocol or port means any. Direction is 0 for inbound, 1 for outbound.
pub const FIREWALL_RULES: u32 = 98;
pub const FIREWALL_RULE_NAME_LIMIT: usize = 255;
pub const FIREWALL_RULE_HEADER_BYTES: usize = 8;
pub const FIREWALL_RULE_MAX_BYTES: usize = FIREWALL_RULE_HEADER_BYTES + FIREWALL_RULE_NAME_LIMIT;
pub const FIREWALL_RULE_LIMIT: usize = 128;
