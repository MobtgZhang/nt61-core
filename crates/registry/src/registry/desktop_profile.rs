//! Desktop and theme values in a profile's NTUSER.DAT.
use super::{
    hive::{Hive, KeyNode, ValueType},
    hive_writer::{HiveKey, HiveValue, HiveWriter},
};
use alloc::{format, string::String, vec::Vec};
use nt61_abi::session_bridge::{
    DESKTOP_ICONS, DESKTOP_ICONS_MASK, DESKTOP_ICONS_UNCONFIGURED, SYSTEM_COLOR_COUNT,
};

const THEME_KEY: [&str; 5] = ["Software", "Microsoft", "Windows", "CurrentVersion", "Themes"];
const THEME_VALUE: &str = "CurrentTheme";
const COLOR_NAMES: [&str; SYSTEM_COLOR_COUNT] = [
    "Scrollbar", "Background", "ActiveTitle", "InactiveTitle", "Menu", "Window",
    "WindowFrame", "MenuText", "WindowText", "TitleText", "ActiveBorder", "InactiveBorder",
    "AppWorkspace", "Hilight", "HilightText", "ButtonFace", "ButtonShadow", "GrayText",
    "ButtonText", "InactiveTitleText", "ButtonHilight", "ButtonDkShadow", "ButtonLight",
    "InfoText", "InfoWindow", "", "HotTrackingColor", "GradientActiveTitle",
    "GradientInactiveTitle", "MenuHilight", "MenuBar",
];
const ICON_KEY: [&str; 7] = [
    "Software", "Microsoft", "Windows", "CurrentVersion", "Explorer",
    "HideDesktopIcons", "NewStartPanel",
];

pub fn read_icons(bytes: &[u8]) -> Option<u8> {
    let hive = Hive::parse(bytes).ok()?;
    let mut node = hive.root().ok()?;
    for name in ICON_KEY {
        let Some(next) = hive.find_subkey(&node, name).ok()? else {
            return Some(DESKTOP_ICONS_UNCONFIGURED);
        };
        node = next;
    }
    let mut mask = DESKTOP_ICONS_UNCONFIGURED;
    for (index, id) in DESKTOP_ICONS.iter().enumerate() {
        let Some(value) = hive.find_value(&node, id).ok()? else {
            continue;
        };
        if value.value_type == ValueType::DWord {
            if value.as_u32()? == 0 {
                mask |= 1 << index;
            } else {
                mask &= !(1 << index);
            }
        }
    }
    Some(mask)
}

pub fn update_icons(previous: Option<&[u8]>, mask: u8) -> Option<Vec<u8>> {
    if mask & !DESKTOP_ICONS_MASK != 0 {
        return None;
    }
    let mut root = profile_root(previous)?;
    let mut key = &mut root;
    for name in ICON_KEY {
        key = child(key, name);
    }
    for (index, id) in DESKTOP_ICONS.iter().enumerate() {
        let hidden = u32::from(mask & (1 << index) == 0);
        key.values.retain(|v| !v.name.eq_ignore_ascii_case(id));
        key.values.push(HiveValue {
            name: (*id).into(),
            value_type: ValueType::DWord,
            data: hidden.to_le_bytes().to_vec(),
        });
    }
    HiveWriter::new().serialise(&root, 0).ok()
}

pub fn read_theme(bytes: &[u8]) -> Option<Option<String>> {
    let hive = Hive::parse(bytes).ok()?;
    let mut node = hive.root().ok()?;
    for name in THEME_KEY {
        let Some(next) = hive.find_subkey(&node, name).ok()? else {
            return Some(None);
        };
        node = next;
    }
    match hive.find_value(&node, THEME_VALUE).ok()? {
        Some(value) if value.value_type == ValueType::String => Some(Some(value.as_utf16_string()?)),
        _ => Some(None),
    }
}

pub fn read_colors(
    bytes: &[u8],
    mut colors: [u32; SYSTEM_COLOR_COUNT],
) -> Option<[u32; SYSTEM_COLOR_COUNT]> {
    let hive = Hive::parse(bytes).ok()?;
    let Some(panel) = hive.find_subkey(&hive.root().ok()?, "Control Panel").ok()? else {
        return Some(colors);
    };
    let Some(key) = hive.find_subkey(&panel, "Colors").ok()? else {
        return Some(colors);
    };
    for (color, name) in colors.iter_mut().zip(COLOR_NAMES).filter(|(_, name)| !name.is_empty()) {
        let Some(value) = hive.find_value(&key, name).ok()? else {
            continue;
        };
        if value.value_type != ValueType::String {
            continue;
        }
        let Some(value) = value.as_utf16_string() else {
            continue;
        };
        let mut parts = value.split_ascii_whitespace();
        let mut channel = || parts.next()?.parse::<u8>().ok().map(u32::from);
        if let (Some(r), Some(g), Some(b)) = (channel(), channel(), channel()) {
            if parts.next().is_none() {
                *color = r | g << 8 | b << 16;
            }
        }
    }
    Some(colors)
}

pub fn update_colors(
    previous: Option<&[u8]>,
    colors: &[u32; SYSTEM_COLOR_COUNT],
) -> Option<Vec<u8>> {
    let mut root = profile_root(previous)?;
    set_colors(&mut root, colors);
    HiveWriter::new().serialise(&root, 0).ok()
}

fn set_colors(root: &mut HiveKey, colors: &[u32; SYSTEM_COLOR_COUNT]) {
    let key = child(child(root, "Control Panel"), "Colors");
    for (&color, name) in colors.iter().zip(COLOR_NAMES).filter(|(_, name)| !name.is_empty()) {
        set_string(key, name, &format!("{} {} {}", color & 255, color >> 8 & 255, color >> 16 & 255));
    }
}

pub fn read(bytes: &[u8]) -> Option<(String, String, String)> {
    let hive = Hive::parse(bytes).ok()?;
    let defaults = || {
        (
            "C:\\Windows\\Web\\Wallpaper\\Windows\\img0.jpg".into(),
            "10".into(),
            "0".into(),
        )
    };
    let Some(panel) = hive.find_subkey(&hive.root().ok()?, "Control Panel").ok()? else {
        return Some(defaults());
    };
    let Some(desktop) = hive.find_subkey(&panel, "Desktop").ok()? else {
        return Some(defaults());
    };
    let string = |name, fallback: &str| match hive.find_value(&desktop, name).ok()? {
        Some(value) if value.value_type == ValueType::String => value.as_utf16_string(),
        Some(_) => None,
        None => Some(fallback.into()),
    };
    Some((
        string(
            "Wallpaper",
            "C:\\Windows\\Web\\Wallpaper\\Windows\\img0.jpg",
        )?,
        string("WallpaperStyle", "10")?,
        string("TileWallpaper", "0")?,
    ))
}

fn copy(hive: &Hive<'_>, node: &KeyNode, depth: usize, budget: &mut usize) -> Option<HiveKey> {
    if depth > 64 || *budget == 0 {
        return None;
    }
    *budget -= 1;
    let mut key = HiveKey::new(&node.name);
    key.flags = node.flags;
    key.last_write_time = hive.last_write_time(node).ok()?;
    key.security = hive.key_security(node).ok()?.map(<[u8]>::to_vec);
    for v in hive.values(node).ok()? {
        key.values.push(HiveValue {
            name: v.name,
            value_type: v.value_type,
            data: v.data,
        });
    }
    for child in hive.subkeys(node).ok()? {
        key.subkeys.push(copy(hive, &child, depth + 1, budget)?);
    }
    Some(key)
}

fn child<'a>(key: &'a mut HiveKey, name: &str) -> &'a mut HiveKey {
    let index = match key
        .subkeys
        .iter()
        .position(|k| nt61_boot_types::unicode::eq_ignore_case(&k.name, name))
    {
        Some(i) => i,
        None => {
            key.subkeys.push(HiveKey {
                security: key.security.clone(),
                ..HiveKey::new(name)
            });
            key.subkeys.len() - 1
        }
    };
    &mut key.subkeys[index]
}

fn profile_root(previous: Option<&[u8]>) -> Option<HiveKey> {
    if let Some(bytes) = previous {
        let hive = Hive::parse(bytes).ok()?;
        copy(&hive, &hive.root().ok()?, 0, &mut 8192)
    } else {
        Some(HiveKey::new(""))
    }
}

fn set_string(key: &mut HiveKey, name: &str, text: &str) {
    key.values
        .retain(|v| !nt61_boot_types::unicode::eq_ignore_case(&v.name, name));
    key.values.push(HiveValue {
        name: name.into(),
        value_type: ValueType::String,
        data: text
            .encode_utf16()
            .chain(core::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect(),
    });
}

pub fn update_theme(previous: Option<&[u8]>, path: &str) -> Option<Vec<u8>> {
    let mut root = profile_root(previous)?;
    set_theme(&mut root, path);
    HiveWriter::new().serialise(&root, 0).ok()
}

fn set_theme(mut key: &mut HiveKey, path: &str) {
    for name in THEME_KEY {
        key = child(key, name);
    }
    set_string(key, THEME_VALUE, path);
}

/// Preserve the existing key/value tree, key timestamps and security descriptors.
pub fn update(previous: Option<&[u8]>, path: &str, style: &str, tile: &str) -> Option<Vec<u8>> {
    let mut root = profile_root(previous)?;
    set_wallpaper(&mut root, path, style, tile);
    HiveWriter::new().serialise(&root, 0).ok()
}

/// Apply the wallpaper and visual style in one profile write.
pub fn apply_theme(
    previous: Option<&[u8]>,
    theme: &str,
    wallpaper: &str,
    style: &str,
    tile: &str,
    colors: &[u32; SYSTEM_COLOR_COUNT],
) -> Option<Vec<u8>> {
    let mut root = profile_root(previous)?;
    set_theme(&mut root, theme);
    set_wallpaper(&mut root, wallpaper, style, tile);
    set_colors(&mut root, colors);
    HiveWriter::new().serialise(&root, 0).ok()
}

fn set_wallpaper(root: &mut HiveKey, path: &str, style: &str, tile: &str) {
    let desktop = child(child(root, "Control Panel"), "Desktop");
    for (name, text) in [
        ("Wallpaper", path),
        ("WallpaperStyle", style),
        ("TileWallpaper", tile),
    ] {
        set_string(desktop, name, text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn desktop_values_roundtrip_without_removing_other_values() {
        let mut root = HiveKey::new("");
        let descriptor = alloc::vec![1, 0, 0, 128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        root.security = Some(descriptor.clone());
        child(&mut root, "Software").last_write_time = 123;
        child(&mut root, "Software").values.push(HiveValue {
            name: "ExistingBinary".into(),
            value_type: ValueType::Binary,
            data: alloc::vec![0, 255, 1, 128],
        });
        child(child(&mut root, "Control Panel"), "Desktop")
            .values
            .push(HiveValue {
                name: "ExistingDword".into(),
                value_type: ValueType::DWord,
                data: 73u32.to_le_bytes().to_vec(),
            });
        let original = HiveWriter::new().serialise(&root, 0).unwrap();
        let first = update(
            Some(&original),
            "C:\\Windows\\Web\\Wallpaper\\Windows\\img0.jpg",
            "10",
            "0",
        )
        .unwrap();
        assert_eq!(read(&first).unwrap().1, "10");
        let next = update(Some(&first), "C:\\Pictures\\test.jpg", "0", "1").unwrap();
        assert_eq!(
            read(&next).unwrap(),
            ("C:\\Pictures\\test.jpg".into(), "0".into(), "1".into())
        );
        let hive = Hive::parse(&next).unwrap();
        let root = hive.root().unwrap();
        assert_eq!(
            hive.key_security(&root).unwrap(),
            Some(descriptor.as_slice())
        );
        let software = hive.find_subkey(&root, "Software").unwrap().unwrap();
        assert_eq!(hive.last_write_time(&software).unwrap(), 123);
        assert_eq!(
            hive.key_security(&software).unwrap(),
            Some(descriptor.as_slice())
        );
        assert_eq!(
            hive.find_value(&software, "ExistingBinary")
                .unwrap()
                .unwrap()
                .data,
            [0, 255, 1, 128]
        );
        let panel = hive.find_subkey(&root, "Control Panel").unwrap().unwrap();
        let desktop = hive.find_subkey(&panel, "Desktop").unwrap().unwrap();
        assert_eq!(
            hive.find_value(&desktop, "ExistingDword")
                .unwrap()
                .unwrap()
                .data,
            73u32.to_le_bytes()
        );
        assert!(update(Some(b"invalid hive"), "x", "0", "0").is_none());
    }
    #[test]
    fn missing_settings_default_but_corrupt_hives_are_rejected() {
        let bytes = HiveWriter::new().serialise(&HiveKey::new(""), 0).unwrap();
        let expected = (
            "C:\\Windows\\Web\\Wallpaper\\Windows\\img0.jpg".into(),
            "10".into(),
            "0".into(),
        );
        assert_eq!(read(&bytes), Some(expected));
        assert!(read(b"invalid hive").is_none());
    }

    #[test]
    fn theme_and_wallpaper_updates_preserve_each_other() {
        let original = update(None, "C:\\Pictures\\first.jpg", "0", "1").unwrap();
        assert_eq!(read_theme(&original), Some(None));
        let classic = "C:\\Windows\\Resources\\Ease of Access Themes\\classic.theme";
        let themed = update_theme(Some(&original), classic).unwrap();
        assert_eq!(read_theme(&themed), Some(Some(classic.into())));
        assert_eq!(read(&themed), read(&original));

        let wallpaper = update(Some(&themed), "C:\\Pictures\\second.jpg", "6", "0").unwrap();
        assert_eq!(read_theme(&wallpaper), Some(Some(classic.into())));
        let basic = "C:\\Windows\\Resources\\Ease of Access Themes\\basic.theme";
        let switched = update_theme(Some(&wallpaper), basic).unwrap();
        assert_eq!(read_theme(&switched), Some(Some(basic.into())));
        assert_eq!(read(&switched), read(&wallpaper));
        assert!(update_theme(Some(b"invalid hive"), basic).is_none());
    }

    #[test]
    fn applying_a_visual_style_updates_theme_and_background_together() {
        let original = update(None, "C:\\Pictures\\first.jpg", "0", "1").unwrap();
        let classic = "C:\\Windows\\Resources\\Ease of Access Themes\\classic.theme";
        let mut palette = [0; SYSTEM_COLOR_COUNT];
        palette[1] = 0xD49A23;
        let switched = apply_theme(Some(&original), classic, "", "10", "0", &palette).unwrap();
        assert_eq!(read_theme(&switched), Some(Some(classic.into())));
        assert_eq!(read(&switched), Some(("".into(), "10".into(), "0".into())));
        assert_eq!(read_colors(&switched, [0; SYSTEM_COLOR_COUNT]), Some(palette));
        assert!(apply_theme(Some(b"invalid hive"), classic, "", "10", "0", &palette).is_none());

        palette[1] = 0x16CBEA;
        let changed = update_colors(Some(&switched), &palette).unwrap();
        assert_eq!(read_colors(&changed, [0; SYSTEM_COLOR_COUNT]), Some(palette));
        assert_eq!(read(&changed), read(&switched));
        assert_eq!(read_theme(&changed), read_theme(&switched));
    }

    #[test]
    fn desktop_icon_visibility_roundtrips_without_replacing_wallpaper() {
        let original = update(None, "C:\\Pictures\\first.jpg", "0", "1").unwrap();
        assert_eq!(read_icons(&original), Some(DESKTOP_ICONS_UNCONFIGURED));
        for mask in [0, 1 << 3, DESKTOP_ICONS_MASK] {
            let saved = update_icons(Some(&original), mask).unwrap();
            assert_eq!(read_icons(&saved), Some(mask));
            assert_eq!(read(&saved), read(&original));
        }
        assert!(update_icons(Some(&original), 0x80).is_none());
    }
}
