//! BCDEdit's store model. Parses and rewrites actual REGF keys, never synthesized entries.
use crate::registry::{
    hive::{Hive, KeyNode, ValueType},
    hive_writer::{HiveKey, HiveValue, HiveWriter},
};
use alloc::{format, string::String, vec::Vec};
pub const BOOTMGR: &str = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}";
pub struct Store {
    root: HiveKey,
}

pub struct BootMenuEntry {
    pub description: String,
    pub system_root: String,
    pub is_default: bool,
}

pub struct BootMenu {
    pub timeout_seconds: Option<u64>,
    pub entries: Vec<BootMenuEntry>,
}
fn copy_key(h: &Hive<'_>, n: &KeyNode, depth: usize) -> Result<HiveKey, &'static str> {
    if depth > 32 {
        return Err("BCD tree nesting is too deep.");
    }
    let mut out = HiveKey::new(&n.name);
    out.flags = n.flags;
    for v in h.values(n).map_err(|_| "Invalid BCD values.")? {
        out.values.push(HiveValue {
            name: v.name,
            value_type: v.value_type,
            data: v.data,
        });
    }
    for child in h.subkeys(n).map_err(|_| "Invalid BCD subkeys.")? {
        out.subkeys.push(copy_key(h, &child, depth + 1)?);
    }
    Ok(out)
}
fn child<'a>(key: &'a HiveKey, name: &str) -> Option<&'a HiveKey> {
    key.subkeys
        .iter()
        .find(|k| k.name.eq_ignore_ascii_case(name))
}
fn child_mut<'a>(key: &'a mut HiveKey, name: &str) -> Option<&'a mut HiveKey> {
    key.subkeys
        .iter_mut()
        .find(|k| k.name.eq_ignore_ascii_case(name))
}
fn element<'a>(object: &'a HiveKey, kind: &str) -> Option<&'a HiveValue> {
    child(child(object, "Elements")?, kind)?
        .values
        .iter()
        .find(|value| value.name.eq_ignore_ascii_case("Element"))
}

fn object_list(value: &HiveValue) -> Vec<String> {
    match value.value_type {
        ValueType::MultiString => {
            let words: Vec<_> = value
                .data
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            words
                .split(|word| *word == 0)
                .filter(|name| !name.is_empty())
                .filter_map(|name| String::from_utf16(name).ok())
                .collect()
        }
        ValueType::Binary => value
            .data
            .chunks_exact(16)
            .map(|guid| {
                let first = u32::from_le_bytes(guid[..4].try_into().unwrap());
                let second = u16::from_le_bytes(guid[4..6].try_into().unwrap());
                let third = u16::from_le_bytes(guid[6..8].try_into().unwrap());
                let fourth = u16::from_be_bytes(guid[8..10].try_into().unwrap());
                let mut tail = [0; 8];
                tail[2..].copy_from_slice(&guid[10..]);
                let last = u64::from_be_bytes(tail);
                format!("{{{first:08x}-{second:04x}-{third:04x}-{fourth:04x}-{last:012x}}}")
            })
            .collect(),
        _ => Vec::new(),
    }
}
fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain(core::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}
fn string(data: &[u8]) -> Option<String> {
    if data.len() % 2 != 0 {
        return None;
    }
    String::from_utf16(
        &data
            .chunks_exact(2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
            .take_while(|u| *u != 0)
            .collect::<Vec<_>>(),
    )
    .ok()
}
impl Store {
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() > 4 * 1024 * 1024 {
            return Err("BCD store is too large.");
        }
        let hive =
            Hive::parse(bytes).map_err(|_| "The boot configuration data store is invalid.")?;
        let root = copy_key(&hive, &hive.root().map_err(|_| "Missing BCD root.")?, 0)?;
        let store = Self { root };
        if store.objects()?.subkeys.is_empty() {
            return Err("BCD has no boot objects.");
        }
        Ok(store)
    }
    fn objects(&self) -> Result<&HiveKey, &'static str> {
        let root = child(&self.root, "NewStoreRoot").unwrap_or(&self.root);
        child(root, "Objects").ok_or("The store contains no BCD Objects key.")
    }
    fn objects_mut(&mut self) -> Result<&mut HiveKey, &'static str> {
        let root = if self
            .root
            .subkeys
            .iter()
            .any(|k| k.name.eq_ignore_ascii_case("NewStoreRoot"))
        {
            child_mut(&mut self.root, "NewStoreRoot").unwrap()
        } else {
            &mut self.root
        };
        child_mut(root, "Objects").ok_or("The store contains no BCD Objects key.")
    }
    fn resolve(&self, id: &str) -> Result<String, &'static str> {
        let name: String = if id.eq_ignore_ascii_case("{bootmgr}") {
            BOOTMGR.into()
        } else if id.eq_ignore_ascii_case("{default}") || id.eq_ignore_ascii_case("{current}") {
            return Err("This store does not record a resolvable current/default alias. Use an explicit identifier from /enum all.");
        } else {
            id.into()
        };
        self.objects()?
            .subkeys
            .iter()
            .find(|k| k.name.eq_ignore_ascii_case(&name))
            .map(|k| k.name.clone())
            .ok_or("The specified boot entry does not exist.")
    }
    fn elements_mut(&mut self, id: &str) -> Result<&mut HiveKey, &'static str> {
        let id = self.resolve(id)?;
        let o = child_mut(self.objects_mut()?, &id).ok_or("Entry not found.")?;
        child_mut(o, "Elements").ok_or("Missing Elements key.")
    }
    pub fn boot_menu(&self) -> Result<BootMenu, &'static str> {
        let objects = self.objects()?;
        let manager = child(objects, BOOTMGR).ok_or("Boot Manager is missing from the store.")?;
        let default = element(manager, "23000003").and_then(|value| {
            if value.value_type == ValueType::Binary {
                object_list(value).into_iter().next()
            } else {
                string(&value.data)
            }
        });
        let timeout_seconds = element(manager, "25000004")
            .filter(|value| value.value_type == ValueType::Binary)
            .and_then(|value| Some(u64::from_le_bytes(value.data.as_slice().try_into().ok()?)))
            .or_else(|| {
                let legacy = element(manager, "15000011")?;
                Some(u64::from(u32::from_le_bytes(
                    legacy.data.as_slice().try_into().ok()?,
                )))
            });
        let order = element(manager, "24000001")
            .or_else(|| element(manager, "14000006"))
            .map(object_list)
            .unwrap_or_else(|| default.iter().cloned().collect());
        let entries = order
            .iter()
            .filter_map(|id| {
                let object = child(objects, id)?;
                let description = string(&element(object, "12000004")?.data)?;
                let system_root = element(object, "22000002")
                    .and_then(|value| string(&value.data))
                    .unwrap_or_default();
                let is_default = default
                    .as_ref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(id));
                Some(BootMenuEntry {
                    description,
                    system_root,
                    is_default,
                })
            })
            .collect();
        Ok(BootMenu {
            timeout_seconds,
            entries,
        })
    }
    pub fn set(&mut self, id: &str, field: &str, value: &str) -> Result<(), &'static str> {
        let (kind, value_type, data) = match field.to_ascii_lowercase().as_str() {
            "timeout" => {
                if !id.eq_ignore_ascii_case("{bootmgr}") && !id.eq_ignore_ascii_case(BOOTMGR) {
                    return Err("Timeout belongs to {bootmgr}.");
                }
                let n = value.parse::<u32>().map_err(|_| "Invalid timeout.")?;
                (
                    "25000004",
                    ValueType::Binary,
                    u64::from(n).to_le_bytes().to_vec(),
                )
            }
            "description" => ("12000004", ValueType::String, wide(value)),
            "locale" => ("12000005", ValueType::String, wide(value)),
            "path" => {
                if !value.starts_with('\\') {
                    return Err("The application path must be absolute.");
                }
                ("12000002", ValueType::String, wide(value))
            }
            "systemroot" => {
                if !value.starts_with('\\') {
                    return Err("Systemroot must be absolute.");
                }
                ("22000002", ValueType::String, wide(value))
            }
            "loadoptions" => ("22000001", ValueType::String, wide(value)),
            _ => return Err("This BCD element is not supported by the boot loader."),
        };
        if data.len() > 2048 || value.contains('\0') {
            return Err("BCD element is too long or contains NUL.");
        }
        let elements = self.elements_mut(id)?;
        if child(elements, kind).is_none() {
            elements.subkeys.push(HiveKey::new(kind));
        }
        let element = child_mut(elements, kind).unwrap();
        element
            .values
            .retain(|v| !v.name.eq_ignore_ascii_case("Element"));
        element.values.push(HiveValue {
            name: "Element".into(),
            value_type,
            data,
        });
        Ok(())
    }
    pub fn enumerate(&self, id: Option<&str>) -> Result<String, &'static str> {
        let selected = id
            .filter(|id| !id.eq_ignore_ascii_case("all"))
            .map(|id| self.resolve(id))
            .transpose()?;
        let mut out = String::new();
        for object in &self.objects()?.subkeys {
            if selected
                .as_ref()
                .is_some_and(|id| !id.eq_ignore_ascii_case(&object.name))
            {
                continue;
            }
            out.push_str(if object.name.eq_ignore_ascii_case(BOOTMGR) {
                "Windows Boot Manager\r\n--------------------\r\n"
            } else {
                "Windows Boot Loader\r\n-------------------\r\n"
            });
            out.push_str(&format!("identifier              {}\r\n", object.name));
            if let Some(elements) = child(object, "Elements") {
                for e in &elements.subkeys {
                    if let Some(v) = e
                        .values
                        .iter()
                        .find(|v| v.name.eq_ignore_ascii_case("Element"))
                    {
                        let label = match e.name.as_str() {
                            "12000004" => "description",
                            "12000002" => "path",
                            "12000005" => "locale",
                            "22000002" => "systemroot",
                            "22000001" => "loadoptions",
                            "25000004" if object.name.eq_ignore_ascii_case(BOOTMGR) => "timeout",
                            "15000011" => "timeout",
                            _ => &e.name,
                        };
                        let value = match v.value_type {
                            ValueType::String | ValueType::ExpandString => {
                                string(&v.data).unwrap_or_else(|| "<invalid string>".into())
                            }
                            ValueType::DWord if v.data.len() == 4 => {
                                format!("{}", u32::from_le_bytes(v.data[..4].try_into().unwrap()))
                            }
                            ValueType::Binary if label == "timeout" && v.data.len() == 8 => {
                                format!("{}", u64::from_le_bytes(v.data[..8].try_into().unwrap()))
                            }
                            ValueType::MultiString => String::from_utf16_lossy(
                                &v.data
                                    .chunks_exact(2)
                                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                                    .collect::<Vec<_>>(),
                            )
                            .replace('\0', " "),
                            _ => v.data.iter().map(|b| format!("{b:02X}")).collect(),
                        };
                        out.push_str(&format!("{label:<24}{value}\r\n"));
                    }
                }
            }
            out.push_str("\r\n");
        }
        Ok(out)
    }
    pub fn bytes(&self) -> Result<Vec<u8>, &'static str> {
        HiveWriter::new().serialise(&self.root, 0)
    }
}
