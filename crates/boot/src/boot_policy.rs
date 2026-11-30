use nt61_boot_types::{boot_options::BootOptions, boot_types::BootMode};

const MAGIC: [u8; 4] = *b"NT61";
pub const SIZE: usize = 12;

pub fn encode(guid: &[u8; 16], options: BootOptions) -> [u8; SIZE] {
    let mut bytes = [0; SIZE];
    bytes[..4].copy_from_slice(&MAGIC);
    bytes[4..8].copy_from_slice(&(options.mode(guid) as u32).to_le_bytes());
    bytes[8..].copy_from_slice(&options.0.to_le_bytes());
    bytes
}

pub fn decode(bytes: [u8; SIZE]) -> Option<(BootMode, BootOptions)> {
    if bytes[..4] != MAGIC {
        return None;
    }
    let mode = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
    let flags = u32::from_le_bytes(bytes[8..].try_into().ok()?);
    Some((BootMode::from_u32(mode), BootOptions(flags)))
}
