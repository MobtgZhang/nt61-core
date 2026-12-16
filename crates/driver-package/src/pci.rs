use crate::Model;
use alloc::{format, string::String, vec::Vec};

/// Configuration-space identity used for exact Windows INF model matching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciIdentity {
    pub vendor: u16,
    pub device: u16,
    /// Subsystem vendor and subsystem device IDs, in that order.
    pub subsystem: Option<(u16, u16)>,
    pub revision: u8,
    /// Class, subclass and programming interface in the low 24 bits.
    pub class: u32,
}

impl PciIdentity {
    /// Ordinary PCI IDs from most specific to least specific, including the
    /// compatible class IDs used by in-box packages such as display.inf.
    /// The result supplies candidates for exact matching, independent of rank.
    pub fn match_ids(self) -> Vec<String> {
        self.match_id_lists().0
    }

    fn match_id_lists(self) -> (Vec<String>, usize) {
        let vendor = format!(r"PCI\VEN_{:04X}", self.vendor);
        let device = format!("{vendor}&DEV_{:04X}", self.device);
        let revision = format!("&REV_{:02X}", self.revision);
        let class = format!("&CC_{:06X}", self.class & 0xFF_FFFF);
        let subclass = &class[..class.len() - 2];
        let mut ids = Vec::with_capacity(11);
        if let Some((vendor, device_id)) = self.subsystem.filter(|&(vendor, _)| {
            vendor != 0 && vendor != u16::MAX
        }) {
            let subsystem = format!("{device}&SUBSYS_{device_id:04X}{vendor:04X}");
            ids.push(format!("{subsystem}{revision}"));
            ids.push(subsystem);
        }
        ids.extend([
            format!("{device}{revision}"),
            device.clone(),
            format!("{device}{class}"),
            format!("{device}{subclass}"),
        ]);
        let hardware_count = ids.len();
        ids.extend([
            format!("{vendor}{class}"),
            format!("{vendor}{subclass}"),
            vendor,
            format!(r"PCI\{}", &class[1..]),
            format!(r"PCI\{}", &subclass[1..]),
        ]);
        (ids, hardware_count)
    }

    /// Compute the Windows Vista/7 identifier score for this PCI device and
    /// an INF model. The Windows 7 PCI hardware list includes the device and
    /// class combinations, while the compatible list repeats the last four
    /// hardware IDs before its vendor-only and class-only entries.
    pub fn identifier_score(self, model: &Model) -> Option<u16> {
        let (ids, hardware_count) = self.match_id_lists();
        let hardware = &ids[..hardware_count];
        let compatible = &ids[hardware_count - 4..];
        model.ids.iter().enumerate().filter(|(_, id)| !id.is_empty())
            .filter_map(|(index, model_id)| {
                let position = |list: &[String]| {
                    list.iter().position(|id| id.eq_ignore_ascii_case(model_id))
                        .map(|index| index as u16)
                };
                let compatible_model_id = index != 0;
                if let Some(position) = position(hardware) {
                    return Some(if compatible_model_id { 0x1000 } else { 0 } + position);
                }
                let position = position(compatible)?;
                if compatible_model_id {
                    // Compatible IDs in the same model are ordered after the
                    // primary hardware ID. The first compatible ID is slot 0.
                    let index = u16::try_from(index - 1).ok()?;
                    (index <= 0xF).then(|| 0x3000 + index * 0x100 + position)
                } else {
                    Some(0x2000 + position)
                }
            })
            .min()
    }
}
