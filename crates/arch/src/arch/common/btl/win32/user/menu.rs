use super::{ApiError, String, Vec};

const FIRST_HANDLE: u64 = 0x6300_0000;
const ITEM_LIMIT: usize = 512;
const PROCESS_MENU_LIMIT: usize = 4096;
const DISABLED: u32 = 3;
const CHECKED: u32 = 8;
const BY_POSITION: u32 = 0x400;
const POPUP: u32 = 0x10;
const SEPARATOR: u32 = 0x800;

#[derive(Clone)]
pub(super) enum Resource {
    Id(u16),
    Name(String),
}

impl Resource {
    pub(super) fn as_name(&self) -> Result<u16, &str> {
        match self {
            Self::Id(id) => Ok(*id),
            Self::Name(name) => Err(name),
        }
    }
}

struct Item {
    id: u32,
    state: u32,
    kind: u32,
    child: Option<usize>,
    label: String,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
    left: usize,
    extended: bool,
}

impl Cursor<'_> {
    fn take<const WIDTH: usize>(&mut self) -> Option<[u8; WIDTH]> {
        let end = self.position.checked_add(WIDTH)?;
        let bytes = self.bytes.get(self.position..end)?.try_into().ok()?;
        self.position = end;
        Some(bytes)
    }

    fn word(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take()?))
    }

    fn dword(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take()?))
    }

    fn menu(&mut self, menus: &mut Vec<Vec<Item>>, depth: usize) -> Option<usize> {
        if depth > 16 {
            return None;
        }
        let index = menus.len();
        menus.push(Vec::new());
        loop {
            self.left = self.left.checked_sub(1)?;
            let (id, state, kind, popup, end) = if self.extended {
                self.position = self.position.next_multiple_of(4);
                let kind = self.dword()?;
                let state = self.dword()?;
                let id = self.dword()?;
                let flags = self.word()?;
                (id, state, kind, flags & 1 != 0, flags & 0x80 != 0)
            } else {
                let flags = u32::from(self.word()?);
                let popup = flags & POPUP != 0;
                let id = if popup { 0 } else { u32::from(self.word()?) };
                (
                    id,
                    flags & (DISABLED | CHECKED),
                    flags & !(DISABLED | CHECKED | POPUP | 0x80),
                    popup,
                    flags & 0x80 != 0,
                )
            };
            let mut label = Vec::new();
            loop {
                let unit = self.word()?;
                if unit == 0 {
                    break;
                }
                label.push(unit);
            }
            let child = if popup {
                if self.extended {
                    self.position = self.position.next_multiple_of(4);
                    self.dword()?;
                }
                Some(self.menu(menus, depth + 1)?)
            } else {
                None
            };
            let kind = if !self.extended && label.is_empty() && id == 0 && !popup {
                kind | SEPARATOR
            } else {
                kind
            };
            menus[index].push(Item {
                id,
                state,
                kind,
                child,
                label: String::from_utf16_lossy(&label),
            });
            if end {
                return Some(index);
            }
        }
    }
}

fn parse(bytes: &[u8]) -> Option<Vec<Vec<Item>>> {
    let mut cursor = Cursor {
        bytes,
        position: 0,
        left: ITEM_LIMIT,
        extended: false,
    };
    cursor.extended = match cursor.word()? {
        0 => false,
        1 => true,
        _ => return None,
    };
    let offset = usize::from(cursor.word()?);
    if cursor.extended && offset < 4 {
        return None;
    }
    cursor.position = cursor.position.checked_add(offset)?;
    let mut menus = Vec::new();
    cursor.menu(&mut menus, 0)?;
    Some(menus)
}

struct Tree {
    owner: u32,
    first: u64,
    menus: Vec<Vec<Item>>,
}

#[derive(Default)]
pub(super) struct Menus {
    trees: Vec<Tree>,
    allocated: u64,
}

impl Menus {
    pub(super) fn popup_packet(
        &self,
        handle: u64,
        packet: &mut super::w::Packet,
    ) -> Result<(), ApiError> {
        use super::w;
        let (tree, menu) = self.locate(handle).ok_or(1401u32)?;
        let items = &self.trees[tree].menus[menu];
        if items.len() > w::POPUP_MAX_ITEMS {
            return Err(120u32.into());
        }
        packet.values[9] = items.len() as u32;
        for (index, item) in items.iter().enumerate() {
            if item.child.is_some()
                || item.kind & !SEPARATOR != 0
                || item.label.len() >= w::POPUP_ITEM_STRIDE
                || item.label.contains('\0')
            {
                return Err(120u32.into());
            }
            packet.values[22 + index * 2] = item.id;
            packet.values[23 + index * 2] = item.kind | item.state;
            let offset = index % 4 * w::POPUP_ITEM_STRIDE;
            packet.text[index / 4][offset..offset + item.label.len()]
                .copy_from_slice(item.label.as_bytes());
        }
        Ok(())
    }

    pub(super) fn load(&mut self, hwnd: u32, bytes: &[u8]) -> Result<u64, ApiError> {
        let menus = parse(bytes).ok_or(13u32)?;
        self.insert(hwnd, menus)
    }

    pub(super) fn create_popup(&mut self) -> Result<u64, ApiError> {
        self.insert(0, alloc::vec![Vec::new()])
    }

    pub(super) fn append(
        &mut self,
        handle: u64,
        flags: u32,
        id: u32,
        label: String,
    ) -> Result<(), ApiError> {
        let (tree, menu) = self.locate(handle).ok_or(1401u32)?;
        if flags & !(DISABLED | CHECKED | SEPARATOR | 0x60) != 0 {
            return Err(120u32.into());
        }
        if label.encode_utf16().count() > 1024 {
            return Err(87u32.into());
        }
        let process_items = self
            .trees
            .iter()
            .flat_map(|tree| &tree.menus)
            .map(Vec::len)
            .sum::<usize>();
        let entries = &mut self.trees[tree].menus[menu];
        if entries.len() >= ITEM_LIMIT || process_items >= PROCESS_MENU_LIMIT {
            return Err(8u32.into());
        }
        entries.push(Item {
            id,
            state: flags & (DISABLED | CHECKED),
            kind: flags & (SEPARATOR | 0x60),
            child: None,
            label,
        });
        Ok(())
    }

    pub(super) fn destroy(&mut self, handle: u64) -> Result<(), ApiError> {
        let (tree, _) = self
            .locate(handle)
            .filter(|&(tree, menu)| menu == 0 && self.trees[tree].owner == 0)
            .ok_or(1401u32)?;
        self.trees.remove(tree);
        Ok(())
    }

    fn insert(&mut self, hwnd: u32, menus: Vec<Vec<Item>>) -> Result<u64, ApiError> {
        if self
            .trees
            .iter()
            .map(|tree| tree.menus.len())
            .sum::<usize>()
            + menus.len()
            > PROCESS_MENU_LIMIT
        {
            return Err(8u32.into());
        }
        let first = FIRST_HANDLE + self.allocated;
        self.allocated = self
            .allocated
            .checked_add(menus.len() as u64)
            .filter(|count| *count < 0x0100_0000)
            .ok_or(8u32)?;
        self.trees.push(Tree {
            owner: hwnd,
            first,
            menus,
        });
        Ok(first)
    }

    pub(super) fn release_window(&mut self, hwnd: u32) {
        self.trees.retain(|tree| tree.owner != hwnd);
    }

    fn locate(&self, handle: u64) -> Option<(usize, usize)> {
        self.trees
            .iter()
            .enumerate()
            .find_map(|(tree_index, tree)| {
                let menu_index = usize::try_from(handle.checked_sub(tree.first)?).ok()?;
                (menu_index < tree.menus.len()).then_some((tree_index, menu_index))
            })
    }

    pub(super) fn contains(&self, handle: u64) -> bool {
        self.locate(handle).is_some()
    }

    pub(super) fn submenu(&self, handle: u64, position: u32) -> u64 {
        let Some((tree, menu)) = self.locate(handle) else {
            return 0;
        };
        let tree = &self.trees[tree];
        tree.menus[menu]
            .get(position as usize)
            .and_then(|item| item.child)
            .map_or(0, |child| tree.first + child as u64)
    }

    pub(super) fn label(&self, handle: u64, item: u32, flags: u32) -> Result<&str, ApiError> {
        let (tree, menu) = self.locate(handle).ok_or(1401u32)?;
        let menus = &self.trees[tree].menus;
        let (owner, position) = locate_item(menus, menu, item, flags)?;
        Ok(&menus[owner][position].label)
    }

    pub(super) fn update(
        &mut self,
        api: &str,
        handle: u64,
        item: u32,
        flags: u32,
    ) -> Result<u64, ApiError> {
        let (tree, menu) = self.locate(handle).ok_or(1401u32)?;
        let menus = &mut self.trees[tree].menus;
        let (owner, position) = locate_item(menus, menu, item, flags)?;
        let entry = &menus[owner][position];
        let mask = match api {
            "GetMenuState" => {
                let value = if let Some(child) = entry.child {
                    ((menus[child].len().min(255) as u32) << 8)
                        | (entry.state | entry.kind | POPUP) & 0xff
                } else {
                    entry.state | entry.kind
                };
                return Ok(u64::from(value));
            }
            "CheckMenuItem" => CHECKED,
            "EnableMenuItem" => DISABLED,
            _ => return Err(ApiError::Unsupported),
        };
        let previous = entry.state & mask;
        menus[owner][position].state = (entry.state & !mask) | (flags & mask);
        Ok(u64::from(previous))
    }
}

fn locate_item(
    menus: &[Vec<Item>],
    menu: usize,
    item: u32,
    flags: u32,
) -> Result<(usize, usize), ApiError> {
    if flags & BY_POSITION != 0 {
        return menus[menu]
            .get(item as usize)
            .map(|_| (menu, item as usize))
            .ok_or(1456u32.into());
    }
    find_command(menus, menu, item).ok_or(1456u32.into())
}

fn find_command(menus: &[Vec<Item>], menu: usize, id: u32) -> Option<(usize, usize)> {
    for (position, item) in menus[menu].iter().enumerate() {
        if let Some(child) = item.child {
            if let Some(found) = find_command(menus, child, id) {
                return Some(found);
            }
        } else if item.kind & SEPARATOR == 0 && item.id == id {
            return Some((menu, position));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_changes_through_parent_are_visible_through_submenu_handle() {
        let words = [0u16, 0, 0x90, 65, 0, 0x80, 42, 66, 0];
        let bytes = words
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let mut menus = Menus::default();
        let root = menus.load(1, &bytes).ok().expect("valid standard menu");
        let child = menus.submenu(root, 0);
        assert_ne!(child, 0);
        assert_eq!(
            menus.update("CheckMenuItem", root, 42, CHECKED).ok(),
            Some(0)
        );
        assert_eq!(
            menus.update("GetMenuState", child, 0, BY_POSITION).ok(),
            Some(u64::from(CHECKED))
        );
        menus.release_window(1);
        assert!(!menus.contains(child));
        assert!(parse(&bytes[..bytes.len() - 2]).is_none());
    }

    #[test]
    fn extended_menu_preserves_dword_command_ids() {
        let bytes = [
            1, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 0x80, 0, 65, 0,
            0, 0,
        ];
        let mut menus = Menus::default();
        let root = menus.load(1, &bytes).ok().expect("valid extended menu");
        assert_eq!(
            menus.update("GetMenuState", root, 0x1234_5678, 0).ok(),
            Some(8)
        );
    }
}
