//! Private copied protocol between isolated PE guests and the desktop broker.
//! These are not Windows structures. No member contains a process address.
pub const POLL: u32 = 14;
pub const COMPLETE: u32 = 15;
pub const COMMAND_START: u32 = 16;
pub const COMMAND_POLL: u32 = 17;
pub const PRINT_WRITE: u32 = 18;
pub const OPEN: u32 = 1;
pub const SAVE: u32 = 2;
pub const FONT: u32 = 3;
pub const COLOR: u32 = 4;
pub const PRINT: u32 = 5;
pub const PAGE: u32 = 6;
pub const WINDOW: u32 = 7;
/// Task dialog title, instruction, content and custom button text in text[0..4].
/// Values 3–7 hold flags, common buttons, custom button ID, default ID and result ID.
pub const TASK_DIALOG: u32 = 8;
pub const TASK_DIALOG_CAN_CANCEL: u32 = 0x0008;
pub const TASK_DIALOG_COMMON_BUTTONS: [(u32, u32, &str); 6] = [
    (0x01, 1, "OK"),
    (0x02, 6, "Yes"),
    (0x04, 7, "No"),
    (0x08, 2, "Cancel"),
    (0x10, 4, "Retry"),
    (0x20, 8, "Close"),
];
pub const WINDOW_KEY_CONTROL: u32 = 0x08;
pub const WINDOW_EVENT_POSITION: core::ops::Range<usize> = 32..34;
pub const WINDOW_EVENT_HAS_POSITION: usize = 34;
pub const PENDING: u32 = 0;
pub const CANCELLED: u32 = 1;
pub const ACCEPTED: u32 = 2;
pub const FAILED: u32 = 3;
pub const FILE_ENCODING_COUNT: usize = 61;
pub const FILE_ENCODING_SELECTION: usize = 62;
pub const FILE_MAX_ENCODINGS: usize = 8;
/// values: kind, result, extended error, flags; then operation-specific values.
/// text: filename/directory, title, font/filter, default extension.
/// Strings are terminated UTF-8. The filter field is a double-NUL string list.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub values: [u32; 64],
    pub text: [[u8; 1024]; 4],
}
pub const EMPTY: Packet = Packet {
    values: [0; 64],
    text: [[0; 1024]; 4],
};
pub const PACKET_SIZE: usize = 4352;
const _: () = assert!(core::mem::size_of::<Packet>() == PACKET_SIZE);

impl Packet {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut packet = EMPTY;
        packet.decode_into(bytes).then_some(packet)
    }
    pub fn decode_into(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() != PACKET_SIZE {
            return false;
        }
        for (value, bytes) in self.values.iter_mut().zip(bytes[..256].chunks_exact(4)) {
            *value = u32::from_le_bytes(bytes.try_into().unwrap());
        }
        for (text, bytes) in self.text.iter_mut().zip(bytes[256..].chunks_exact(1024)) {
            text.copy_from_slice(bytes);
        }
        true
    }
    pub fn encode(&self, bytes: &mut [u8]) -> bool {
        if bytes.len() != PACKET_SIZE {
            return false;
        }
        for (value, bytes) in self.values.iter().zip(bytes[..256].chunks_exact_mut(4)) {
            bytes.copy_from_slice(&value.to_le_bytes());
        }
        for (text, bytes) in self.text.iter().zip(bytes[256..].chunks_exact_mut(1024)) {
            bytes.copy_from_slice(text);
        }
        true
    }
    pub fn string(&self, index: usize) -> Option<&str> {
        let bytes = self.text.get(index)?;
        core::str::from_utf8(&bytes[..bytes.iter().position(|b| *b == 0)?]).ok()
    }
    pub fn set_string(&mut self, index: usize, text: &str) -> bool {
        let Some(bytes) = self.text.get_mut(index) else {
            return false;
        };
        if text.len() >= bytes.len() || text.contains('\0') {
            return false;
        }
        bytes.fill(0);
        bytes[..text.len()].copy_from_slice(text.as_bytes());
        true
    }
}

/// WINDOW action for a read-only system metric query (index in value 6).
pub const SYSTEM_METRICS: u32 = 10;

/// WINDOW action for a read-only default system color (signed index in value 6).
pub const SYSTEM_COLOR: u32 = 11;

pub const ACTIVATE_WINDOW: u32 = 12;
pub const FOREGROUND_WINDOW: u32 = 13;
pub const IS_ICONIC: u32 = 14;
pub const FOCUS: u32 = 15;
pub const ENABLE_WINDOW: u32 = 16;
pub const GET_WINDOW_PLACEMENT: u32 = 17;
pub const SET_WINDOW_PLACEMENT: u32 = 18;
pub const CURSOR_POSITION: u32 = 19;
pub const SCREEN_TO_CLIENT: u32 = 20;
pub const CHILD_WINDOW_FROM_POINT: u32 = 21;
pub const SET_SYSTEM_CLOSE_ENABLED: u32 = 22;
pub const OPEN_CLIPBOARD: u32 = 23;
pub const CLOSE_CLIPBOARD: u32 = 24;
pub const CLIPBOARD_FORMAT_AVAILABLE: u32 = 25;
pub const IS_WINDOW_ENABLED: u32 = 26;
pub const GET_WINDOW_RECT: u32 = 27;
pub const IS_WINDOW_VISIBLE: u32 = 28;
pub const FILL_CLIENT_RECT: u32 = 29;
pub const EMPTY_CLIPBOARD: u32 = 30;
pub const SET_CLIPBOARD_TEXT: u32 = 31;
pub const SYSTEM_WORK_AREA: u32 = 32;
pub const TRACK_POPUP: u32 = 33;
pub const POLL_POPUP: u32 = 34;
pub const SET_STATIC_BITMAP: u32 = 35;
/// Append UTF-8 message-box body bytes. Values 9 and 10 carry offset and length.
/// A zero length cancels the pending transfer for the client and window.
pub const MESSAGE_BOX_TEXT_CHUNK: u32 = 36;
/// Append a single PNG or DIB icon resource with the same offset/length fields.
pub const MESSAGE_BOX_ICON_CHUNK: u32 = 37;
pub const MESSAGE_BOX_MAX_ICON_BYTES: usize = 256 * 1024 + 4096;
pub const STATIC_CONTROL: u32 = 5;
pub const SS_TYPEMASK: u32 = 0x1f;
pub const SS_BITMAP: u32 = 0x0e;
pub const SS_REALSIZECONTROL: u32 = 0x40;
pub const SS_CENTERIMAGE: u32 = 0x200;
pub const STM_SETIMAGE: u32 = 0x0172;
pub const STM_GETIMAGE: u32 = 0x0173;
pub const BM_GETSTATE: u32 = 0x00f2;
pub const BM_SETSTATE: u32 = 0x00f3;
pub const BM_SETSTYLE: u32 = 0x00f4;
pub const BST_PUSHED: u32 = 0x0004;
pub const BST_FOCUS: u32 = 0x0008;
pub const BS_TYPEMASK: u32 = 0x0f;
pub const BS_DEFPUSHBUTTON: u32 = 0x01;
pub const BS_GROUPBOX: u32 = 0x07;
pub const SWP_NOSIZE: u32 = 0x0001;
pub const SWP_NOMOVE: u32 = 0x0002;
pub const SWP_SHOWWINDOW: u32 = 0x0040;
pub const SWP_HIDEWINDOW: u32 = 0x0080;
pub const STATIC_BITMAP_PIXELS: usize = 2 * 1024 * 1024;
pub const STATIC_BITMAP_CHUNK: usize = 1024;
pub const POPUP_MAX_ITEMS: usize = 12;
pub const POPUP_ITEM_STRIDE: usize = 256;
pub const WINDOW_PLACEMENT_FIELDS: core::ops::Range<usize> = 20..30;
pub const EDIT_CONTROL: u32 = 7;
pub const STATUS_CONTROL: u32 = 8;
pub const WM_SETFONT: u32 = 0x0030;
/// Presence of a serialized LOGFONTW in text[1] on child creation or WM_SETFONT.
pub const CONTROL_HAS_LOGFONT: usize = 24;
pub const WM_GETFONT: u32 = 0x0031;
pub const EM_GETSEL: u32 = 0x00b0;
pub const EM_SETSEL: u32 = 0x00b1;
pub const EM_SCROLLCARET: u32 = 0x00b7;
pub const EM_SETHANDLE: u32 = 0x00bc;
pub const EM_GETHANDLE: u32 = 0x00bd;
pub const EM_SETLIMITTEXT: u32 = 0x00c5;
pub const EM_GETLIMITTEXT: u32 = 0x00d5;
pub const WM_VSCROLL: u32 = 0x0115;
pub const FOLDER_TREE_CONTROL: u32 = 9;
pub const PROGRESS_CONTROL: u32 = 10;
pub const PBM_SETRANGE: u32 = 0x0401;
pub const PBM_SETPOS: u32 = 0x0402;
pub const PBM_DELTAPOS: u32 = 0x0403;
pub const PBM_SETSTEP: u32 = 0x0404;
pub const PBM_STEPIT: u32 = 0x0405;
pub const PBM_SETRANGE32: u32 = 0x0406;
/// The reply contains the full signed low and high bounds in values 22 and 23.
pub const PBM_GETRANGE: u32 = 0x0407;
pub const PBM_GETPOS: u32 = 0x0408;
pub const LVM_SETEXTENDEDLISTVIEWSTYLE: u32 = 0x1036;
pub const LVM_GETEXTENDEDLISTVIEWSTYLE: u32 = 0x1037;
/// Resource dialog creation sends client dimensions in values 15 and 16.
/// For a top-level dialog the reply contains the corresponding frame dimensions.
pub const RESOURCE_DIALOG_WINDOW: u32 = 1;
pub const FOLDER_PICKER_WINDOW: u32 = 2;
/// Title in string 0, UTF-8 body split across strings 1–3.
pub const MESSAGE_BOX_WINDOW: u32 = 3;
pub const MESSAGE_BOX_ICON: usize = 24;
pub const MESSAGE_BOX_BUTTONS: usize = 25;
pub const MESSAGE_BOX_OWNER: usize = 26;
pub const MESSAGE_BOX_CAN_CLOSE: usize = 27;
/// A nonzero byte count selects the staged body instead of strings 1–3.
pub const MESSAGE_BOX_TEXT_LENGTH: usize = 28;
pub const MESSAGE_BOX_ICON_LENGTH: usize = 29;
pub const MESSAGE_BOX_MAX_TEXT: usize = 3 * 32767;
pub const FOLDER_PICKER_OK: u32 = 1;
pub const FOLDER_PICKER_CANCEL: u32 = 2;
pub const FOLDER_PICKER_PATH_LABEL: u32 = 102;
pub const FOLDER_TREE_SELECTED: u32 = 0x8001;
pub const FOLDER_TREE_EXPANDED: u32 = 0x8002;
pub const FOLDER_TREE_ACTIVATED: u32 = 0x8003;
pub const FOLDER_TREE_SET_EXPANDABLE: u32 = 0x8004;
pub const FOLDER_PATH_CHANGED: u32 = 0x8005;
pub const FOLDER_ICON: u64 = 0;
pub const DESKTOP_ICON: u64 = 1;
pub const COMPUTER_ICON: u64 = 2;
pub const DRIVE_ICON: u64 = 3;
pub const PROFILE_ICON: u64 = 4;
pub const LIBRARIES_ICON: u64 = 5;
