//! Control Panel account applet. All mutations cross the authorized SAM boundary.
use crate::{
    accounts::{Account, Artwork},
    compositor::aero,
    graphics::{font::FontLib, Rect, Surface},
    login::PasswordEntry,
};
use alloc::{rc::Rc, string::String, vec::Vec};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Home,
    Accounts,
    Details,
    Create,
    Pictures,
    Password,
}
impl Page {
    pub fn title(self) -> &'static str {
        match self {
            Self::Home => "User Accounts",
            Self::Accounts => "Manage Accounts",
            Self::Create => "Create New Account",
            Self::Details => "Change an Account",
            Self::Pictures => "Change Your Picture",
            Self::Password => "Change Your Password",
        }
    }
}
pub struct Accounts {
    pub rows: Vec<Account>,
    pub page: Page,
    pub selected: usize,
    pub list_page: usize,
    pub message: String,
    pub name: String,
    pub password: PasswordEntry,
    pub confirm: PasswordEntry,
    pub current_password: PasswordEntry,
    pub current_user: String,
    pub field: usize,
    pub administrator: bool,
    pub artwork: Option<Rc<Artwork>>,
}
impl Default for Accounts {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            page: Page::Accounts,
            selected: 0,
            list_page: 0,
            message: String::new(),
            name: String::new(),
            password: PasswordEntry::new(),
            confirm: PasswordEntry::new(),
            current_password: PasswordEntry::new(),
            current_user: String::new(),
            field: 0,
            administrator: false,
            artwork: None,
        }
    }
}
impl Clone for Accounts {
    fn clone(&self) -> Self {
        Self {
            rows: self.rows.clone(),
            page: self.page,
            selected: self.selected,
            list_page: self.list_page,
            message: self.message.clone(),
            name: self.name.clone(),
            current_user: self.current_user.clone(),
            field: self.field,
            administrator: self.administrator,
            artwork: self.artwork.clone(),
            ..Self::default()
        }
    }
}
impl core::fmt::Debug for Accounts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Accounts")
            .field("page", &self.page)
            .finish()
    }
}
impl PartialEq for Accounts {
    fn eq(&self, o: &Self) -> bool {
        self.rows == o.rows
            && self.page == o.page
            && self.selected == o.selected
            && self.list_page == o.list_page
            && self.name == o.name
            && self.message == o.message
            && self.field == o.field
            && self.administrator == o.administrator
    }
}
impl Accounts {
    pub fn refresh(&mut self) {
        match crate::platform::services::accounts() {
            Ok(r) => {
                self.rows = r;
                self.selected = self.selected.min(self.rows.len().saturating_sub(1));
                self.list_page = 0;
            }
            Err(c) => self.message = alloc::format!("Unable to read accounts (0x{c:08X})."),
        };
        self.current_user = crate::platform::services::session("user", &[])
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        if self.artwork.is_none() {
            self.artwork = Artwork::load();
        }
    }
    fn clear_passwords(&mut self) {
        self.password.clear();
        self.confirm.clear();
        self.current_password.clear();
    }
    fn own_account(&self) -> bool {
        self.rows
            .get(self.selected)
            .is_some_and(|a| a.name.eq_ignore_ascii_case(&self.current_user))
    }
    fn result(&mut self, result: Result<(), u32>) {
        self.message = match result {
            Ok(()) => {
                self.refresh();
                "Your changes have been saved.".into()
            }
            Err(c) => alloc::format!("The change could not be saved (0x{c:08X})."),
        };
    }
    pub fn key(&mut self, key: u8) -> bool {
        if !matches!(self.page, Page::Create | Page::Password) {
            return false;
        }
        match key {
            27 => self.cancel_create(),
            9 => {
                self.field = match self.page {
                    Page::Create => (self.field + 1) % 5,
                    _ => (self.field + 1) % 3,
                }
            }
            13 | 10 => match self.page {
                Page::Create if self.field == 4 => self.cancel_create(),
                Page::Create => self.create(),
                _ => self.change_password(),
            },
            _ => {
                if self.page == Page::Create {
                    match self.field {
                        0 => {
                            if key == 8 {
                                self.name.pop();
                            } else if (32..127).contains(&key) && self.name.len() < 64 {
                                self.name.push(key as char);
                            }
                        }
                        1 | 2 if key == b' ' => self.administrator = self.field == 2,
                        3 if key == b' ' => self.create(),
                        4 if key == b' ' => self.cancel_create(),
                        _ => {}
                    }
                } else {
                    let entry = if self.field == 0 {
                        &mut self.current_password
                    } else if self.field == 1 {
                        &mut self.password
                    } else {
                        &mut self.confirm
                    };
                    if key == 8 {
                        entry.backspace();
                    } else if (32..127).contains(&key) {
                        entry.append(key);
                    }
                }
            }
        }
        true
    }
    fn cancel_create(&mut self) {
        self.open(Page::Accounts);
    }
    pub fn open(&mut self, page: Page) {
        self.clear_passwords();
        self.name.clear();
        self.message.clear();
        self.field = 0;
        self.administrator = false;
        self.page = page;
    }
    pub(crate) fn open_own_picture(&mut self) {
        self.open_own_page(Page::Pictures);
    }
    pub(crate) fn open_own_password(&mut self) {
        self.open_own_page(Page::Password);
    }
    fn open_own_page(&mut self, page: Page) {
        if let Some(index) = self
            .rows
            .iter()
            .position(|account| account.name.eq_ignore_ascii_case(&self.current_user))
        {
            self.selected = index;
            self.open(page);
        }
    }
    pub fn back(&mut self) -> bool {
        let parent = match self.page {
            Page::Create | Page::Details => Page::Accounts,
            Page::Pictures | Page::Password => Page::Details,
            Page::Home | Page::Accounts => return false,
        };
        self.open(parent);
        true
    }
    fn change_password(&mut self) {
        if !self.own_account() {
            self.clear_passwords();
            self.page = Page::Accounts;
            return;
        }
        if self.password.as_str() != self.confirm.as_str() {
            self.message = "The passwords do not match.".into();
            return;
        }
        let old = self.current_password.as_str().unwrap_or("").as_bytes();
        let new = self.password.as_str().unwrap_or("").as_bytes();
        let mut credentials = [0u8; 65];
        credentials[..old.len()].copy_from_slice(old);
        credentials[old.len() + 1..old.len() + 1 + new.len()].copy_from_slice(new);
        let result = crate::platform::services::session(
            "password",
            &credentials[..old.len() + 1 + new.len()],
        )
        .map(|_| ());
        for byte in &mut credentials {
            unsafe {
                core::ptr::write_volatile(byte, 0);
            }
        }
        self.clear_passwords();
        if result.is_ok() {
            self.page = Page::Details;
        } else {
            self.field = 0;
        }
        self.result(result);
    }
    fn create(&mut self) {
        if self.name.trim().is_empty() {
            self.message = "Type an account name.".into();
            self.field = 0;
            return;
        }
        let result = crate::platform::services::account_control(&self.name, "create", b"");
        if result.is_ok() {
            self.page = Page::Accounts;
            let name = core::mem::take(&mut self.name);
            if self.administrator {
                if let Err(c) = crate::platform::services::account_control(&name, "type", b"1") {
                    self.refresh();
                    self.message = alloc::format!(
                        "Standard account created; account type could not be changed (0x{c:08X})."
                    );
                    return;
                }
            }
        }
        self.result(result);
    }
    pub fn click(&mut self, b: Rect, x: i32, y: i32, font: &FontLib) -> bool {
        if !b.contains(x, y) {
            return false;
        }
        if matches!(self.page, Page::Details | Page::Pictures | Page::Password)
            && Rect::new(b.x + 18, b.y + 10, 120, 26).contains(x, y)
        {
            return self.back();
        }
        match self.page {
            Page::Home => {
                if home_manage(b).contains(x, y) {
                    self.open(Page::Accounts);
                }
            }
            Page::Accounts => {
                let capacity = list_capacity(b);
                self.list_page = list_start(b, self.list_page, self.rows.len()) / capacity;
                let start = self.list_page * capacity;
                for (local, i) in (start..(start + capacity).min(self.rows.len())).enumerate() {
                    if account_rect(b, local).contains(x, y) {
                        self.selected = i;
                        self.page = Page::Details;
                        self.message.clear();
                        return true;
                    }
                }
                if self.list_page > 0 && list_nav(b, false).contains(x, y) {
                    self.list_page -= 1;
                    return true;
                }
                if start + capacity < self.rows.len() && list_nav(b, true).contains(x, y) {
                    self.list_page += 1;
                    return true;
                }
                if create_rect(b).contains(x, y) {
                    self.open(Page::Create);
                } else if list_link(b, 72).contains(x, y) {
                    self.open(Page::Home);
                } else if list_link(b, 54).contains(x, y) {
                    self.message = "Parental Controls is not available on this system.".into();
                } else if list_link(b, 18).contains(x, y) {
                    self.message =
                        "A user account keeps a person's files and settings separate.".into();
                }
            }
            Page::Details => {
                let Some(account) = self.rows.get(self.selected).cloned() else {
                    return true;
                };
                if self.own_account() && Rect::new(b.x + 160, b.y + 239, 330, 30).contains(x, y) {
                    self.clear_passwords();
                    self.field = 0;
                    self.message.clear();
                    self.page = Page::Password;
                    return true;
                }
                for (i, command) in ["picture", "type", "enabled"].iter().enumerate() {
                    if Rect::new(b.x + 160, b.y + 125 + i as i32 * 38, 330, 30).contains(x, y) {
                        if *command == "picture" {
                            self.page = Page::Pictures;
                            return true;
                        }
                        let value = if if *command == "type" {
                            !account.administrator
                        } else {
                            !account.enabled
                        } {
                            b"1"
                        } else {
                            b"0"
                        };
                        self.result(crate::platform::services::account_control(
                            &account.name,
                            command,
                            value,
                        ));
                        return true;
                    }
                }
            }
            Page::Create => {
                let form = CreateLayout::new(b, font);
                if form.name.contains(x, y) {
                    self.field = 0;
                }
                for (choice, bounds) in form.types.into_iter().enumerate() {
                    if bounds.contains(x, y) {
                        self.administrator = choice == 1;
                        self.field = choice + 1;
                    }
                }
                if form.submit.contains(x, y) && !self.name.trim().is_empty() {
                    self.create();
                }
                if form.cancel.contains(x, y) {
                    self.cancel_create();
                }
                if form.help.contains(x, y) {
                    self.message =
                        "A standard account helps prevent unwanted changes to your computer."
                            .into();
                }
            }
            Page::Password => {
                for i in 0..3 {
                    if Rect::new(b.x + 180, b.y + 90 + i * 42, 280, 30).contains(x, y) {
                        self.field = i as usize;
                    }
                }
                if Rect::new(b.x + 320, b.y + 240, 140, 28).contains(x, y) {
                    self.change_password();
                }
            }
            Page::Pictures => {
                for i in 0..36 {
                    let r = picture_rect(b, i);
                    if r.contains(x, y) {
                        if let Some(a) = self.rows.get(self.selected) {
                            let result = crate::platform::services::account_control(
                                &a.name,
                                "picture",
                                alloc::format!("{i}").as_bytes(),
                            );
                            if result.is_ok() {
                                self.page = Page::Details;
                            }
                            self.result(result);
                        }
                        return true;
                    }
                }
            }
        }
        true
    }
}
fn body_column(bounds: Rect) -> Rect {
    let margin = (bounds.width / 8).clamp(20, 110);
    Rect::new(
        bounds.x + margin as i32,
        bounds.y,
        bounds.width.saturating_sub(margin * 2),
        bounds.height,
    )
}

fn account_list(bounds: Rect) -> Rect {
    let col = body_column(bounds);
    Rect::new(col.x, col.y + 44, col.width, 248)
}

fn list_columns(bounds: Rect) -> usize {
    if account_list(bounds).width >= 420 {
        2
    } else {
        1
    }
}
fn list_capacity(bounds: Rect) -> usize {
    3 * list_columns(bounds)
}
fn list_start(bounds: Rect, page: usize, rows: usize) -> usize {
    let capacity = list_capacity(bounds);
    page.min(rows.saturating_sub(1) / capacity) * capacity
}
fn list_link(bounds: Rect, offset: i32) -> Rect {
    let list = account_list(bounds);
    Rect::new(
        list.x,
        list.y + list.height as i32 + 2 + offset,
        list.width.min(240),
        18,
    )
}
fn create_rect(bounds: Rect) -> Rect {
    list_link(bounds, 0)
}
fn home_manage(bounds: Rect) -> Rect {
    let col = body_column(bounds);
    Rect::new(col.x, col.y + 55, col.width.min(240), 20)
}
pub fn uac_link(bounds: Rect, page: Page) -> Option<Rect> {
    match page {
        Page::Home => {
            let r = home_manage(bounds);
            Some(Rect::new(r.x, r.y + 26, r.width, r.height))
        }
        Page::Accounts => Some(list_link(bounds, 56)),
        _ => None,
    }
}
fn list_nav(bounds: Rect, next: bool) -> Rect {
    let list = account_list(bounds);
    Rect::new(
        list.x + list.width as i32 - if next { 70 } else { 150 },
        list.y + 226,
        64,
        20,
    )
}
fn account_rect(bounds: Rect, index: usize) -> Rect {
    let list = account_list(bounds);
    let columns = list_columns(bounds);
    let col_width = list.width.saturating_sub(16) / columns as u32;
    Rect::new(
        list.x + 8 + (index % columns) as i32 * col_width as i32,
        list.y + 8 + (index / columns) as i32 * 73,
        col_width.saturating_sub(8),
        66,
    )
}
fn picture_rect(b: Rect, i: usize) -> Rect {
    Rect::new(
        b.x + 24 + (i % 9) as i32 * 58,
        b.y + 85 + (i / 9) as i32 * 62,
        52,
        52,
    )
}
const NAME_HINT: &str = "This name will appear on the Welcome screen and on the Start menu.";
const ACCOUNT_TYPES: [(&str, &str); 2] = [
    ("Standard user", "Standard account users can use most software and change system settings that do not affect other users or the security of the computer."),
    ("Administrator", "Administrators have complete access to the computer and can make any desired changes. Depending on notification settings, administrators might be asked for their password or confirmation before making changes that affect other users."),
];

struct CreateLayout {
    hint: Rect,
    name: Rect,
    types: [Rect; 2],
    advice: Rect,
    help: Rect,
    separator: i32,
    submit: Rect,
    cancel: Rect,
    message: Rect,
}
impl CreateLayout {
    fn new(bounds: Rect, font: &FontLib) -> Self {
        use crate::control_browser::paint::wrapped_lines;
        let col = body_column(bounds);
        let hint_height = 16 * wrapped_lines(font, NAME_HINT, col.width, 12);
        let hint = Rect::new(col.x, col.y + 48, col.width, hint_height);
        let name = Rect::new(
            col.x,
            hint.y + hint.height as i32 + 2,
            col.width.min(220),
            23,
        );
        let mut next = name.y + 34;
        let types = ACCOUNT_TYPES.map(|(_, description)| {
            let height =
                16 + 16 * wrapped_lines(font, description, col.width.saturating_sub(20), 12);
            let row = Rect::new(col.x, next, col.width, height);
            next += height as i32 + 9;
            row
        });
        let advice = Rect::new(col.x + 20, next + 7, col.width.saturating_sub(20), 32);
        let help = Rect::new(col.x, advice.y + 36, col.width, 18);
        let separator = help.y + 34;
        let right = col.x + col.width as i32;
        let submit = Rect::new(right - 192, separator + 12, 100, 26);
        let cancel = Rect::new(right - 84, separator + 12, 84, 26);
        let message = Rect::new(col.x, separator + 48, col.width, 34);
        Self {
            hint,
            name,
            types,
            advice,
            help,
            separator,
            submit,
            cancel,
            message,
        }
    }
}
pub fn page_height(page: Page, width: u32, font: &FontLib) -> u32 {
    match page {
        Page::Accounts => 422,
        Page::Create => {
            let form = CreateLayout::new(Rect::new(0, 0, width, 0), font);
            form.message.y as u32 + form.message.height
        }
        _ => 0,
    }
}
fn edit_box(frame: &mut Surface, r: Rect, focused: bool) {
    frame.fill_rect(
        r.x,
        r.y,
        r.width,
        r.height,
        if focused { 0xFF3C9CDD } else { 0xFFAAAAAA },
    );
    frame.fill_rect(
        r.x + 1,
        r.y + 1,
        r.width.saturating_sub(2),
        r.height.saturating_sub(2),
        0xFFFFFFFF,
    );
}
fn form_action(
    frame: &mut Surface,
    r: Rect,
    font: &FontLib,
    title: &str,
    enabled: bool,
    focused: bool,
) {
    frame.stroke_rounded_rect(
        r,
        3,
        1,
        if focused {
            0xFF3C9CDD
        } else if enabled {
            0xFF707070
        } else {
            0xFFBABABA
        },
    );
    frame.fill_rect(r.x + 2, r.y + 2, r.width - 4, r.height - 4, 0xFFF0F0F0);
    frame.fill_rect(
        r.x + 2,
        r.y + 2,
        r.width - 4,
        (r.height - 4) / 2,
        0xFFFAFAFA,
    );
    font.draw_centered_line(
        frame,
        title,
        r,
        12,
        if enabled { 0xFF151515 } else { 0xFF999999 },
    );
}
pub fn draw(
    state: &Accounts,
    frame: &mut Surface,
    b: Rect,
    font: &FontLib,
    text: impl Fn(&mut Surface, &str, Rect, u32),
) {
    use crate::control_browser::paint::{label, wrapped_label};
    frame.fill_rect(b.x, b.y, b.width, b.height, 0xFFFFFFFF);
    let blue = 0xFF0066BB;
    let black = 0xFF222222;
    let col = body_column(b);
    let heading = match state.page {
        Page::Home => "Make changes to your user account",
        Page::Accounts => "Choose the account you would like to change",
        Page::Details => "Make changes to this account",
        Page::Create => "Name the account and choose an account type",
        Page::Pictures => "Choose a new picture for your account",
        Page::Password => "Change your password",
    };
    if matches!(state.page, Page::Home | Page::Accounts | Page::Create) {
        label(
            font,
            frame,
            heading,
            Rect::new(col.x, b.y + 18, col.width, 25),
            0xFF003399,
            16,
        );
    } else {
        text(
            frame,
            "User Accounts",
            Rect::new(b.x + 18, b.y + 14, 300, 24),
            blue,
        );
        text(
            frame,
            heading,
            Rect::new(b.x + 24, b.y + 50, b.width.saturating_sub(36), 24),
            blue,
        );
    }
    let message = |frame: &mut Surface, rect: Rect| {
        wrapped_label(font, frame, &state.message, rect, 0xFF363636, 12, 16);
    };
    if let Some(r) = uac_link(b, state.page) {
        crate::applications::explorer::theme::icon(
            frame,
            "Shield",
            Rect::new(r.x, r.y + 1, 16, 16),
        );
        label(
            font,
            frame,
            "Change User Account Control settings",
            Rect::new(r.x + 21, r.y, r.width, r.height),
            blue,
            12,
        );
    }
    match state.page {
        Page::Home => {
            label(
                font,
                frame,
                "Manage another account",
                home_manage(b),
                blue,
                12,
            );
        }
        Page::Accounts => {
            let list = account_list(b);
            frame.stroke_rounded_rect(list, 0, 1, 0xFFD5D5D5);
            let capacity = list_capacity(b);
            let start = list_start(b, state.list_page, state.rows.len());
            for (local, row) in state.rows.iter().skip(start).take(capacity).enumerate() {
                let tile = account_rect(b, local);
                if start + local == state.selected {
                    frame.blend_rounded_rect(tile, 2, 0xFFE9F4FD);
                    frame.stroke_rounded_rect(tile, 2, 1, 0xFFB4D4ED);
                }
                if let Some(art) = &state.artwork {
                    art.control_panel_portrait(
                        frame,
                        Rect::new(tile.x + 12, tile.y + 8, 50, 50),
                        row,
                    );
                }
                let name_x = tile.x + 73;
                let width = tile.width.saturating_sub(81);
                label(
                    font,
                    frame,
                    &row.name,
                    Rect::new(name_x, tile.y + 9, width, 20),
                    black,
                    16,
                );
                let kind = if row.rid == 501 && !row.enabled {
                    "Guest account is off"
                } else if row.administrator {
                    "Administrator"
                } else if row.rid == 501 {
                    "Guest account"
                } else {
                    "Standard user"
                };
                label(
                    font,
                    frame,
                    kind,
                    Rect::new(name_x, tile.y + 29, width, 15),
                    black,
                    12,
                );
                let status = if !row.enabled && row.rid != 501 {
                    "Account is off"
                } else if row.enabled && row.password_protected {
                    "Password protected"
                } else {
                    ""
                };
                label(
                    font,
                    frame,
                    status,
                    Rect::new(name_x, tile.y + 44, width, 16),
                    black,
                    12,
                );
            }
            label(
                font,
                frame,
                "Create a new account",
                create_rect(b),
                blue,
                12,
            );
            label(
                font,
                frame,
                "What is a user account?",
                list_link(b, 18),
                blue,
                12,
            );
            label(
                font,
                frame,
                "Other things you can do",
                list_link(b, 36),
                black,
                12,
            );
            let parental = list_link(b, 54);
            crate::applications::explorer::theme::icon(
                frame,
                "Shield",
                Rect::new(parental.x, parental.y + 1, 16, 16),
            );
            label(
                font,
                frame,
                "Set up Parental Controls",
                Rect::new(
                    parental.x + 20,
                    parental.y,
                    parental.width.saturating_sub(20),
                    parental.height,
                ),
                blue,
                12,
            );
            label(
                font,
                frame,
                "Go to the main User Accounts page",
                list_link(b, 72),
                blue,
                12,
            );
            if start > 0 {
                label(font, frame, "< Previous", list_nav(b, false), blue, 12);
            }
            if start + capacity < state.rows.len() {
                label(font, frame, "Next >", list_nav(b, true), blue, 12);
            }
            message(frame, Rect::new(col.x, b.y + 388, col.width, 34));
        }
        Page::Details => {
            if let Some(a) = state.rows.get(state.selected) {
                if let Some(art) = &state.artwork {
                    art.portrait(frame, Rect::new(b.x + 24, b.y + 92, 100, 100), a, false);
                }
                text(
                    frame,
                    &a.name,
                    Rect::new(b.x + 160, b.y + 90, 300, 24),
                    black,
                );
                for (i, label) in [
                    "Change the picture",
                    if a.administrator {
                        "Change to Standard user"
                    } else {
                        "Change to Administrator"
                    },
                    if a.enabled {
                        "Turn off this account"
                    } else {
                        "Turn on this account"
                    },
                ]
                .iter()
                .enumerate()
                {
                    text(
                        frame,
                        label,
                        Rect::new(b.x + 160, b.y + 132 + i as i32 * 38, 330, 24),
                        blue,
                    );
                }
                if state.own_account() {
                    text(
                        frame,
                        "Change your password",
                        Rect::new(b.x + 160, b.y + 246, 330, 24),
                        blue,
                    );
                }
            }
        }
        Page::Password => {
            for (i, label) in ["Current password", "New password", "Confirm password"]
                .iter()
                .enumerate()
            {
                text(
                    frame,
                    label,
                    Rect::new(b.x + 24, b.y + 98 + i as i32 * 42, 150, 22),
                    black,
                );
                let r = Rect::new(b.x + 180, b.y + 90 + i as i32 * 42, 280, 30);
                frame.fill_rect(
                    r.x,
                    r.y,
                    r.width,
                    r.height,
                    if state.field == i {
                        0xFF3C9CDD
                    } else {
                        0xFFAAAAAA
                    },
                );
                frame.fill_rect(r.x + 1, r.y + 1, r.width - 2, r.height - 2, 0xFFFFFFFF);
                let len = match i {
                    0 => state.current_password.len(),
                    1 => state.password.len(),
                    _ => state.confirm.len(),
                };
                text(
                    frame,
                    &"*".repeat(len),
                    Rect::new(r.x + 5, r.y + 6, 270, 24),
                    black,
                );
            }
            let r = Rect::new(b.x + 320, b.y + 240, 140, 28);
            aero::blend_rounded_rect(frame, r, 3, 0xFFE4EEF5);
            text(
                frame,
                "Change password",
                Rect::new(r.x + 8, r.y + 6, 130, 22),
                black,
            );
        }
        Page::Create => {
            let form = CreateLayout::new(b, font);
            wrapped_label(font, frame, NAME_HINT, form.hint, black, 12, 16);
            let name = form.name;
            edit_box(frame, name, state.field == 0);
            let empty = state.name.is_empty();
            label(
                font,
                frame,
                if empty {
                    "New account name"
                } else {
                    &state.name
                },
                Rect::new(name.x + 4, name.y + 4, name.width.saturating_sub(8), 16),
                if empty { 0xFF666666 } else { black },
                12,
            );
            for (choice, ((title, description), row)) in
                ACCOUNT_TYPES.into_iter().zip(form.types).enumerate()
            {
                let circle = Rect::new(row.x, row.y + 2, 13, 13);
                frame.blend_rounded_rect(circle, 6, 0xFFF4F4F4);
                frame.stroke_rounded_rect(
                    circle,
                    6,
                    1,
                    if state.field == choice + 1 {
                        0xFF3C9CDD
                    } else {
                        0xFF808080
                    },
                );
                if state.administrator == (choice == 1) {
                    frame.blend_rounded_rect(Rect::new(row.x + 3, row.y + 5, 7, 7), 3, 0xFF17658D);
                }
                let width = row.width.saturating_sub(20);
                label(
                    font,
                    frame,
                    title,
                    Rect::new(row.x + 20, row.y, width, 16),
                    black,
                    12,
                );
                wrapped_label(
                    font,
                    frame,
                    description,
                    Rect::new(row.x + 20, row.y + 16, width, row.height - 16),
                    black,
                    12,
                    16,
                );
            }
            wrapped_label(
                font,
                frame,
                "We recommend that you protect each account with a strong password.",
                form.advice,
                black,
                12,
                16,
            );
            label(
                font,
                frame,
                "Why is a standard account recommended?",
                form.help,
                blue,
                12,
            );
            frame.fill_rect(b.x, form.separator, b.width, 1, 0xFFD5D5D5);
            form_action(
                frame,
                form.submit,
                font,
                "Create Account",
                !state.name.trim().is_empty(),
                state.field == 3,
            );
            form_action(frame, form.cancel, font, "Cancel", true, state.field == 4);
            message(frame, form.message);
        }
        Page::Pictures => {
            if let Some(a) = state.rows.get(state.selected) {
                for i in 0..36 {
                    let mut a = a.clone();
                    a.picture = i as u32;
                    if let Some(art) = &state.artwork {
                        art.portrait(frame, picture_rect(b, i), &a, false);
                    }
                }
            }
        }
    }
    if matches!(state.page, Page::Details | Page::Pictures | Page::Password) {
        text(
            frame,
            &state.message,
            Rect::new(
                b.x + 24,
                b.y + b.height as i32 - 55,
                b.width.saturating_sub(48),
                45,
            ),
            0xFF992222,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_account_requires_a_name_and_resets_the_form_on_cancel() {
        let mut accounts = Accounts::default();
        let bounds = Rect::new(86, 146, 788, 528);
        let shell = crate::shell::ShellModel::new(crate::theme::Theme::aero());
        let font = shell
            .fonts
            .get(crate::control_browser::paint::FONT)
            .unwrap();
        let form = CreateLayout::new(bounds, &font);
        let click = |accounts: &mut Accounts, target: Rect| {
            accounts.click(bounds, target.x + 5, target.y + 5, &font)
        };

        assert!(click(&mut accounts, create_rect(bounds)));
        assert!(click(&mut accounts, form.submit));
        assert_eq!(accounts.page, Page::Create);
        for byte in b"alice" {
            assert!(accounts.key(*byte));
        }
        assert!(click(&mut accounts, form.types[1]));
        assert!(accounts.administrator);
        assert!(click(&mut accounts, form.cancel));
        assert_eq!(accounts.page, Page::Accounts);
        assert!(
            accounts.name.is_empty() && accounts.password.len() == 0 && accounts.confirm.len() == 0
        );
        assert!(click(&mut accounts, create_rect(bounds)));
        assert!(!accounts.administrator);
        assert_eq!(accounts.field, 0);
    }
}
