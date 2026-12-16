//! Window-local Control Panel navigation, shared layout and Win7 page rendering.
use crate::applications::explorer::theme;
use crate::{
    applications::{AppId, ApplicationSession},
    control_panel::Page as AccountPage,
    graphics::{Rect, Surface},
    shell::{Flyout, ShellModel, WindowKind},
};
use alloc::{string::String, vec::Vec};

mod categories;
mod credentials;
mod firewall_rules;
mod maintenance;
pub mod paint;
pub mod strings;
#[cfg(test)]
mod tests;

pub const TOOLBAR: u32 = 36;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    AllItems,
    Properties(u8),
    DisplayAdvanced,
    TextSize,
    ResolutionHelp,
    ProgramsAndFeatures,
    ActionCenter,
    Firewall,
    CredentialManager,
    FirewallRules,
    DevicesAndPrinters,
    ManageAccounts,
    AccountPicture,
    AccountPassword,
    DesktopBackground,
    Unavailable(&'static str),
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum View {
    #[default]
    Category,
    LargeIcons,
    SmallIcons,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Visit {
    pub kind: WindowKind,
    pub title: String,
    pub scroll: u32,
    pub query: String,
    pub view: View,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Browser {
    pub window_id: u32,
    pub history: Vec<Visit>,
    pub cursor: usize,
    pub view_open: bool,
    pub search_focus: bool,
    pub message: String,
    data: maintenance::Data,
}
impl Browser {
    pub fn new(window_id: u32, title: &str, kind: WindowKind) -> Self {
        Self {
            window_id,
            history: alloc::vec![Visit {
                kind,
                title: title.into(),
                scroll: 0,
                query: String::new(),
                view: if kind == WindowKind::ControlPage(Page::AllItems) {
                    View::LargeIcons
                } else {
                    View::Category
                }
            }],
            cursor: 0,
            view_open: false,
            search_focus: false,
            message: String::new(),
            data: maintenance::Data::read(kind),
        }
    }
    pub fn current(&self) -> &Visit {
        &self.history[self.cursor]
    }
    pub fn current_mut(&mut self) -> &mut Visit {
        &mut self.history[self.cursor]
    }
    fn content_height(
        &self,
        width: u32,
        font: &crate::graphics::font::FontLib,
        account_page: AccountPage,
    ) -> u32 {
        let visit = self.current();
        if visit.query.is_empty() && !matches!(self.data, maintenance::Data::None) {
            return self.data.height();
        }
        applet_height(visit, width, font, account_page)
    }
    pub fn can_back(&self) -> bool {
        self.cursor > 0
    }
    pub fn can_forward(&self) -> bool {
        self.cursor + 1 < self.history.len()
    }
    pub fn visit(&mut self, title: &str, kind: WindowKind) {
        let view = if kind == WindowKind::ControlPage(Page::AllItems) {
            View::LargeIcons
        } else {
            View::Category
        };
        self.visit_with_view(title, kind, view);
    }
    fn visit_with_view(&mut self, title: &str, kind: WindowKind, view: View) {
        if self.current().kind == kind && self.current().view == view && self.current().query.is_empty() {
            return;
        }
        self.history.truncate(self.cursor + 1);
        self.history.push(Visit {
            kind,
            title: title.into(),
            scroll: 0,
            query: String::new(),
            view,
        });
        if self.history.len() > 128 {
            self.history.remove(0);
        }
        self.cursor = self.history.len() - 1;
        self.view_open = false;
        self.search_focus = false;
        self.message.clear();
    }
}
pub fn is_page(kind: WindowKind) -> bool {
    matches!(
        kind,
        WindowKind::ControlPanel
            | WindowKind::ControlCategory(_)
            | WindowKind::System
            | WindowKind::DisplaySettings
            | WindowKind::ControlPage(_)
            | WindowKind::UserAccounts
            | WindowKind::SoundSettings
            | WindowKind::Personalization
            | WindowKind::ShellSettings(Flyout::Network)
    )
}
pub fn body(window: &crate::shell::WindowState) -> Rect {
    Rect::new(
        window.x + 6,
        window.y + 30,
        window.width.saturating_sub(12) as u32,
        window.height.saturating_sub(36) as u32,
    )
}
pub fn content(b: Rect) -> Rect {
    Rect::new(
        b.x,
        b.y + TOOLBAR as i32,
        b.width,
        b.height.saturating_sub(TOOLBAR),
    )
}
pub fn back(b: Rect) -> Rect {
    Rect::new(b.x + 3, b.y + 4, 27, 27)
}
pub fn forward(b: Rect) -> Rect {
    Rect::new(b.x + 33, b.y + 4, 27, 27)
}
pub fn search(b: Rect) -> Rect {
    let w = (b.width / 3).clamp(100, 220);
    Rect::new(b.x + b.width as i32 - w as i32 - 6, b.y + 6, w, 23)
}
pub fn address(b: Rect) -> Rect {
    Rect::new(
        b.x + 74,
        b.y + 6,
        b.width.saturating_sub(search(b).width + 114),
        23,
    )
}
/// Geometry is measured from the active font and shared by painting and input.
#[derive(Clone, Copy)]
pub enum Breadcrumb {
    Window(WindowKind),
    Account(AccountPage),
}
impl Breadcrumb {
    fn title(self) -> &'static str {
        match self {
            Self::Window(kind) => title(kind),
            Self::Account(page) => page.title(),
        }
    }
}

pub fn breadcrumbs(
    b: Rect,
    kind: WindowKind,
    account_page: AccountPage,
    font: &crate::graphics::font::FontLib,
) -> Vec<(Rect, &'static str, Breadcrumb)> {
    use Breadcrumb::{Account, Window};
    let mut kinds = alloc::vec![WindowKind::ControlPanel];
    match kind {
        WindowKind::ControlPanel => {}
        WindowKind::DisplaySettings => {
            kinds.extend([WindowKind::ControlPage(Page::TextSize), kind])
        }
        WindowKind::ControlPage(Page::DisplayAdvanced | Page::ResolutionHelp) => {
            kinds.extend([WindowKind::DisplaySettings, kind])
        }
        WindowKind::ControlPage(Page::Properties(_)) => kinds.extend([WindowKind::System, kind]),
        WindowKind::ControlPage(Page::ProgramsAndFeatures) => {
            kinds.extend([WindowKind::ControlCategory(3), kind]);
        }
        WindowKind::ControlPage(Page::ActionCenter | Page::Firewall | Page::FirewallRules) => {
            kinds.extend([WindowKind::ControlCategory(0), kind]);
        }
        WindowKind::ControlPage(Page::CredentialManager) => {
            kinds.extend([WindowKind::ControlCategory(4), kind]);
        }
        WindowKind::ControlCategory(_) | WindowKind::ControlPage(Page::AllItems) => {
            kinds.push(kind)
        }
        WindowKind::UserAccounts => kinds.push(WindowKind::ControlCategory(4)),
        WindowKind::Personalization => kinds.extend([WindowKind::ControlCategory(5), kind]),
        _ => kinds.extend([WindowKind::ControlPage(Page::AllItems), kind]),
    }
    let mut parts: Vec<_> = kinds.into_iter().map(Window).collect();
    if kind == WindowKind::UserAccounts {
        parts.push(Account(AccountPage::Home));
        if account_page != AccountPage::Home {
            parts.push(Account(AccountPage::Accounts));
        }
        if matches!(account_page, AccountPage::Create | AccountPage::Details) {
            parts.push(Account(account_page));
        } else if matches!(account_page, AccountPage::Pictures | AccountPage::Password) {
            parts.extend([Account(AccountPage::Details), Account(account_page)]);
        }
    }
    let a = address(b);
    let available = a.width.saturating_sub(28);
    let measure = |part: Breadcrumb| font.measure(part.title(), 12).map_or(0, |m| m.width) + 18;
    if kind == WindowKind::UserAccounts
        && account_page != AccountPage::Create
        && parts.iter().copied().map(measure).sum::<u32>() > available
    {
        parts.remove(1);
    }
    let (preserve, discard) = if kind == WindowKind::UserAccounts {
        (1, 0)
    } else {
        (2, 1)
    };
    while parts.len() > preserve && parts.iter().copied().map(measure).sum::<u32>() > available {
        parts.remove(discard);
    }
    let mut x = a.x + 24;
    parts
        .into_iter()
        .map(|part| {
            let width = measure(part).min((a.x + a.width as i32 - x).max(0) as u32);
            let r = Rect::new(x, a.y, width, a.height);
            x += width as i32;
            (r, part.title(), part)
        })
        .collect()
}
pub fn view_rect(b: Rect) -> Rect {
    Rect::new(b.x + b.width as i32 - 150, b.y + 17, 132, 24)
}
pub fn category_rect(b: Rect, index: usize, font: &crate::graphics::font::FontLib) -> Rect {
    category_layout(b, index, font).0
}
pub fn category_layout(
    b: Rect,
    index: usize,
    font: &crate::graphics::font::FontLib,
) -> (Rect, Rect, Vec<Rect>) {
    let left = (b.width / 10).clamp(24, 72);
    let col = b.width.saturating_sub(left * 2) / 2;
    let width = col.saturating_sub(55);
    let height = |i: usize| {
        paint::wrapped_lines(font, CATEGORIES[i], width, 16) * 21
            + 3
            + SHORTCUTS[i]
                .iter()
                .map(|l| paint::wrapped_lines(font, l.text, width, 12) * 18)
                .sum::<u32>()
    };
    let y = b.y
        + 76
        + (index / 4 * 4..index)
            .map(|i| height(i).max(48) + 14)
            .sum::<u32>() as i32;
    let r = Rect::new(
        b.x + left as i32 + (index / 4) as i32 * col as i32,
        y,
        col,
        height(index).max(48),
    );
    let title = Rect::new(
        r.x + 55,
        r.y,
        width,
        paint::wrapped_lines(font, CATEGORIES[index], width, 16) * 21,
    );
    let mut y = title.y + title.height as i32 + 3;
    let links = SHORTCUTS[index]
        .iter()
        .map(|l| {
            let h = paint::wrapped_lines(font, l.text, width, 12) * 18;
            let link = Rect::new(title.x, y, width, h);
            y += h as i32;
            link
        })
        .collect();
    (r, title, links)
}
pub const CATEGORIES: [&str; 8] = [
    strings::SYSTEM_AND_SECURITY,
    strings::NETWORK_AND_INTERNET,
    strings::HARDWARE_AND_SOUND,
    strings::PROGRAMS,
    strings::USER_ACCOUNTS_AND_FAMILY_SAFETY,
    strings::APPEARANCE_AND_PERSONALIZATION,
    strings::CLOCK_LANGUAGE_AND_REGION,
    strings::EASE_OF_ACCESS,
];
#[derive(Clone, Copy)]
pub struct Link {
    pub text: &'static str,
    pub kind: WindowKind,
}
macro_rules! link {
    ($s:expr, $k:expr) => {
        Link { text: $s, kind: $k }
    };
}
pub const SHORTCUTS: [&[Link]; 8] = [
    &[
        link!(
            strings::REVIEW_YOUR_COMPUTER_S_STATUS,
            WindowKind::ControlPage(Page::ActionCenter)
        ),
        link!(strings::BACK_UP_YOUR_COMPUTER, WindowKind::Application(AppId::BackupAndRestore)),
        link!(strings::FIND_AND_FIX_PROBLEMS, WindowKind::ControlPage(Page::Unavailable("Troubleshooting"))),
    ],
    &[
        link!("Connect to the Internet", WindowKind::ControlPage(Page::Unavailable("Internet Options"))),
        link!(strings::VIEW_NETWORK_STATUS_AND_TASKS, WindowKind::ShellSettings(Flyout::Network)),
        link!(strings::CHOOSE_HOMEGROUP_AND_SHARING_OPTIONS, WindowKind::ControlPage(Page::Unavailable("HomeGroup"))),
    ],
    &[
        link!(strings::VIEW_DEVICES_AND_PRINTERS, WindowKind::ControlPage(Page::DevicesAndPrinters)),
        link!(strings::ADD_A_DEVICE, WindowKind::ControlPage(Page::Unavailable("Add a device"))),
    ],
    &[link!(
        strings::UNINSTALL_A_PROGRAM,
        WindowKind::ControlPage(Page::ProgramsAndFeatures)
    )],
    &[
        link!(strings::ADD_OR_REMOVE_USER_ACCOUNTS, WindowKind::ControlPage(Page::ManageAccounts)),
        link!(strings::SET_UP_PARENTAL_CONTROLS_FOR_ANY_USER, WindowKind::ControlPage(Page::Unavailable("Parental Controls"))),
    ],
    &[
        link!(strings::CHANGE_THE_THEME, WindowKind::Personalization),
        link!(strings::CHANGE_DESKTOP_BACKGROUND, WindowKind::ControlPage(Page::DesktopBackground)),
        link!(strings::ADJUST_SCREEN_RESOLUTION, WindowKind::DisplaySettings),
    ],
    &[
        link!(strings::CHANGE_KEYBOARDS_OR_OTHER_INPUT_METHODS, WindowKind::ControlPage(Page::Unavailable("Region and Language"))),
        link!(strings::CHANGE_DISPLAY_LANGUAGE, WindowKind::ControlPage(Page::Unavailable("Region and Language"))),
    ],
    &[
        link!(strings::LET_WINDOWS_SUGGEST_SETTINGS, WindowKind::Application(AppId::EaseOfAccessCenter)),
        link!(strings::OPTIMIZE_VISUAL_DISPLAY, WindowKind::Application(AppId::EaseOfAccessCenter)),
    ],
];
// Default English Ultimate installation, in the order used by both icon views.
pub const ITEMS: &[Link] = &[
    link!("Action Center", WindowKind::ControlPage(Page::ActionCenter)),
    link!("Administrative Tools", WindowKind::ComputerManagement),
    link!("AutoPlay", WindowKind::ControlPage(Page::Unavailable("AutoPlay"))),
    link!("Backup and Restore", WindowKind::Application(AppId::BackupAndRestore)),
    link!("BitLocker Drive Encryption", WindowKind::ControlPage(Page::Unavailable("BitLocker Drive Encryption"))),
    link!("Color Management", WindowKind::ControlPage(Page::Unavailable("Color Management"))),
    link!("Credential Manager", WindowKind::ControlPage(Page::CredentialManager)),
    link!("Date and Time", WindowKind::ShellSettings(Flyout::Clock)),
    link!("Default Programs", WindowKind::Application(AppId::DefaultPrograms)),
    link!("Desktop Gadgets", WindowKind::ControlPage(Page::Unavailable("Desktop Gadgets"))),
    link!("Device Manager", WindowKind::Application(AppId::DeviceManager)),
    link!("Devices and Printers", WindowKind::ControlPage(Page::DevicesAndPrinters)),
    link!("Display", WindowKind::ControlPage(Page::TextSize)),
    link!("Ease of Access Center", WindowKind::Application(AppId::EaseOfAccessCenter)),
    link!("Folder Options", WindowKind::ControlPage(Page::Unavailable("Folder Options"))),
    link!("Fonts", WindowKind::ControlPage(Page::Unavailable("Fonts"))),
    link!("Getting Started", WindowKind::Application(AppId::GettingStarted)),
    link!("HomeGroup", WindowKind::ControlPage(Page::Unavailable("HomeGroup"))),
    link!("Indexing Options", WindowKind::ControlPage(Page::Unavailable("Indexing Options"))),
    link!("Internet Options", WindowKind::ControlPage(Page::Unavailable("Internet Options"))),
    link!("Keyboard", WindowKind::ControlPage(Page::Unavailable("Keyboard"))),
    link!("Location and Other Sensors", WindowKind::ControlPage(Page::Unavailable("Location and Other Sensors"))),
    link!("Mouse", WindowKind::ControlPage(Page::Unavailable("Mouse"))),
    link!("Network and Sharing Center", WindowKind::ShellSettings(Flyout::Network)),
    link!("Notification Area Icons", WindowKind::ShellSettings(Flyout::Overflow)),
    link!("Parental Controls", WindowKind::ControlPage(Page::Unavailable("Parental Controls"))),
    link!("Performance Information and Tools", WindowKind::ControlPage(Page::Unavailable("Performance Information and Tools"))),
    link!("Personalization", WindowKind::Personalization),
    link!("Phone and Modem", WindowKind::ControlPage(Page::Unavailable("Phone and Modem"))),
    link!("Power Options", WindowKind::ControlPage(Page::Unavailable("Power Options"))),
    link!("Programs and Features", WindowKind::ControlPage(Page::ProgramsAndFeatures)),
    link!("Recovery", WindowKind::Application(AppId::SystemRestore)),
    link!("Region and Language", WindowKind::ControlPage(Page::Unavailable("Region and Language"))),
    link!("RemoteApp and Desktop Connections", WindowKind::ControlPage(Page::Unavailable("RemoteApp and Desktop Connections"))),
    link!("Sound", WindowKind::SoundSettings),
    link!("Speech Recognition", WindowKind::ControlPage(Page::Unavailable("Speech Recognition"))),
    link!("Sync Center", WindowKind::ControlPage(Page::Unavailable("Sync Center"))),
    link!("System", WindowKind::System),
    link!("Taskbar and Start Menu", WindowKind::ControlPage(Page::Unavailable("Taskbar and Start Menu"))),
    link!("Troubleshooting", WindowKind::ControlPage(Page::Unavailable("Troubleshooting"))),
    link!("User Accounts", WindowKind::UserAccounts),
    link!("Windows CardSpace", WindowKind::ControlPage(Page::Unavailable("Windows CardSpace"))),
    link!("Windows Defender", WindowKind::ControlPage(Page::Unavailable("Windows Defender"))),
    link!("Windows Firewall", WindowKind::ControlPage(Page::Firewall)),
    link!("Windows Update", WindowKind::ControlPage(Page::Unavailable("Windows Update"))),
];
const TASKS: &[Link] = &[
    link!(strings::SCREEN_RESOLUTION, WindowKind::DisplaySettings),
    link!("Advanced firewall rules", WindowKind::ControlPage(Page::FirewallRules)),
    link!(
        "Turn Windows features on or off",
        WindowKind::Application(AppId::WindowsFeatures)
    ),
    link!(
        "Change User Account Control settings",
        WindowKind::Application(AppId::UacSettings)
    ),
];
pub fn title(kind: WindowKind) -> &'static str {
    match kind {
        WindowKind::ControlPanel => strings::CONTROL_PANEL,
        WindowKind::ControlCategory(i) => CATEGORIES
            .get(i as usize)
            .copied()
            .unwrap_or(strings::CONTROL_PANEL),
        WindowKind::System => strings::SYSTEM,
        WindowKind::DisplaySettings => strings::SCREEN_RESOLUTION,
        WindowKind::ControlPage(Page::AllItems) => strings::ALL_CONTROL_PANEL_ITEMS,
        WindowKind::ControlPage(Page::DevicesAndPrinters) => "Devices and Printers",
        WindowKind::ControlPage(Page::ManageAccounts) => "Manage Accounts",
        WindowKind::ControlPage(Page::AccountPicture) => "Change Your Picture",
        WindowKind::ControlPage(Page::AccountPassword) => "Change Your Password",
        WindowKind::ControlPage(Page::DesktopBackground) => "Desktop Background",
        WindowKind::ControlPage(Page::Unavailable(label)) => label,
        WindowKind::ControlPage(Page::Properties(_)) => strings::SYSTEM_PROPERTIES,
        WindowKind::ControlPage(Page::DisplayAdvanced) => strings::DISPLAY_ADAPTER_PROPERTIES,
        WindowKind::ControlPage(Page::TextSize) => strings::DISPLAY,
        WindowKind::ControlPage(Page::ResolutionHelp) => strings::CHOOSING_DISPLAY_SETTINGS,
        WindowKind::ControlPage(Page::ProgramsAndFeatures) => "Programs and Features",
        WindowKind::ControlPage(Page::ActionCenter) => strings::ACTION_CENTER,
        WindowKind::ControlPage(Page::Firewall) => strings::WINDOWS_FIREWALL,
        WindowKind::ControlPage(Page::FirewallRules) => "Advanced Firewall Rules",
        WindowKind::ControlPage(Page::CredentialManager) => strings::CREDENTIAL_MANAGER,
        WindowKind::UserAccounts => strings::USER_ACCOUNTS,
        WindowKind::SoundSettings => strings::SOUND,
        WindowKind::Personalization => strings::PERSONALIZATION,
        WindowKind::ShellSettings(Flyout::Network) => strings::NETWORK_AND_SHARING_CENTER,
        WindowKind::ComputerManagement => strings::ADMINISTRATIVE_TOOLS,
        WindowKind::ShellSettings(Flyout::Clock) => strings::DATE_AND_TIME,
        WindowKind::Application(app) => app.application().title,
        _ => strings::CONTROL_PANEL,
    }
}

impl ShellModel {
    pub(crate) fn refresh_control_system(&mut self) {
        if let Ok(snapshot) = crate::platform::services::processes() {
            self.process_snapshot = Some(snapshot);
        }
        if let Ok(sample) = crate::platform::services::monitor() {
            self.monitor_sample = Some(sample);
        }
    }
    pub fn control_browser(&self, id: u32) -> Option<&Browser> {
        self.control_browsers.iter().find(|b| b.window_id == id)
    }
    pub fn control_browser_mut(&mut self, id: u32) -> Option<&mut Browser> {
        self.control_browsers.iter_mut().find(|b| b.window_id == id)
    }
    pub(crate) fn refresh_action_center(&mut self) {
        let kind = WindowKind::ControlPage(Page::ActionCenter);
        for browser in &mut self.control_browsers {
            if browser.current().kind == kind {
                browser.data = maintenance::Data::read(kind);
            }
        }
    }
    fn change_firewall(&mut self, id: u32, enabled: bool) {
        let result = maintenance::set_firewall(enabled);
        if let Some(browser) = self.control_browser_mut(id) {
            browser.data = maintenance::Data::read(WindowKind::ControlPage(Page::Firewall));
            browser.message = match result {
                Ok(()) => "",
                Err(nt61_abi::desktop_bridge::STATUS_ACCESS_DENIED) => {
                    "Administrator permission is required to change the firewall."
                }
                Err(_) => "Windows could not save the firewall setting.",
            }
            .into();
        }
        if result.is_ok() {
            self.refresh_action_center();
        }
    }
    pub fn navigate_control(&mut self, id: u32, destination: WindowKind) -> bool {
        if self.control_browser(id).is_none() {
            return false;
        }
        let account_page = match destination {
            WindowKind::ControlPage(Page::ManageAccounts) => Some(AccountPage::Accounts),
            WindowKind::ControlPage(Page::AccountPicture) => Some(AccountPage::Pictures),
            WindowKind::ControlPage(Page::AccountPassword) => Some(AccountPage::Password),
            _ => None,
        };
        let background = destination == WindowKind::ControlPage(Page::DesktopBackground);
        let destination = if account_page.is_some() {
            WindowKind::UserAccounts
        } else if background {
            WindowKind::Personalization
        } else {
            destination
        };
        let from_personalization = self.control_browser(id).is_some_and(|browser| {
            browser.current().kind == WindowKind::Personalization && browser.current().query.is_empty()
        });
        if destination != WindowKind::Personalization && from_personalization {
            self.personalization.cancel();
        }
        if let WindowKind::Application(
            app @ (AppId::MemoryDiagnostic
            | AppId::Services
            | AppId::EventViewer
            | AppId::ComputerManagement
            | AppId::SystemRestore
            | AppId::UacSettings
            | AppId::WindowsFeatures),
        ) = destination
        {
            self.launch_application(app);
            return true;
        }
        // A pending display transition is reverted before leaving its page.
        if self
            .taskbar
            .windows
            .iter()
            .any(|w| w.id == id && w.kind == WindowKind::DisplaySettings)
        {
            self.display.open = false;
            self.revert_display();
            if self.display.previous.is_some() {
                return true;
            }
        }
        if destination == WindowKind::DisplaySettings {
            self.load_display_modes();
            self.display.close_requested = false;
        }
        if destination == WindowKind::UserAccounts {
            self.account_settings.open(AccountPage::Home);
            self.account_settings.refresh();
            match account_page {
                Some(AccountPage::Pictures) => self.account_settings.open_own_picture(),
                Some(AccountPage::Password) => self.account_settings.open_own_password(),
                Some(page) => self.account_settings.open(page),
                None if from_personalization => self.account_settings.open_own_picture(),
                None => {}
            }
        }
        if destination == WindowKind::SoundSettings {
            self.refresh_audio();
        }
        if destination == WindowKind::Personalization {
            self.personalization.open(&mut self.files);
            if background { self.personalization.open_background(); }
        }
        if destination == WindowKind::ShellSettings(Flyout::Network) {
            self.network_settings.refresh();
        }
        if let WindowKind::Application(app) = destination {
            self.applications.retain(|a| a.window_id != id);
            let mut session = ApplicationSession::new(id, app, id as u64 * 7919);
            session.notepad.fonts = self.fonts.clone();
            if let crate::applications::AppState::DeviceManager(m) = &mut session.state {
                m.refresh();
            }
            self.applications.push(session);
        } else {
            self.applications.retain(|a| a.window_id != id);
        }
        if let Some(browser) = self.control_browser_mut(id) {
            browser.visit(title(destination), destination);
        }
        if destination == WindowKind::UserAccounts {
            self.sync_account_page(id);
        } else {
            self.sync_control_visit(id);
        }
        true
    }
    fn sync_control_visit(&mut self, id: u32) {
        let Some(visit) = self.control_browser(id).map(|b| b.current().clone()) else {
            return;
        };
        if visit.kind == WindowKind::System {
            self.refresh_control_system();
        }
        let data = maintenance::Data::read(visit.kind);
        if let Some(browser) = self.control_browser_mut(id) {
            browser.data = data;
        }
        if let Some(window) = self.taskbar.windows.iter_mut().find(|w| w.id == id) {
            window.kind = visit.kind;
            window.title = visit.title;
        }
        self.select_window(id);
    }
    pub fn control_history(&mut self, id: u32, forward: bool) -> bool {
        if !forward
            && self.control_browser(id).is_some_and(|b| b.current().kind == WindowKind::Personalization && b.current().query.is_empty())
            && self.personalization.back()
        {
            return true;
        }
        if !forward
            && self.control_browser(id).is_some_and(|browser| {
                browser.current().kind == WindowKind::UserAccounts
                    && browser.current().query.is_empty()
            })
            && self.account_settings.back()
        {
            self.sync_account_page(id);
            return true;
        }
        let Some(browser) = self.control_browser(id) else {
            return false;
        };
        if if forward {
            !browser.can_forward()
        } else {
            !browser.can_back()
        } {
            return true;
        }
        let previous_kind = browser.current().kind;
        if previous_kind == WindowKind::DisplaySettings {
            self.display.open = false;
            self.revert_display();
            if self.display.previous.is_some() {
                return true;
            }
        }
        if previous_kind == WindowKind::Personalization {
            self.personalization.cancel();
        }
        let Some(browser) = self.control_browser_mut(id) else {
            return false;
        };
        if forward {
            browser.cursor += 1;
        } else {
            browser.cursor -= 1;
        }
        browser.view_open = false;
        browser.search_focus = false;
        browser.message.clear();
        let kind = browser.current().kind;
        // Rebind an embedded app when crossing a history boundary.
        self.applications.retain(|a| a.window_id != id);
        if let WindowKind::Application(app) = kind {
            let mut session = ApplicationSession::new(id, app, id as u64 * 7919);
            if let crate::applications::AppState::DeviceManager(m) = &mut session.state {
                m.refresh();
            }
            self.applications.push(session);
        }
        match kind {
            WindowKind::DisplaySettings => self.load_display_modes(),
            WindowKind::UserAccounts => {
                self.account_settings.open(AccountPage::Accounts);
                self.account_settings.refresh();
            }
            WindowKind::SoundSettings => self.refresh_audio(),
            WindowKind::Personalization => self.personalization.open(&mut self.files),
            WindowKind::ShellSettings(Flyout::Network) => self.network_settings.refresh(),
            _ => {}
        }
        self.sync_control_visit(id);
        true
    }
    pub fn control_scroll(&mut self, id: u32, delta: i32) -> bool {
        let Some(window) = self.taskbar.windows.iter().find(|w| w.id == id) else {
            return false;
        };
        let b = content(body(window));
        let Ok(font) = self.fonts.get(paint::FONT) else {
            return false;
        };
        let account_page = self.account_settings.page;
        let Some(browser) = self.control_browser_mut(id) else {
            return false;
        };
        let height = browser.content_height(b.width, &font, account_page);
        let max = height.saturating_sub(b.height);
        browser.current_mut().scroll = browser
            .current()
            .scroll
            .saturating_add_signed(delta)
            .min(max);
        true
    }
    pub fn control_key(&mut self, id: u32, key: u8) -> bool {
        use crate::applications::explorer::input;
        let Some(browser) = self.control_browser(id) else {
            return false;
        };
        if key == input::BACK {
            return self.control_history(id, false);
        }
        if key == input::FORWARD {
            return self.control_history(id, true);
        }
        if browser.search_focus {
            let Some(browser) = self.control_browser_mut(id) else {
                return false;
            };
            match key {
                27 => browser.search_focus = false,
                8 => {
                    browser.current_mut().query.pop();
                }
                13 | 10 => {
                    browser.search_focus = false;
                }
                0x20..=0x7e if browser.current().query.len() < 100 => {
                    browser.current_mut().query.push(key as char);
                    browser.current_mut().scroll = 0;
                }
                _ => {}
            }
            return true;
        }
        if browser.current().kind == WindowKind::Personalization && browser.current().query.is_empty() {
            let previous_icons = self.personalization.desktop_icon_mask();
            let handled = self.application_body(id).is_some_and(|body| {
                self.personalization.gallery_key(body, key)
            });
            if previous_icons != self.personalization.desktop_icon_mask() {
                self.refresh_system_desktop_icons();
            }
            return handled;
        }
        if matches!(
            browser.current().kind,
            WindowKind::ControlPage(Page::Properties(_))
        ) && key == 27
        {
            if browser.can_back() {
                return self.control_history(id, false);
            }
            self.close_window(id);
            return true;
        }
        if browser.current().kind == WindowKind::DisplaySettings {
            let handled = self.display_key(key);
            if self.display.close_requested {
                self.display.close_requested = false;
                self.close_window(id);
            }
            return handled;
        }
        if browser.current().kind == WindowKind::UserAccounts && browser.current().query.is_empty()
        {
            if matches!(key, input::PAGE_DOWN | input::PAGE_UP) {
                return self.control_scroll(id, if key == input::PAGE_DOWN { 80 } else { -80 });
            }
            let previous = self.account_settings.page;
            let handled = self.account_settings.key(key);
            if self.account_settings.page != previous {
                self.sync_account_page(id);
            }
            return handled;
        }
        if matches!(
            browser.current().kind,
            WindowKind::Application(_)
                | WindowKind::UserAccounts
                | WindowKind::SoundSettings
                | WindowKind::Personalization
                | WindowKind::ShellSettings(Flyout::Network)
        ) {
            return false;
        }
        if browser.current().query.is_empty() {
            if let Some(browser) = self.control_browser_mut(id) {
                let handled = match &mut browser.data {
                    maintenance::Data::Credentials(credentials) => {
                        credentials.key(key, &mut browser.message)
                    }
                    maintenance::Data::FirewallRules(rules) => rules.key(key, &mut browser.message),
                    _ => false,
                };
                if handled {
                    return true;
                }
            }
        }
        match key {
            input::PAGE_DOWN | input::DOWN => self.control_scroll(id, 80),
            input::PAGE_UP | input::UP => self.control_scroll(id, -80),
            8 => self.control_history(id, false),
            _ => false,
        }
    }
    pub fn control_click(&mut self, id: u32, b: Rect, x: i32, y: i32) -> bool {
        let Some(browser) = self.control_browser(id) else {
            return false;
        };
        if !b.contains(x, y) {
            return false;
        }
        if back(b).contains(x, y) {
            return self.control_history(id, false);
        }
        if forward(b).contains(x, y) {
            return self.control_history(id, true);
        }
        if search(b).contains(x, y) {
            if let Some(browser) = self.control_browser_mut(id) {
                if let maintenance::Data::Credentials(credentials) = &mut browser.data {
                    credentials.cancel_form();
                }
                browser.search_focus = true;
            }
            return true;
        }
        let a = address(b);
        if y < b.y + TOOLBAR as i32 {
            if let Ok(font) = self.fonts.get(paint::FONT) {
                for (r, _, destination) in
                    breadcrumbs(b, browser.current().kind, self.account_settings.page, &font)
                {
                    if r.contains(x, y) {
                        return match destination {
                            Breadcrumb::Window(kind) => self.navigate_control(id, kind),
                            Breadcrumb::Account(page) => {
                                if self.account_settings.page != page {
                                    self.account_settings.open(page);
                                    self.sync_account_page(id);
                                }
                                true
                            }
                        };
                    }
                }
            }
            if x >= a.x + a.width as i32 {
                if kind_is_display(browser.current().kind) {
                    self.load_display_modes();
                }
                return true;
            }
            return true;
        }
        let b = content(b);
        let kind = browser.current().kind;
        let scroll = browser.current().scroll;
        let query = browser.current().query.clone();
        let view = browser.current().view;
        if let Some(browser) = self.control_browser_mut(id) {
            browser.search_focus = false;
        }
        // Scrollbar controls remain fixed while the page itself moves.
        let Ok(font) = self.fonts.get(paint::FONT) else {
            return false;
        };
        let height = self.control_browser(id).map_or(0, |browser| {
            browser.content_height(b.width, &font, self.account_settings.page)
        });
        if height > b.height && x >= b.x + b.width as i32 - 16 {
            let down = y >= b.y + b.height as i32 / 2;
            return self.control_scroll(id, if down { 72 } else { -72 });
        }
        let page = page_rect(b, height, scroll);
        if matches!(
            kind,
            WindowKind::ControlPanel | WindowKind::ControlPage(Page::AllItems)
        ) && query.is_empty()
        {
            if self.control_browser(id).is_some_and(|b| b.view_open) {
                let r = view_rect(b);
                if let Some(index) =
                    (0..3).find(|i| Rect::new(r.x, r.y + 25 + i * 26, r.width, 26).contains(x, y))
                {
                    let (kind, view) = match index {
                        0 => (WindowKind::ControlPanel, View::Category),
                        1 => (WindowKind::ControlPage(Page::AllItems), View::LargeIcons),
                        _ => (WindowKind::ControlPage(Page::AllItems), View::SmallIcons),
                    };
                    if let Some(browser) = self.control_browser_mut(id) {
                        browser.visit_with_view(title(kind), kind, view);
                        browser.view_open = false;
                    }
                    self.sync_control_visit(id);
                    return true;
                }
                if let Some(browser) = self.control_browser_mut(id) {
                    browser.view_open = false;
                }
                return true;
            }
            if view_rect(b).contains(x, y) {
                if let Some(browser) = self.control_browser_mut(id) {
                    browser.view_open = true;
                }
                return true;
            }
        }
        if !query.is_empty()
            || kind == WindowKind::ControlPage(Page::AllItems)
            || kind == WindowKind::ControlPanel && view != View::Category
        {
            for (index, item) in filtered_items(&query).enumerate() {
                if item_rect(page, index, view).contains(x, y) {
                    return self.navigate_control(id, item.kind);
                }
            }
            return true;
        }
        match kind {
            WindowKind::ControlPanel => {
                for index in 0..8 {
                    let font = self.fonts.get(paint::FONT).unwrap();
                    let (r, title, links) = category_layout(page, index, &font);
                    if title.contains(x, y) || Rect::new(r.x, r.y, 48, 48).contains(x, y) {
                        return self.navigate_control(id, WindowKind::ControlCategory(index as u8));
                    }
                    for (rect, link) in links.iter().zip(SHORTCUTS[index]) {
                        if rect.contains(x, y) {
                            return self.navigate_control(id, link.kind);
                        }
                    }
                }
                true
            }
            WindowKind::ControlCategory(category) => {
                let font = self.fonts.get(paint::FONT).unwrap();
                if let Some((_, destination, _)) = category_sidebar(b, &font).into_iter()
                    .find(|(row, _, _)| row.contains(x, y))
                {
                    return self.navigate_control(id, destination);
                }
                if let Some((_, link, _)) = category_rows(page, category as usize, &font)
                    .into_iter().find(|(row, _, _)| row.contains(x, y))
                {
                    return self.navigate_control(id, link.kind);
                }
                true
            }
            WindowKind::ComputerManagement => {
                if Rect::new(page.x + 14, page.y + 12, 150, 24).contains(x, y) {
                    return self.navigate_control(id, WindowKind::ControlPanel);
                }
                for (i, (_, destination)) in ShellModel::namespace_links(kind).iter().enumerate() {
                    if category_item_rect(page, i).contains(x, y) {
                        return self.navigate_control(id, *destination);
                    }
                }
                true
            }
            WindowKind::ControlPage(Page::DevicesAndPrinters) => {
                if devices_manager_link(page).contains(x, y) {
                    return self.navigate_control(id, WindowKind::Application(AppId::DeviceManager));
                }
                true
            }
            WindowKind::System => {
                if crate::applications::explorer::system::home_link(b).contains(x, y) {
                    return self.navigate_control(id, WindowKind::ControlPanel);
                }
                for i in 0..4 {
                    if crate::applications::explorer::system::sidebar_link(b, i).contains(x, y) {
                        return self.navigate_control(
                            id,
                            match i {
                                0 => WindowKind::Application(AppId::DeviceManager),
                                1 => WindowKind::ControlPage(Page::Properties(4)),
                                2 => WindowKind::ControlPage(Page::Properties(3)),
                                _ => WindowKind::ControlPage(Page::Properties(2)),
                            },
                        );
                    }
                }
                if crate::applications::explorer::system::change_link(page).contains(x, y) {
                    return self.navigate_control(id, WindowKind::ControlPage(Page::Properties(0)));
                }
                true
            }
            WindowKind::UserAccounts => {
                if crate::control_panel::uac_link(page, self.account_settings.page)
                    .is_some_and(|r| r.contains(x, y))
                {
                    self.launch_application(AppId::UacSettings);
                    return true;
                }
                let previous = self.account_settings.page;
                let handled = self.account_settings.click(page, x, y, &font);
                if self.account_settings.page != previous {
                    self.sync_account_page(id);
                }
                handled
            }
            WindowKind::DisplaySettings => {
                use crate::display_settings as display;
                if self.display.previous.is_some() || self.display.open {
                    self.display_click(page, x, y, self.display.now);
                    if self.display.close_requested {
                        self.display.close_requested = false;
                        self.close_window(id);
                    }
                    return true;
                }
                if display::advanced_link(page).contains(x, y) {
                    return self
                        .navigate_control(id, WindowKind::ControlPage(Page::DisplayAdvanced));
                }
                if display::text_size_link(page).contains(x, y) {
                    return self.navigate_control(id, WindowKind::ControlPage(Page::TextSize));
                }
                if display::help_link(page).contains(x, y) {
                    return self
                        .navigate_control(id, WindowKind::ControlPage(Page::ResolutionHelp));
                }
                let action = self.display_click(page, x, y, self.display.now);
                if action && self.display.close_requested {
                    self.display.close_requested = false;
                    self.close_window(id);
                }
                true
            }
            WindowKind::ControlPage(Page::Properties(tab)) => {
                for i in 0..5 {
                    if paint::property_tab(page, i).contains(x, y) {
                        if let Some(browser) = self.control_browser_mut(id) {
                            browser.current_mut().kind =
                                WindowKind::ControlPage(Page::Properties(i as u8));
                        }
                        self.sync_control_visit(id);
                        return true;
                    }
                }
                if tab == 1 && paint::property_device_link(page).contains(x, y) {
                    return self
                        .navigate_control(id, WindowKind::Application(AppId::DeviceManager));
                }
                if tab == 3 && paint::property_restore_link(page).contains(x, y) {
                    self.launch_application(AppId::SystemRestore);
                    return true;
                }
                if paint::property_ok(page).contains(x, y)
                    || paint::property_cancel(page).contains(x, y)
                {
                    if self.control_browser(id).is_some_and(|b| b.can_back()) {
                        return self.control_history(id, false);
                    }
                    self.close_window(id);
                    return true;
                }
                true
            }
            WindowKind::ControlPage(
                kind @ (Page::ProgramsAndFeatures | Page::ActionCenter | Page::Firewall),
            ) => {
                if let Some(destination) = maintenance::click(kind, page, x, y) {
                    return self.navigate_control(id, destination);
                }
                if kind == Page::Firewall && maintenance::firewall_toggle(page).contains(x, y) {
                    if let Some(maintenance::Data::Firewall(Some(enabled))) =
                        self.control_browser(id).map(|browser| &browser.data)
                    {
                        self.change_firewall(id, !*enabled);
                        return true;
                    }
                }
                if kind == Page::Firewall && maintenance::firewall_refresh(page).contains(x, y) {
                    self.sync_control_visit(id);
                    if let Some(browser) = self.control_browser_mut(id) {
                        browser.message.clear();
                    }
                    self.refresh_action_center();
                    return true;
                }
                false
            }
            WindowKind::ControlPage(kind @ (Page::CredentialManager | Page::FirewallRules)) => {
                if let Some(destination) = maintenance::click(kind, page, x, y) {
                    return self.navigate_control(id, destination);
                }
                if let Some(browser) = self.control_browser_mut(id) {
                    let body = maintenance::body(page);
                    let handled = match &mut browser.data {
                        maintenance::Data::Credentials(credentials) => {
                            let was_adding = credentials.adding();
                            let handled = credentials.click(body, x, y, &mut browser.message);
                            if credentials.adding() != was_adding {
                                browser.current_mut().scroll = 0;
                                return handled;
                            }
                            handled
                        }
                        maintenance::Data::FirewallRules(rules) => {
                            rules.click(body, x, y, &mut browser.message)
                        }
                        _ => false,
                    };
                    if handled {
                        browser.current_mut().scroll =
                            scroll.min(browser.data.height().saturating_sub(b.height));
                        return true;
                    }
                }
                false
            }
            WindowKind::ControlPage(
                Page::DisplayAdvanced | Page::TextSize | Page::ResolutionHelp,
            ) => {
                if paint::return_link(page).contains(x, y) {
                    return self.navigate_control(id, WindowKind::DisplaySettings);
                }
                true
            }
            _ => false,
        }
    }
    fn sync_account_page(&mut self, id: u32) {
        let title = self.account_settings.page.title();
        if let Some(browser) = self.control_browser_mut(id) {
            browser.current_mut().scroll = 0;
            browser.current_mut().title = title.into();
        }
        self.sync_control_visit(id);
    }
}
pub(super) fn category_sidebar(
    b: Rect, font: &crate::graphics::font::FontLib,
) -> [(Rect, WindowKind, &'static str); 9] {
    let mut y = b.y + 13;
    core::array::from_fn(|i| {
        let (destination, label) = if i == 0 {
            (WindowKind::ControlPanel, strings::CONTROL_PANEL_HOME)
        } else {
            (WindowKind::ControlCategory((i - 1) as u8), CATEGORIES[i - 1])
        };
        let height = (paint::wrapped_lines(font, label, 170, 12) * 13 + 8).max(24);
        let row = Rect::new(b.x + 13, y, 170, height);
        y += if i == 0 { 32 } else { height as i32 };
        (row, destination, label)
    })
}

pub(super) fn category_rows(
    b: Rect,
    category: usize,
    font: &crate::graphics::font::FontLib,
) -> Vec<(Rect, Link, bool)> {
    let mut rows = Vec::new();
    let left = b.x + 234;
    let right = b.x + b.width as i32 - 10;
    let width = (right - left).max(1) as u32;
    let mut y = b.y + 16;
    for section in categories::SECTIONS.get(category).into_iter().flat_map(|sections| *sections) {
        rows.push((Rect::new(left, y, width, 20), section.heading, true));
        y += 20;
        let mut x = left;
        for task in section.tasks {
            let task_width = font.measure(task.text, 12).map_or(width, |m| m.width + 1).min(width);
            if x > left && x + task_width as i32 > right {
                y += 17;
                x = left;
            }
            rows.push((Rect::new(x, y, task_width, 17), *task, false));
            x += task_width as i32 + 20;
        }
        y += 26;
    }
    rows
}

pub(super) fn devices_manager_link(b: Rect) -> Rect {
    Rect::new(b.x + 24, b.y + 110, b.width.saturating_sub(48), 26)
}

pub fn category_item_rect(b: Rect, index: usize) -> Rect {
    Rect::new(
        b.x + 196,
        b.y + 70 + index as i32 * 65,
        b.width.saturating_sub(222),
        56,
    )
}
fn item_columns(width: u32, view: View) -> u32 {
    let minimum = if view == View::SmallIcons { 194 } else { 215 };
    (width.saturating_sub(42) / minimum).clamp(1, 3)
}

fn item_row_height(view: View) -> u32 {
    if view == View::SmallIcons { 25 } else { 50 }
}

pub fn item_rect(b: Rect, index: usize, view: View) -> Rect {
    let columns = item_columns(b.width, view);
    let row_height = item_row_height(view);
    let w = b.width.saturating_sub(42) / columns;
    Rect::new(
        b.x + 17 + (index as u32 % columns * w) as i32,
        b.y + 84 + (index as u32 / columns * row_height) as i32,
        w.saturating_sub(6),
        row_height,
    )
}
pub fn filtered_items(query: &str) -> impl Iterator<Item = &'static Link> + '_ {
    let query = query.to_lowercase();
    let tasks = if query.is_empty() { &[] } else { TASKS };
    ITEMS.iter().chain(tasks).filter(move |item| {
        query.is_empty()
            || item.text.to_lowercase().contains(&query)
            || title(item.kind).to_lowercase().contains(&query)
            || match item.kind {
                WindowKind::System => "system computer".contains(&query),
                WindowKind::DisplaySettings | WindowKind::ControlPage(Page::TextSize) => {
                    "display resolution".contains(&query)
                }
                _ => false,
            }
    })
}

fn kind_is_display(kind: WindowKind) -> bool {
    matches!(
        kind,
        WindowKind::DisplaySettings | WindowKind::ControlPage(Page::DisplayAdvanced)
    )
}
pub fn page_height(kind: WindowKind) -> u32 {
    match kind {
        WindowKind::System => 550,
        WindowKind::ControlPanel => 392,
        WindowKind::DisplaySettings => 376,
        WindowKind::ControlCategory(_) | WindowKind::ComputerManagement => {
            (90 + ShellModel::namespace_links(kind).len() as u32 * 65).max(326)
        }
        _ => 480,
    }
}
pub fn visit_height(visit: &Visit, width: u32, font: &crate::graphics::font::FontLib) -> u32 {
    if !visit.query.is_empty()
        || visit.kind == WindowKind::ControlPage(Page::AllItems)
        || visit.kind == WindowKind::ControlPanel && visit.view != View::Category
    {
        let columns = item_columns(width.saturating_sub(16), visit.view);
        return 84
            + (filtered_items(&visit.query).count() as u32).div_ceil(columns)
                * item_row_height(visit.view)
            + 18;
    }
    if visit.kind == WindowKind::ControlPanel {
        let b = Rect::new(0, 0, width.saturating_sub(16), 0);
        return [3, 7]
            .iter()
            .map(|i| {
                let r = category_layout(b, *i, &font).0;
                r.y as u32 + r.height + 12
            })
            .max()
            .unwrap_or(392);
    }
    if let WindowKind::ControlCategory(category) = visit.kind {
        let b = Rect::new(0, 0, width.saturating_sub(16), 0);
        return category_rows(b, category as usize, font).last()
            .map_or(270, |(row, _, _)| (row.y as u32 + row.height + 18).max(270));
    }
    // Existing interactive applets own their scrolling and should receive their full client area.
    if matches!(
        visit.kind,
        WindowKind::Application(_)
            | WindowKind::UserAccounts
            | WindowKind::SoundSettings
            | WindowKind::Personalization
            | WindowKind::ShellSettings(_)
    ) {
        0
    } else {
        page_height(visit.kind)
    }
}
fn applet_height(
    visit: &Visit,
    width: u32,
    font: &crate::graphics::font::FontLib,
    account_page: AccountPage,
) -> u32 {
    if visit.kind == WindowKind::UserAccounts && visit.query.is_empty() {
        let height = crate::control_panel::page_height(account_page, width, font);
        height.max(crate::control_panel::page_height(
            account_page,
            width.saturating_sub(16),
            font,
        ))
    } else {
        visit_height(visit, width, font)
    }
}
pub fn page_rect(b: Rect, height: u32, scroll: u32) -> Rect {
    let scroll = scroll.min(height.saturating_sub(b.height));
    Rect::new(
        b.x,
        b.y - scroll as i32,
        b.width
            .saturating_sub(if height > b.height { 16 } else { 0 }),
        b.height.max(height),
    )
}
