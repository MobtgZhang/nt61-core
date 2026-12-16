use super::{Link, Page};
use crate::applications::AppId;
use crate::shell::{Flyout, WindowKind};

const fn page(page: Page) -> WindowKind {
    WindowKind::ControlPage(page)
}
const fn app(app: AppId) -> WindowKind {
    WindowKind::Application(app)
}
const fn unavailable(label: &'static str) -> WindowKind {
    page(Page::Unavailable(label))
}
const NETWORK: WindowKind = WindowKind::ShellSettings(Flyout::Network);
const CLOCK: WindowKind = WindowKind::ShellSettings(Flyout::Clock);
const DISPLAY: WindowKind = page(Page::TextSize);
const DEVICES: WindowKind = page(Page::DevicesAndPrinters);
const SYSTEM: WindowKind = WindowKind::System;
const ACCOUNTS: WindowKind = WindowKind::UserAccounts;
const PERSONALIZATION: WindowKind = WindowKind::Personalization;
const RESOLUTION: WindowKind = WindowKind::DisplaySettings;
const SOUND: WindowKind = WindowKind::SoundSettings;
const EASE: WindowKind = app(AppId::EaseOfAccessCenter);
const UPDATE: WindowKind = unavailable("Windows Update");
const ENERGY: WindowKind = unavailable("Power Options");

pub(super) struct Section {
    pub heading: Link,
    pub tasks: &'static [Link],
}

macro_rules! section {
    ($name:literal, $kind:expr; $($label:literal $(=> $destination:expr)?),* $(,)?) => {
        Section {
            heading: Link { text: $name, kind: $kind },
            tasks: &[$(Link { text: $label, kind: section!(@kind $label $($destination)?) }),*],
        }
    };
    (@kind $label:literal $kind:expr) => { $kind };
    (@kind $label:literal) => { unavailable($label) };
}

pub(super) const SECTIONS: [&[Section]; 8] = [
    &[
        section!("Action Center", page(Page::ActionCenter);
            "Review your computer’s status and resolve issues" => page(Page::ActionCenter),
            "Change User Account Control settings" => app(AppId::UacSettings),
            "Troubleshoot common computer problems",
            "Restore your computer to an earlier time" => app(AppId::SystemRestore)),
        section!("Windows Firewall", page(Page::Firewall);
            "Check firewall status" => page(Page::Firewall),
            "Allow a program through Windows Firewall"),
        section!("System", SYSTEM;
            "View amount of RAM and processor speed" => SYSTEM,
            "Check the Windows Experience Index", "Allow remote access" => page(Page::Properties(4)),
            "See the name of this computer" => SYSTEM, "Device Manager" => app(AppId::DeviceManager)),
        section!("Windows Update", UPDATE;
            "Turn automatic updating on or off", "Check for updates", "View installed updates"),
        section!("Power Options", ENERGY;
            "Require a password when the computer wakes", "Change what the power buttons do",
            "Change when the computer sleeps"),
        section!("Backup and Restore", app(AppId::BackupAndRestore);
            "Back up your computer" => app(AppId::BackupAndRestore), "Restore files from backup"),
        section!("BitLocker Drive Encryption", unavailable("BitLocker Drive Encryption");
            "Protect your computer by encrypting data on your disk", "Manage BitLocker"),
        section!("Administrative Tools", WindowKind::ComputerManagement;
            "Free up disk space" => app(AppId::DiskCleanup),
            "Defragment your hard drive" => app(AppId::DiskDefragmenter),
            "Create and format hard disk partitions" => app(AppId::DiskManagement),
            "View event logs" => app(AppId::EventViewer), "Schedule tasks"),
    ],
    &[
        section!("Network and Sharing Center", NETWORK;
            "View network status and tasks" => NETWORK, "Connect to a network",
            "View network computers and devices", "Add a wireless device to the network"),
        section!("HomeGroup", unavailable("HomeGroup"); "Choose homegroup and sharing options"),
        section!("Internet Options", unavailable("Internet Options");
            "Connect to the Internet", "Change your homepage", "Manage browser add-ons",
            "Delete browsing history and cookies"),
    ],
    &[
        section!("Devices and Printers", DEVICES;
            "Add a device", "Add a printer", "Mouse", "Device Manager" => app(AppId::DeviceManager)),
        section!("AutoPlay", unavailable("AutoPlay");
            "Change default settings for media or devices", "Play CDs or other media automatically"),
        section!("Sound", SOUND;
            "Adjust system volume" => SOUND, "Change system sounds" => SOUND, "Manage audio devices" => SOUND),
        section!("Power Options", ENERGY;
            "Change power-saving settings", "Change what the power buttons do",
            "Require a password when the computer wakes", "Change when the computer sleeps",
            "Choose a power plan"),
        section!("Display", DISPLAY;
            "Make text and other items larger or smaller" => DISPLAY,
            "Adjust screen resolution" => RESOLUTION, "Connect to an external display",
            "How to correct monitor flicker (refresh rate)"),
    ],
    &[
        section!("Programs and Features", page(Page::ProgramsAndFeatures);
            "Uninstall a program" => page(Page::ProgramsAndFeatures),
            "Turn Windows features on or off" => app(AppId::WindowsFeatures), "View installed updates",
            "Run programs made for previous versions of Windows", "How to install a program"),
        section!("Default Programs", app(AppId::DefaultPrograms);
            "Change default settings for media or devices",
            "Make a file type always open in a specific program" => app(AppId::DefaultPrograms),
            "Set your default programs" => app(AppId::DefaultPrograms)),
        section!("Desktop Gadgets", unavailable("Desktop Gadgets");
            "Add gadgets to the desktop", "Get more gadgets online", "Uninstall a gadget",
            "Restore desktop gadgets installed with Windows"),
    ],
    &[
        section!("User Accounts", ACCOUNTS;
            "Change your account picture" => page(Page::AccountPicture),
            "Add or remove user accounts" => page(Page::ManageAccounts),
            "Change your Windows password" => page(Page::AccountPassword)),
        section!("Parental Controls", unavailable("Parental Controls"); "Set up parental controls for any user"),
        section!("Windows CardSpace", unavailable("Windows CardSpace");
            "Manage Information Cards that are used to log on to online services"),
        section!("Credential Manager", page(Page::CredentialManager);
            "Manage Windows credentials" => page(Page::CredentialManager)),
    ],
    &[
        section!("Personalization", PERSONALIZATION;
            "Change the theme" => PERSONALIZATION,
            "Change desktop background" => page(Page::DesktopBackground), "Change sound effects" => SOUND,
            "Change screen saver"),
        section!("Display", DISPLAY;
            "Make text and other items larger or smaller" => DISPLAY, "Adjust screen resolution" => RESOLUTION),
        section!("Desktop Gadgets", unavailable("Desktop Gadgets");
            "Add gadgets to the desktop", "Get more gadgets online", "Uninstall a gadget",
            "Restore desktop gadgets installed with Windows"),
        section!("Taskbar and Start Menu", unavailable("Taskbar and Start Menu");
            "Customize the Start menu", "Customize icons on the taskbar",
            "Change the picture on the Start menu" => page(Page::AccountPicture)),
        section!("Ease of Access Center", EASE;
            "Accommodate low vision", "Use screen reader", "Turn on easy access keys",
            "Turn High Contrast on or off"),
        section!("Folder Options", unavailable("Folder Options");
            "Specify single- or double-click to open", "Show hidden files and folders"),
        section!("Fonts", unavailable("Fonts");
            "Preview, delete, or show and hide fonts", "Change Font Settings", "Adjust ClearType text"),
    ],
    &[
        section!("Date and Time", CLOCK;
            "Set the time and date" => CLOCK, "Change the time zone",
            "Add clocks for different time zones", "Add the Clock gadget to the desktop"),
        section!("Region and Language", unavailable("Region and Language");
            "Install or uninstall display languages", "Change display language", "Change location",
            "Change the date, time, or number format", "Change keyboards or other input methods"),
    ],
    &[
        section!("Ease of Access Center", EASE;
            "Let Windows suggest settings", "Optimize visual display",
            "Replace sounds with visual cues", "Change how your mouse works", "Change how your keyboard works"),
        section!("Speech Recognition", unavailable("Speech Recognition");
            "Start speech recognition", "Set up a microphone"),
    ],
];
