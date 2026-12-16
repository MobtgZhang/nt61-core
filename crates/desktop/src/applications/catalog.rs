//! Canonical application identities, filenames and availability. Shared with the image builder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AppId {
    Calculator = 1,
    Paint,
    StickyNotes,
    WordPad,
    CharacterMap,
    SystemInformation,
    TaskManager,
    Run,
    OnScreenKeyboard,
    Magnifier,
    SnippingTool,
    Minesweeper,
    GettingStarted,
    Help,
    DefaultPrograms,
    GamesExplorer,
    Notepad,
    Explorer,
    CommandPrompt,
    ResourceMonitor,
    EaseOfAccessCenter,
    DiskPart,
    BcdEdit,
    MediaPlayer,
    PhotoViewer,
    DeviceManager,
    Solitaire,
    SpiderSolitaire,
    FreeCell,
    Hearts,
    Chess,
    Mahjong,
    MathInputPanel,
    MobilityCenter,
    SoundRecorder,
    MemoryDiagnostic,
    Services,
    EventViewer,
    DiskManagement,
    ComputerManagement,
    DirectXDiagnostic,
    PerformanceMonitor,
    DiskCleanup,
    SystemConfiguration,
    StepsRecorder,
    DiskDefragmenter,
    RegistryEditor,
    PrintManagement,
    TaskScheduler,
    BackupAndRestore,
    WindowsEasyTransfer,
    LocalSecurityPolicy,
    ComponentServices,
    OdbcAdministrator,
    LocalGroupPolicyEditor,
    IscsiInitiator,
    RepairDisc,
    SystemRestore,
    PowerShell,
    PowerShellIse,
    RemoteAssistance,
    UacSettings,
    WindowsFeatures,
    ProgramsAndFeatures,
    ActionCenter,
    Firewall,
    CredentialManager,
    FirewallRules,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Application {
    pub id: AppId,
    pub title: &'static str,
    pub executable: &'static str,
    pub category: &'static str,
    pub icon: &'static str,
}
macro_rules! apps {
    ($(($id:ident,$title:literal,$exe:literal,$category:literal,$icon:literal)),* $(,)?) => {
        pub const APPLICATIONS: &[Application] = &[$(Application { id: AppId::$id, title:$title,
            executable:$exe, category:$category, icon:$icon }),*];
    };
}
apps! {
    (MediaPlayer,"Windows Media Player","wmplayer.exe","Programs","media_player"),
    (BcdEdit,"Boot Configuration Data Editor","bcdedit.exe","System Tools","bcdedit"),
    (DiskPart,"DiskPart","diskpart.exe","System Tools","diskpart"),
    (Calculator,"Calculator","calc.exe","Accessories","calculator"),
    (Paint,"Paint","mspaint.exe","Accessories","paint"),
    (StickyNotes,"Sticky Notes","StikyNot.exe","Accessories","sticky_notes"),
    (WordPad,"WordPad","wordpad.exe","Accessories","wordpad"),
    (CharacterMap,"Character Map","charmap.exe","System Tools","character_map"),
    (SystemInformation,"System Information","msinfo32.exe","System Tools","system_information"),
    (TaskManager,"Windows Task Manager","taskmgr.exe","System Tools","task_manager"),
    (Run,"Run","explorer.exe","Accessories","run"),
    (OnScreenKeyboard,"On-Screen Keyboard","osk.exe","Ease of Access","on_screen_keyboard"),
    (Magnifier,"Magnifier","Magnify.exe","Ease of Access","magnifier"),
    (SnippingTool,"Snipping Tool","SnippingTool.exe","Accessories","snipping_tool"),
    (SoundRecorder,"Sound Recorder","SoundRecorder.exe","Accessories","media_player"),
    (MathInputPanel,"Math Input Panel","mip.exe","Accessories","on_screen_keyboard"),
    (MobilityCenter,"Windows Mobility Center","mblctr.exe","Accessories","system_information"),
    (Minesweeper,"Minesweeper","Minesweeper.exe","Games","minesweeper"),
    (Solitaire,"Solitaire","Solitaire.exe","Games","games/solitaire"),
    (SpiderSolitaire,"Spider Solitaire","SpiderSolitaire.exe","Games","games/spider_solitaire"),
    (FreeCell,"FreeCell","FreeCell.exe","Games","games/freecell"),
    (Hearts,"Hearts","Hearts.exe","Games","games/hearts"),
    (Chess,"Chess Titans","Chess.exe","Games","games/chess"),
    (Mahjong,"Mahjong Titans","Mahjong.exe","Games","games/mahjong"),
    (GettingStarted,"Getting Started","control.exe","Accessories","getting_started"),
    (Help,"Help and Support","HelpPane.exe","Maintenance","help"),
    (DefaultPrograms,"Default Programs","control.exe","Programs","default_programs"),
    (GamesExplorer,"Games Explorer","explorer.exe","Games","games_explorer"),
    (Notepad,"Notepad","notepad.exe","Accessories","notepad"),
    (CommandPrompt,"Command Prompt","cmd.exe","Accessories","command_prompt"),
    (Explorer,"Windows Explorer","explorer.exe","Accessories","explorer"),
    (ResourceMonitor,"Resource Monitor","resmon.exe","System Tools","resource_monitor"),
    (EaseOfAccessCenter,"Ease of Access Center","control.exe","Ease of Access","ease_of_access_center"),
    (PhotoViewer,"Windows Photo Viewer","PhotoViewer.dll","Programs","photo_viewer"),
    (DeviceManager,"Device Manager","devmgmt.msc","System Tools","device_manager"),
    (MemoryDiagnostic,"Windows Memory Diagnostic","MdSched.exe","Administrative Tools","memory_diagnostic"),
    (Services,"Services","services.msc","Administrative Tools","services"),
    (EventViewer,"Event Viewer","eventvwr.msc","Administrative Tools","event_viewer"),
    (DiskManagement,"Disk Management","diskmgmt.msc","Administrative Tools","diskpart"),
    (ComputerManagement,"Computer Management","compmgmt.msc","Administrative Tools","computer_management"),
    (DirectXDiagnostic,"DirectX Diagnostic Tool","dxdiag.exe","System Tools","directx_diagnostic"),
    (DiskCleanup,"Disk Cleanup","cleanmgr.exe","System Tools","disk_cleanup"),
    (WindowsFeatures,"Windows Features","OptionalFeatures.exe","Control Panel","default_programs"),
    (ProgramsAndFeatures,"Programs and Features","appwiz.cpl","Control Panel","default_programs"),
    (ActionCenter,"Action Center","wscui.cpl","Control Panel","computer_management"),
    (Firewall,"Windows Firewall","firewall.cpl","Control Panel","computer_management"),
    (FirewallRules,"Windows Firewall with Advanced Security","wf.msc","Control Panel","computer_management"),
    (CredentialManager,"Credential Manager","control.exe","Control Panel","computer_management"),
    (UacSettings,"User Account Control Settings","UserAccountControlSettings.exe","Control Panel","system_configuration"),
    (SystemConfiguration,"System Configuration","msconfig.exe","Administrative Tools","system_configuration"),
    (PerformanceMonitor,"Performance Monitor","perfmon.exe","Administrative Tools","performance_monitor"),
    (StepsRecorder,"Problem Steps Recorder","psr.exe","Accessories","steps_recorder"),
    (DiskDefragmenter,"Disk Defragmenter","dfrgui.exe","System Tools","diskpart"),
    (RegistryEditor,"Registry Editor","regedit.exe","Administrative Tools","system_configuration"),
    (PrintManagement,"Print Management","printmanagement.msc","Administrative Tools","services"),
    (TaskScheduler,"Task Scheduler","taskschd.msc","Administrative Tools","services"),
    (BackupAndRestore,"Backup and Restore","sdclt.exe","Maintenance","computer_management"),
    (WindowsEasyTransfer,"Windows Easy Transfer","migwiz.exe","System Tools","explorer"),
    (LocalSecurityPolicy,"Local Security Policy","secpol.msc","Administrative Tools","services"),
    (ComponentServices,"Component Services","dcomcnfg.exe","Administrative Tools","computer_management"),
    (LocalGroupPolicyEditor,"Local Group Policy Editor","gpedit.msc","Administrative Tools","computer_management"),
    (OdbcAdministrator,"ODBC Data Source Administrator","odbcad32.exe","Administrative Tools","system_configuration"),
    (IscsiInitiator,"iSCSI Initiator","iscsicpl.exe","Administrative Tools","computer_management"),
    (RepairDisc,"Create a system repair disc","recdisc.exe","Maintenance","diskpart"),
    (SystemRestore,"System Restore","rstrui.exe","System Tools","computer_management"),
    (PowerShell,"Windows PowerShell","powershell.exe","Windows PowerShell","command_prompt"),
    (PowerShellIse,"Windows PowerShell ISE","powershell_ise.exe","Windows PowerShell","notepad"),
    (RemoteAssistance,"Windows Remote Assistance","msra.exe","Maintenance","computer_management"),
}
impl Application {
    /// PE subsystem identities follow the Windows console/GUI distinction.
    pub fn pe_subsystem(&self) -> u16 {
        match self.id {
            AppId::CommandPrompt | AppId::DiskPart | AppId::BcdEdit | AppId::PowerShell => 3,
            _ => 2,
        }
    }

    /// Canonical Windows 7 installation path. Run and Games are shell features.
    pub fn install_path(&self) -> Option<&'static str> {
        Some(match self.id {
            AppId::Run
            | AppId::GamesExplorer
            | AppId::GettingStarted
            | AppId::EaseOfAccessCenter => return None,
            // These are hosted components on SP1, not standalone EXEs.
            AppId::PhotoViewer
            | AppId::DeviceManager
            | AppId::MemoryDiagnostic
            | AppId::Services
            | AppId::EventViewer
            | AppId::DiskManagement
            | AppId::ComputerManagement
            | AppId::PrintManagement
            | AppId::TaskScheduler
            | AppId::LocalSecurityPolicy
            | AppId::LocalGroupPolicyEditor
            | AppId::ProgramsAndFeatures
            | AppId::ActionCenter
            | AppId::Firewall
            | AppId::FirewallRules
            | AppId::CredentialManager => return None,
            AppId::MediaPlayer => "Program Files/Windows Media Player/wmplayer.exe",
            AppId::WordPad => "Program Files/Windows NT/Accessories/wordpad.exe",
            AppId::Minesweeper => "Program Files/Microsoft Games/Minesweeper/Minesweeper.exe",
            AppId::Solitaire => "Program Files/Microsoft Games/Solitaire/Solitaire.exe",
            AppId::SpiderSolitaire => {
                "Program Files/Microsoft Games/SpiderSolitaire/SpiderSolitaire.exe"
            }
            AppId::FreeCell => "Program Files/Microsoft Games/FreeCell/FreeCell.exe",
            AppId::Hearts => "Program Files/Microsoft Games/Hearts/Hearts.exe",
            AppId::Chess => "Program Files/Microsoft Games/Chess/Chess.exe",
            AppId::Mahjong => "Program Files/Microsoft Games/Mahjong/Mahjong.exe",
            AppId::Explorer => "Windows/explorer.exe",
            AppId::Calculator => "Windows/System32/calc.exe",
            AppId::Paint => "Windows/System32/mspaint.exe",
            AppId::StickyNotes => "Windows/System32/StikyNot.exe",
            AppId::CharacterMap => "Windows/System32/charmap.exe",
            AppId::SystemInformation => "Windows/System32/msinfo32.exe",
            AppId::TaskManager => "Windows/System32/taskmgr.exe",
            AppId::OnScreenKeyboard => "Windows/System32/osk.exe",
            AppId::Magnifier => "Windows/System32/Magnify.exe",
            AppId::SnippingTool => "Windows/System32/SnippingTool.exe",
            AppId::SoundRecorder => "Windows/System32/SoundRecorder.exe",
            AppId::MathInputPanel => "Program Files/Common Files/Microsoft Shared/Ink/mip.exe",
            AppId::MobilityCenter => "Windows/System32/mblctr.exe",
            AppId::Help => "Windows/HelpPane.exe",
            AppId::DefaultPrograms => "Windows/System32/control.exe",
            AppId::Notepad => "Windows/System32/notepad.exe",
            AppId::CommandPrompt => "Windows/System32/cmd.exe",
            AppId::ResourceMonitor => "Windows/System32/resmon.exe",
            AppId::BcdEdit => "Windows/System32/bcdedit.exe",
            AppId::DiskPart => "Windows/System32/diskpart.exe",
            AppId::DirectXDiagnostic => "Windows/System32/dxdiag.exe",
            AppId::DiskCleanup => "Windows/System32/cleanmgr.exe",
            AppId::SystemConfiguration => "Windows/System32/msconfig.exe",
            AppId::UacSettings => "Windows/System32/UserAccountControlSettings.exe",
            AppId::WindowsFeatures => "Windows/System32/OptionalFeatures.exe",
            AppId::PerformanceMonitor => "Windows/System32/perfmon.exe",
            AppId::StepsRecorder => "Windows/System32/psr.exe",
            AppId::DiskDefragmenter => "Windows/System32/dfrgui.exe",
            AppId::RegistryEditor => "Windows/regedit.exe",
            AppId::BackupAndRestore => "Windows/System32/sdclt.exe",
            AppId::WindowsEasyTransfer => "Windows/System32/migwiz/migwiz.exe",
            AppId::ComponentServices => "Windows/System32/dcomcnfg.exe",
            AppId::OdbcAdministrator => "Windows/System32/odbcad32.exe",
            AppId::IscsiInitiator => "Windows/System32/iscsicpl.exe",
            AppId::RepairDisc => "Windows/System32/recdisc.exe",
            AppId::SystemRestore => "Windows/System32/rstrui.exe",
            AppId::PowerShell => "Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
            AppId::PowerShellIse => "Windows/System32/WindowsPowerShell/v1.0/powershell_ise.exe",
            AppId::RemoteAssistance => "Windows/System32/msra.exe",
        })
    }
}
impl AppId {
    pub fn is_administration_utility(self) -> bool {
        matches!(
            self,
            Self::DiskDefragmenter
                | Self::RegistryEditor
                | Self::PrintManagement
                | Self::TaskScheduler
                | Self::BackupAndRestore
                | Self::WindowsEasyTransfer
                | Self::LocalSecurityPolicy
                | Self::ComponentServices
                | Self::OdbcAdministrator
                | Self::IscsiInitiator
                | Self::SystemRestore
                | Self::LocalGroupPolicyEditor
        )
    }

    pub const GAMES: [Self; 7] = [
        Self::Chess,
        Self::FreeCell,
        Self::Hearts,
        Self::Mahjong,
        Self::Minesweeper,
        Self::Solitaire,
        Self::SpiderSolitaire,
    ];

    pub fn from_raw(value: u32) -> Option<Self> {
        APPLICATIONS
            .iter()
            .find(|app| app.id as u32 == value)
            .map(|app| app.id)
    }
    pub fn application(self) -> &'static Application {
        // Every discriminant is registered; avoid unchecked indexing of external IDs.
        APPLICATIONS
            .iter()
            .find(|app| app.id == self)
            .expect("registered application")
    }
}
pub fn resolve(command: &str) -> Option<AppId> {
    let command = command.trim();
    if is_disk_cleanup_command(command) {
        return Some(AppId::DiskCleanup);
    }
    let command = command.trim_matches('"');
    let (program, target) = command
        .split_once(char::is_whitespace)
        .unwrap_or(("", command));
    let program = program.trim_matches('"').rsplit(['\\', '/']).next()?;
    let target = target.trim().trim_matches('"').rsplit(['\\', '/']).next()?;
    if program.is_empty()
        || ["mmc", "mmc.exe"]
            .iter()
            .any(|name| program.eq_ignore_ascii_case(name))
    {
        if let Some(app) = APPLICATIONS.iter().find(|app| {
            app.id.is_administration_utility()
                && app.executable.ends_with(".msc")
                && target.eq_ignore_ascii_case(app.executable)
        }) {
            return Some(app.id);
        }
        if target.eq_ignore_ascii_case("services.msc") {
            return Some(AppId::Services);
        }
        if target.eq_ignore_ascii_case("eventvwr.msc") {
            return Some(AppId::EventViewer);
        }
        if target.eq_ignore_ascii_case("diskmgmt.msc") {
            return Some(AppId::DiskManagement);
        }
        if target.eq_ignore_ascii_case("perfmon.msc") {
            return Some(AppId::PerformanceMonitor);
        }
        if target.eq_ignore_ascii_case("wf.msc") {
            return Some(AppId::FirewallRules);
        }
        if [
            "compmgmt",
            "compmgmt.msc",
            "compmgmtlauncher.exe",
            "compmgmtlauncher",
        ]
        .iter()
        .any(|name| target.eq_ignore_ascii_case(name))
        {
            return Some(AppId::ComputerManagement);
        }
    }
    if ["eventvwr", "eventvwr.exe"]
        .iter()
        .any(|name| target.eq_ignore_ascii_case(name))
        && program.is_empty()
    {
        return Some(AppId::EventViewer);
    }
    if command.eq_ignore_ascii_case("devmgmt.msc")
        || command.eq_ignore_ascii_case("mmc devmgmt.msc")
        || command.eq_ignore_ascii_case("mmc.exe devmgmt.msc")
        || command.eq_ignore_ascii_case("control hdwwiz.cpl")
    {
        return Some(AppId::DeviceManager);
    }
    if command.eq_ignore_ascii_case("run") {
        return Some(AppId::Run);
    }
    if command.eq_ignore_ascii_case("games") {
        return Some(AppId::GamesExplorer);
    }
    // Windows 7 exposes these pages through Control Panel, not extra EXEs.
    if command.eq_ignore_ascii_case("control.exe /name Microsoft.GettingStarted")
        || command.eq_ignore_ascii_case("control /name Microsoft.GettingStarted")
    {
        return Some(AppId::GettingStarted);
    }
    if [
        "control /name Microsoft.ProgramsAndFeatures",
        "control.exe /name Microsoft.ProgramsAndFeatures",
        "control appwiz.cpl",
        "control.exe appwiz.cpl",
    ]
    .iter()
    .any(|name| command.eq_ignore_ascii_case(name))
    {
        return Some(AppId::ProgramsAndFeatures);
    }
    if [
        "control /name Microsoft.ActionCenter",
        "control.exe /name Microsoft.ActionCenter",
        "control wscui.cpl",
        "control.exe wscui.cpl",
    ]
    .iter()
    .any(|name| command.eq_ignore_ascii_case(name))
    {
        return Some(AppId::ActionCenter);
    }
    if [
        "control /name Microsoft.WindowsFirewall",
        "control.exe /name Microsoft.WindowsFirewall",
        "control firewall.cpl",
        "control.exe firewall.cpl",
    ]
    .iter()
    .any(|name| command.eq_ignore_ascii_case(name))
    {
        return Some(AppId::Firewall);
    }
    if [
        "control /name Microsoft.CredentialManager",
        "control.exe /name Microsoft.CredentialManager",
    ]
    .iter()
    .any(|name| command.eq_ignore_ascii_case(name))
    {
        return Some(AppId::CredentialManager);
    }
    if command.eq_ignore_ascii_case("control.exe /name Microsoft.DefaultPrograms")
        || command.eq_ignore_ascii_case("control /name Microsoft.DefaultPrograms")
    {
        return Some(AppId::DefaultPrograms);
    }
    if command.eq_ignore_ascii_case("control.exe /name Microsoft.EaseOfAccessCenter")
        || command.eq_ignore_ascii_case("control /name Microsoft.EaseOfAccessCenter")
    {
        return Some(AppId::EaseOfAccessCenter);
    }
    if [
        "control /name Microsoft.BackupAndRestore",
        "control.exe /name Microsoft.BackupAndRestore",
    ]
    .iter()
    .any(|alias| command.eq_ignore_ascii_case(alias))
    {
        return Some(AppId::BackupAndRestore);
    }
    let leaf = command.rsplit(['\\', '/']).next()?;
    if leaf.eq_ignore_ascii_case("mdsched.exe") || leaf.eq_ignore_ascii_case("mdsched") {
        return Some(AppId::MemoryDiagnostic);
    }
    APPLICATIONS
        .iter()
        .find(|a| {
            a.title.eq_ignore_ascii_case(command)
                || (a.id != AppId::DiskCleanup
                    && (a.install_path().is_some()
                        || a.id.is_administration_utility()
                        || matches!(
                            a.id,
                            AppId::ProgramsAndFeatures
                                | AppId::ActionCenter
                                | AppId::Firewall
                                | AppId::FirewallRules
                        ))
                    && (a.executable.eq_ignore_ascii_case(leaf)
                        || a.executable
                            .trim_end_matches(".exe")
                            .trim_end_matches(".msc")
                            .eq_ignore_ascii_case(leaf)))
        })
        .map(|a| a.id)
}

pub(crate) fn is_disk_cleanup_command(command: &str) -> bool {
    let command = command.trim();
    let (program, arguments) = if let Some(quoted) = command.strip_prefix('"') {
        let Some((program, rest)) = quoted.split_once('"') else {
            return false;
        };
        if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
            return false;
        }
        (program, rest)
    } else {
        command
            .split_once(char::is_whitespace)
            .unwrap_or((command, ""))
    };
    let app = AppId::DiskCleanup.application();
    let is_native = program
        .bytes()
        .map(|byte| if byte == b'\\' { b'/' } else { byte })
        .map(|byte| byte.to_ascii_lowercase())
        .eq(b"c:/windows/system32/cleanmgr.exe".iter().copied());
    if !is_native
        && !program.eq_ignore_ascii_case(app.executable)
        && !program.eq_ignore_ascii_case("cleanmgr")
    {
        return false;
    }
    let mut arguments = arguments.split_whitespace();
    match (arguments.next(), arguments.next(), arguments.next()) {
        (None, None, None) => true,
        (Some(flag), Some(drive), None) => {
            flag.eq_ignore_ascii_case("/d")
                && ["C", "C:"]
                    .iter()
                    .any(|target| drive.eq_ignore_ascii_case(target))
        }
        _ => false,
    }
}
/// Explicitly paused components from reports/catalog.md. Never install success stubs for these.
pub const DEFERRED: &[(&str, &str)] = &[
    (
        "Desktop Gadget Gallery",
        "gadget sandbox and HTML scripting engine",
    ),
    (
        "Internet Explorer / No Add-ons",
        "HTML, JavaScript, TLS and WinINet engines",
    ),
    (
        "Windows DVD Maker",
        "codecs, authoring and optical recording",
    ),
    (
        "Windows Fax and Scan",
        "fax modem, scanner and WIA services",
    ),
    (
        "Windows Media Center",
        "media pipeline, codecs and audio playback",
    ),
    (
        "Windows Update",
        "servicing stack and signed update packages",
    ),
    ("XPS Viewer", "XPS layout, fonts and printing"),
    (
        "Connect to a Projector / Network Projector",
        "display topology and network projection",
    ),
    (
        "Tablet PC Input Panel / General Handwriting",
        "recognition engines",
    ),
    ("Sync Center", "offline files and synchronization services"),
    (
        "Remote Desktop Connection / Remote Assistance sessions",
        "RDP transport, authentication and session services",
    ),
    (
        "Narrator / Windows Speech Recognition",
        "speech synthesis and recognition",
    ),
    (
        "System Restore volume snapshots",
        "system file and driver recovery",
    ),
    (
        "Private Character Editor",
        "font editing and font installation",
    ),
    (
        "Windows Easy Transfer settings / Reports",
        "profile migration and persistent registry",
    ),
    ("Windows Journal", "ink documents and tablet input"),
    (
        "PowerShell 2.0 CLR integration and ISE debugger",
        "CLR and full PowerShell language runtime",
    ),
    ("Purble Place", "game rules, assets and 3D rendering"),
    (
        "Internet Backgammon / Checkers / Spades",
        "online game protocol and services",
    ),
];
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identities_are_unique_and_resolve_from_paths() {
        for (i, a) in APPLICATIONS.iter().enumerate() {
            assert_eq!(AppId::from_raw(a.id as u32), Some(a.id));
            if a.install_path().is_some() {
                assert_eq!(resolve(a.executable), Some(a.id));
            }
            assert!(!APPLICATIONS[..i].iter().any(|b| a.id == b.id
                || (a.install_path().is_some() && a.install_path() == b.install_path())));
        }
        assert_eq!(
            resolve("C:\\Windows\\System32\\CALC.EXE"),
            Some(AppId::Calculator)
        );
        assert_eq!(resolve("powershell"), Some(AppId::PowerShell));
        assert_eq!(
            resolve("control.exe /name Microsoft.GettingStarted"),
            Some(AppId::GettingStarted)
        );
        assert_eq!(
            resolve("control /name Microsoft.DefaultPrograms"),
            Some(AppId::DefaultPrograms)
        );
        assert_eq!(
            resolve("control /name Microsoft.EaseOfAccessCenter"),
            Some(AppId::EaseOfAccessCenter)
        );
        assert_eq!(resolve("resmon.exe"), Some(AppId::ResourceMonitor));
    }
}
