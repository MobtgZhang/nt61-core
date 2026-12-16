//! Registry path parser.
//
//! Parses a path like
//!   `\Registry\Machine\System\CurrentControlSet\Services\foo`
//! into a `(Hive, &[&str])` pair. The leading `\Registry\` is
//! optional; bare names like `System\Select\Current` are treated
//! as relative paths (no hive, just subkeys of an unspecified
//! hive — callers must pass a hive).
//
//! The five standard hives are:
//!   * `\Registry\Machine\System`     -> `System`
//!   * `\Registry\Machine\Software`   -> `Software`
//!   * `\Registry\Machine\Security`   -> `Security`
//!   * `\Registry\Machine\SAM`        -> `SAM`
//!   * `\Registry\User\.DEFAULT`      -> `Default`
//!   * `\Registry\Machine\BCD`        -> `BCD` (not on the OS volume; lives on ESP)

extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;

use super::hive::HiveError;

/// The five standard hives we recognise in CM paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hive {
    System,
    Software,
    Security,
    SAM,
    Default,
    BCD,
}

impl Hive {
    pub fn name(&self) -> &'static str {
        match self {
            Hive::System => "System",
            Hive::Software => "Software",
            Hive::Security => "Security",
            Hive::SAM => "SAM",
            Hive::Default => "Default",
            Hive::BCD => "BCD",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        // Hive names are case-insensitive on NT (HKLM\\SYSTEM == HKLM\\System).
        if s.eq_ignore_ascii_case("System") {
            Some(Hive::System)
        } else if s.eq_ignore_ascii_case("Software") {
            Some(Hive::Software)
        } else if s.eq_ignore_ascii_case("Security") {
            Some(Hive::Security)
        } else if s.eq_ignore_ascii_case("SAM") {
            Some(Hive::SAM)
        } else if s.eq_ignore_ascii_case("Default") || s.eq_ignore_ascii_case(".DEFAULT") {
            Some(Hive::Default)
        } else if s.eq_ignore_ascii_case("BCD") {
            Some(Hive::BCD)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathError {
    Empty,
    BadPrefix,
    UnknownHive(String),
    /// \Registry\User\<SID>\... names a per-user profile hive. Only
    /// .DEFAULT is mounted by this kernel, so SID hives get a dedicated
    /// error instead of a generic unknown-hive failure.
    UserHiveNotMounted(String),
    BadUtf16,
}

impl core::fmt::Display for PathError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            PathError::Empty => write!(f, "empty path"),
            PathError::BadPrefix => write!(f, "path does not start with \\Registry\\"),
            PathError::UnknownHive(s) => write!(f, "unknown hive '{}'", s),
            PathError::UserHiveNotMounted(s) => write!(
                f,
                "user profile hive '{}' is not mounted (only .DEFAULT is)",
                s
            ),
            PathError::BadUtf16 => write!(f, "bad utf-16 in path"),
        }
    }
}

/// A parsed registry path: a hive + a sequence of subkey names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPath {
    pub hive: Hive,
    pub subkeys: Vec<String>,
}

impl ParsedPath {
    /// Parse a registry path. The path is an NT-style path:
    ///
    ///   `\Registry\Machine\System\CurrentControlSet\Services\foo`
    ///
    /// The first component after `\Registry\Machine\` (or
    /// `\Registry\User\`) names the hive.
    pub fn parse(path: &str) -> Result<Self, PathError> {
        // Step 1: 验证路径非空
        if path.is_empty() {
            return Err(PathError::Empty);
        }

        // Step 2: 去除前导反斜杠并收集剩余部分
        let trimmed = path.trim_start_matches('\\');
        // REG and Win32 callers use predefined machine-root aliases, whereas
        // native callers use \Registry\Machine. Strip the complete component
        // only; similarly prefixed names must still fail as unknown hives.
        let trimmed = match trimmed.split_once('\\') {
            Some((root, rest))
                if root.eq_ignore_ascii_case("HKLM")
                    || root.eq_ignore_ascii_case("HKEY_LOCAL_MACHINE") =>
            {
                rest
            }
            _ => trimmed,
        };

        // Step 3: 解析路径，确定 hive 和子键
        // 支持以下格式:
        //   \Registry\Machine\System\CurrentControlSet\Services\foo
        //   \Registry\Machine\SOFTWARE\Microsoft\Windows
        //   \Registry\User\.DEFAULT\Volatile environment
        //   System\CurrentControlSet\Services (bare path, defaults to System hive)
        //   SOFTWARE\Microsoft (bare path, defaults to Software hive)

        let (first, rest) = trimmed.split_once('\\').unwrap_or((trimmed, ""));
        let (hive, subkey_str) = if first.eq_ignore_ascii_case("Registry") {
            let (namespace, rest) = rest.split_once('\\').ok_or(PathError::BadPrefix)?;
            let (name, subkeys) = rest.split_once('\\').unwrap_or((rest, ""));
            let hive = if namespace.eq_ignore_ascii_case("User") {
                if is_user_sid_hive(name) {
                    return Err(PathError::UserHiveNotMounted(String::from(name)));
                }
                Hive::from_name(name).filter(|hive| *hive == Hive::Default)
            } else if namespace.eq_ignore_ascii_case("Machine") {
                Hive::from_name(name).filter(|hive| *hive != Hive::Default)
            } else {
                return Err(PathError::BadPrefix);
            };
            (
                hive.ok_or_else(|| PathError::UnknownHive(String::from(name)))?,
                subkeys,
            )
        } else {
            (
                Hive::from_name(first)
                    .ok_or_else(|| PathError::UnknownHive(String::from(first)))?,
                rest,
            )
        };

        // Step 5: 解析子键数组
        let subkeys: Vec<String> = subkey_str
            .split('\\')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();

        Ok(ParsedPath { hive, subkeys })
    }
}

/// Convert a `ParsedPath` back to its NT-style string form.
impl core::fmt::Display for ParsedPath {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.hive == Hive::Default {
            write!(f, "\\Registry\\User\\.DEFAULT")?;
        } else {
            write!(f, "\\Registry\\Machine\\{}", self.hive.name())?;
        }
        for s in &self.subkeys {
            write!(f, "\\{}", s)?;
        }
        Ok(())
    }
}

/// Convert a `HiveError` to a `PathError` (they are not the same
/// type, but the only error case the parser can produce is `BadUtf16`).
pub fn utf16_err_from_hive(_e: &HiveError) -> PathError {
    PathError::BadUtf16
}

/// Recognise a Windows SID-shaped hive name (S-1-5-21-...).
fn is_user_sid_hive(name: &str) -> bool {
    name.to_ascii_uppercase().starts_with("S-1-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_default_maps_to_default_hive() {
        let parsed = ParsedPath::parse("\\Registry\\User\\.DEFAULT\\Volatile Environment").unwrap();
        assert_eq!(parsed.hive, Hive::Default);
        assert_eq!(
            alloc::format!("{parsed}"),
            "\\Registry\\User\\.DEFAULT\\Volatile Environment"
        );
        assert_eq!(
            parsed.subkeys,
            alloc::vec![String::from("Volatile Environment")]
        );
    }

    #[test]
    fn user_sid_hive_gets_dedicated_error() {
        let err = ParsedPath::parse("\\Registry\\User\\S-1-5-21-1-2-3\\Software").unwrap_err();
        match err {
            PathError::UserHiveNotMounted(sid) => {
                assert_eq!(sid, "S-1-5-21-1-2-3");
            }
            other => panic!("unexpected error: {}", other),
        }
    }

    #[test]
    fn machine_paths_are_unchanged() {
        let parsed = ParsedPath::parse("\\Registry\\Machine\\System\\CurrentControlSet").unwrap();
        assert_eq!(parsed.hive, Hive::System);
        assert_eq!(
            parsed.subkeys,
            alloc::vec![String::from("CurrentControlSet")]
        );
    }

    #[test]
    fn machine_root_aliases_accept_mixed_case_without_prefix_aliasing() {
        for root in ["hklm", "HKLM", "hKeY_lOcAl_MaChInE"] {
            let parsed = ParsedPath::parse(&alloc::format!("{root}\\software\\Microsoft")).unwrap();
            assert_eq!(parsed.hive, Hive::Software);
            assert_eq!(parsed.subkeys, alloc::vec![String::from("Microsoft")]);
        }
        assert!(ParsedPath::parse("HKLMother\\Software").is_err());
    }

    #[test]
    fn malformed_namespaces_do_not_route_into_existing_hives() {
        for path in [
            "\\Registry\\User\\System",
            "\\Registry\\Machine\\.DEFAULT",
            "\\Registry\\System\\Services",
            "\\RegistryElsewhere\\System",
            "\\Registry",
        ] {
            assert!(ParsedPath::parse(path).is_err(), "{path}");
        }
    }
}
