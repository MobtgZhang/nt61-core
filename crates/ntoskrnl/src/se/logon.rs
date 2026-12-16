//! Logon primitives for OpenSSH.
//!
//! Real NT logon is `LsaLogonUser` → MSV1_0 / Kerberos / NTLM
//! authentication package → primary token creation. For OpenSSH
//! pubkey auth we only need:
//!
//!   - `logon_user(name)` → primary token (with appropriate groups
//!     and privileges, default DACL set to user-only).
//!   - `create_impersonation_token(primary, level)` → for
//!     `ImpersonateLoggedOnUser` semantics.
//!
//! All tokens returned here are kernel-pool allocated; the
//! caller is responsible for `release()`-ing them.

use super::sid::sid;
use super::token::{
    privileges as priv_luids, ImpersonationLevel, Token, TokenGroup, TokenPrivilege, TokenTypeEnum,
    SE_GROUP_ENABLED, SE_GROUP_ENABLED_BY_DEFAULT, SE_PRIVILEGE_ENABLED,
    SE_PRIVILEGE_ENABLED_BY_DEFAULT, TOKEN_HAS_IMPERSONATE_PRIVILEGE,
};
use super::users;

/// Look up an account and create a primary token for it.
///
/// Returns `None` if the account doesn't exist or is disabled.
pub fn logon_user(name: &str) -> Option<*mut Token> {
    let account = users::lookup_by_name(name)?;
    if !account.enabled {
        return None;
    }
    Some(crate::se::token::persist_token(&primary_token(account)))
}

fn primary_token(account: users::AccountEntry) -> Token {
    let mut token = Token::new_primary(account.sid);
    // Add the standard user groups (Everyone, Users).
    token.add_group(TokenGroup {
        sid: super::sid::SID_EVERYONE,
        attributes: SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT,
    });
    token.add_group(TokenGroup {
        sid: super::sid::SID_USERS,
        attributes: SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT,
    });
    // Administrators group if this is an admin account.
    if account.kind == users::AccountKind::Administrators {
        token.add_group(TokenGroup {
            sid: super::sid::SID_ADMINISTRATORS,
            attributes: SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT,
        });
    }
    // Bare-minimum privilege set: backup/restore are useful for
    // sshd key generation; change-notify is needed for the SCM
    // registration and file watcher machinery.
    token.add_privilege(TokenPrivilege {
        luid: priv_luids::SE_CHANGE_NOTIFY_PRIVILEGE,
        attributes: SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED,
    });
    if account.kind == users::AccountKind::Administrators
        || account.kind == users::AccountKind::System
    {
        token.add_privilege(TokenPrivilege {
            luid: priv_luids::SE_BACKUP_PRIVILEGE,
            attributes: SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED,
        });
        token.add_privilege(TokenPrivilege {
            luid: priv_luids::SE_RESTORE_PRIVILEGE,
            attributes: SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED,
        });
        token.add_privilege(TokenPrivilege {
            luid: priv_luids::SE_IMPERSONATE_PRIVILEGE,
            attributes: SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED,
        });
        token.flags |= TOKEN_HAS_IMPERSONATE_PRIVILEGE;
    }
    token
}

/// Authenticate a local interactive user and create a real logon session and
/// primary token. The caller owns the returned token reference.
pub fn interactive_logon(name: &str, password: &[u8], session_id: u32) -> Option<*mut Token> {
    let account = users::authenticate_interactive(name, password)?;
    if account.rid >= users::FIRST_DYNAMIC_RID {
        crate::fs::system_volume::prepare_interactive_profile(name, &account.sid).ok()?;
    }
    create_interactive_token(account, session_id)
        .ok()
        .map(core::ptr::NonNull::as_ptr)
}

fn create_interactive_token(
    account: users::AccountEntry,
    session_id: u32,
) -> Result<core::ptr::NonNull<Token>, u32> {
    let mut id = super::token::luid::new();
    // SAFETY: id and account.sid are valid for the call.
    if !unsafe {
        super::logonsession::se_create_logon_session(
            &mut id,
            &account.sid,
            super::logonsession::LogonType::Interactive,
            session_id,
        )
    } {
        return Err(8);
    }
    let mut token = primary_token(account);
    token.authentication_id = id;
    token.session_id = session_id;
    core::ptr::NonNull::new(crate::se::token::persist_token(&token)).ok_or_else(|| {
        super::logonsession::se_delete_logon_session(&id);
        8
    })
}

/// Owns a local logon token and its session for the lifetime of the guest's
/// token handles. Explicit logon does not load the interactive desktop profile.
pub struct LocalLogonToken(core::ptr::NonNull<Token>);

// SAFETY: the pool token and DACL are immutable after publication. The sole
// owner can release them on any thread once its last shared reference is gone.
unsafe impl Send for LocalLogonToken {}
unsafe impl Sync for LocalLogonToken {}

impl LocalLogonToken {
    pub fn authenticate(name: &str, password: &[u8], session_id: u32) -> Result<Self, u32> {
        // The console's blank-password policy is not available to applications.
        if password.is_empty() {
            return Err(1326);
        }
        let account = users::authenticate_interactive(name, password).ok_or(1326u32)?;
        Ok(Self(create_interactive_token(account, session_id)?))
    }

    pub fn token(&self) -> &Token {
        // SAFETY: self owns the token and does not expose mutable access.
        unsafe { self.0.as_ref() }
    }
}

impl Drop for LocalLogonToken {
    fn drop(&mut self) {
        let token = self.token();
        super::logonsession::se_delete_logon_session(&token.authentication_id);
        // SAFETY: this object exclusively owns the pool allocations.
        unsafe {
            if !token.default_dacl.is_null() {
                crate::mm::pool::free(token.default_dacl.cast());
            }
            crate::mm::pool::free(self.0.as_ptr().cast());
        }
    }
}

/// Build an impersonation token from a primary token. Used by
/// `ImpersonateLoggedOnUser` / `SetThreadToken` paths.
pub fn create_impersonation(primary_user_sid: sid, level: ImpersonationLevel) -> Token {
    let mut t = Token::new_impersonation(primary_user_sid, level);
    t.add_group(TokenGroup {
        sid: super::sid::SID_EVERYONE,
        attributes: SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT,
    });
    t
}

/// Convert a SID back to the user name (inverse of logon_user).
/// Returns `None` for SIDs we don't know.
pub fn name_for_sid(sid: &sid) -> Option<&'static str> {
    let account = users::lookup_by_sid(sid)?;
    if account.rid == 500 {
        return Some("Administrator");
    }
    Some(match account.kind {
        users::AccountKind::System => "SYSTEM",
        users::AccountKind::Administrators => "Administrators",
        users::AccountKind::User => "nt61test",
        users::AccountKind::Guest => "Guest",
    })
}

/// Token type as exposed to user-mode callers (e.g. via
/// `NT_QUERY_INFORMATION_TOKEN(TOKEN_TYPE)`).
pub fn token_kind(t: &Token) -> TokenTypeEnum {
    t.token_type
}

pub fn init() {
    // crate::kprintln!("    SE/LOGON: initialized (logon_user / impersonation / name_for_sid)");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::se::sid::WellKnownSid;

    #[test]
    fn logon_system_succeeds() {
        let token = logon_user("SYSTEM");
        assert!(token.is_some());
    }

    #[test]
    fn logon_nt61test_succeeds() {
        let token = logon_user("nt61test");
        assert!(token.is_some());
    }

    #[test]
    fn logon_unknown_fails() {
        let token = logon_user("definitely_no_such_user");
        assert!(token.is_none());
    }

    #[test]
    fn name_for_sid_round_trip() {
        let system_sid = crate::se::sid::sid::well_known(WellKnownSid::LocalSystem);
        assert_eq!(name_for_sid(&system_sid), Some("SYSTEM"));
    }

    #[test]
    fn impersonation_token_has_correct_level() {
        let system_sid = crate::se::sid::sid::well_known(WellKnownSid::LocalSystem);
        let t = create_impersonation(system_sid, ImpersonationLevel::SecurityDelegation);
        assert_eq!(t.token_type, TokenTypeEnum::TokenImpersonation);
        assert_eq!(
            t.impersonation_level,
            ImpersonationLevel::SecurityDelegation
        );
    }
}
