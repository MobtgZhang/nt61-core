use super::{bootstrap_security, relative_security_descriptor::RelativeDescriptor};
use crate::se::{
    sid::{sid, WellKnownSid, SID_ADMINISTRATORS, SID_USERS},
    token::Token,
};
use alloc::vec::Vec;

const INVALID_DESCRIPTOR: u32 = 0xc000_0079;
const UNSUPPORTED: u32 = 0xc000_00bb;
const NO_MEMORY: u32 = 0xc000_0017;
const OBJECT_INHERIT: u8 = 1;
const CONTAINER_INHERIT: u8 = 2;
const NO_PROPAGATE: u8 = 4;
const INHERIT_ONLY: u8 = 8;
const INHERITED: u8 = 16;
const INHERITANCE: u8 = OBJECT_INHERIT | CONTAINER_INHERIT;
const CREATOR_OWNER: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0];
const CREATOR_GROUP: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 1, 0, 0, 0];

fn sid_bytes(value: &sid) -> Result<Vec<u8>, u32> {
    if !value.is_valid() {
        return Err(INVALID_DESCRIPTOR);
    }
    let mut bytes = Vec::with_capacity(value.size());
    bytes.extend_from_slice(&[value.revision, value.sub_authority_count]);
    bytes.extend_from_slice(&value.identifier_authority);
    for authority in &value.sub_authority[..usize::from(value.sub_authority_count)] {
        bytes.extend_from_slice(&authority.to_le_bytes());
    }
    Ok(bytes)
}

struct Dacl {
    bytes: Vec<u8>,
    count: u16,
}

impl Dacl {
    fn new(revision: u8) -> Self {
        Self {
            bytes: alloc::vec![revision, 0, 0, 0, 0, 0, 0, 0],
            count: 0,
        }
    }

    fn push(&mut self, kind: u8, flags: u8, mask: u32, sid: &[u8]) -> Result<(), u32> {
        let length = 8 + sid.len();
        let total = u16::try_from(self.bytes.len() + length).map_err(|_| INVALID_DESCRIPTOR)?;
        self.count = self.count.checked_add(1).ok_or(INVALID_DESCRIPTOR)?;
        self.bytes.try_reserve(length).map_err(|_| NO_MEMORY)?;
        self.bytes.extend_from_slice(&[kind, flags]);
        self.bytes.extend_from_slice(&(length as u16).to_le_bytes());
        self.bytes.extend_from_slice(&mask.to_le_bytes());
        self.bytes.extend_from_slice(sid);
        self.bytes[2..4].copy_from_slice(&total.to_le_bytes());
        self.bytes[4..6].copy_from_slice(&self.count.to_le_bytes());
        Ok(())
    }
}

fn encode(owner: &[u8], group: &[u8], dacl: &[u8], control: u16) -> Result<Vec<u8>, u32> {
    RelativeDescriptor {
        resource_manager_control: 0,
        control: 0x8004 | control,
        components: [Some(owner), Some(group), None, Some(dacl)],
    }
    .encode()
    .ok_or(NO_MEMORY)
}

pub(crate) fn profile_descriptor(account: &sid) -> Result<Vec<u8>, u32> {
    let owner = sid_bytes(account)?;
    let group = sid_bytes(&SID_USERS)?;
    let system = sid_bytes(&sid::well_known(WellKnownSid::LocalSystem))?;
    let administrators = sid_bytes(&SID_ADMINISTRATORS)?;
    let mut acl = Dacl::new(2);
    for trustee in [&owner, &system, &administrators] {
        acl.push(0, INHERITANCE, 0x001f_01ff, trustee)?;
    }
    encode(&owner, &group, &acl.bytes, 0x1000)
}

pub(crate) fn child_descriptor(
    parent: &[u8],
    token: &Token,
    directory: bool,
) -> Result<Vec<u8>, u32> {
    let parent = RelativeDescriptor::parse(parent).ok_or(INVALID_DESCRIPTOR)?;
    parent.validate_discretionary_acl().ok_or(UNSUPPORTED)?;
    if parent.components[2].is_some() {
        return Err(UNSUPPORTED);
    }
    let owner = sid_bytes(&token.user)?;
    let group = sid_bytes(&token.primary_group)?;
    if let Some(acl) = parent.components[3] {
        let inherited = inherit_dacl(acl, &owner, &group, directory)?;
        if inherited.count != 0 {
            return encode(&owner, &group, &inherited.bytes, 0x0400);
        }
    }
    if !token.default_dacl.is_null() {
        return Err(UNSUPPORTED);
    }
    encode(&owner, &group, &bootstrap_security::default_dacl(), 0x0008)
}

pub(crate) fn protected_directory_descriptor(bytes: &[u8], token: &Token) -> Result<Vec<u8>, u32> {
    const SELF_RELATIVE: u16 = 0x8000;
    const PROTECTED_DACL: u16 = 0x1000;
    const AUTO_INHERITED_DACL: u16 = 0x0400;
    const DACL_PRESENT: u16 = 0x0004;
    let descriptor = RelativeDescriptor::parse(bytes).ok_or(INVALID_DESCRIPTOR)?;
    let required = SELF_RELATIVE | PROTECTED_DACL | DACL_PRESENT;
    if descriptor.control & !AUTO_INHERITED_DACL != required
        || descriptor.components[..3].iter().any(Option::is_some)
    {
        return Err(UNSUPPORTED);
    }
    let acl = descriptor.components[3].ok_or(UNSUPPORTED)?;
    descriptor.validate_discretionary_acl().ok_or(UNSUPPORTED)?;
    let owner = sid_bytes(&token.user)?;
    let group = sid_bytes(&token.primary_group)?;
    encode(
        &owner,
        &group,
        acl,
        descriptor.control & (PROTECTED_DACL | AUTO_INHERITED_DACL),
    )
}

fn inherit_dacl(acl: &[u8], owner: &[u8], group: &[u8], directory: bool) -> Result<Dacl, u32> {
    let mut inherited = Dacl::new(acl[0]);
    let mut offset = 8;
    for _ in 0..u16::from_le_bytes([acl[4], acl[5]]) {
        let size = usize::from(u16::from_le_bytes([acl[offset + 2], acl[offset + 3]]));
        let ace = &acl[offset..offset + size];
        offset += size;
        let flags = ace[1];
        let applies = flags
            & if directory {
                CONTAINER_INHERIT
            } else {
                OBJECT_INHERIT
            }
            != 0;
        let propagates = directory && flags & INHERITANCE != 0 && flags & NO_PROPAGATE == 0;
        if !applies && !propagates {
            continue;
        }
        if flags & !(INHERITANCE | NO_PROPAGATE | INHERIT_ONLY | INHERITED) != 0 {
            return Err(UNSUPPORTED);
        }
        let trustee = &ace[8..];
        let effective_trustee = match trustee {
            slice if slice == CREATOR_OWNER => owner,
            slice if slice == CREATOR_GROUP => group,
            _ => trustee,
        };
        let mask = u32::from_le_bytes(ace[4..8].try_into().unwrap());
        let effective_mask = crate::libs::ntdll::security::map_file_access(mask);
        if applies && propagates && effective_trustee == trustee && effective_mask == mask {
            inherited.push(ace[0], INHERITED | (flags & INHERITANCE), mask, trustee)?;
            continue;
        }
        if applies {
            inherited.push(ace[0], INHERITED, effective_mask, effective_trustee)?;
        }
        if propagates {
            inherited.push(
                ace[0],
                INHERITED | INHERIT_ONLY | (flags & INHERITANCE),
                mask,
                trustee,
            )?;
        }
    }
    Ok(inherited)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::libs::ntdll::security::check_file_descriptor;
    use crate::se::sid::SID_EVERYONE;

    #[test]
    fn profile_children_grant_the_account_and_keep_the_volume_default_read_only() {
        let owner = sid::with_2subs([0, 0, 0, 0, 0, 5], 21, 4098);
        let token = Token::new_primary(owner);
        let stranger = Token::new_primary(SID_EVERYONE);
        let profile = profile_descriptor(&owner).unwrap();
        let directory = child_descriptor(&profile, &token, true).unwrap();
        let file = child_descriptor(&directory, &token, false).unwrap();
        let parsed = RelativeDescriptor::parse(&file).unwrap();
        assert_eq!(
            parsed.components[0],
            Some(sid_bytes(&owner).unwrap().as_slice())
        );
        assert_eq!(parsed.control, 0x8404);
        assert_eq!(
            check_file_descriptor(&file, &token, 0x4000_0000),
            Ok(0x120116)
        );
        assert!(check_file_descriptor(&file, &stranger, 2).is_err());
        let default = encode(
            &sid_bytes(&SID_ADMINISTRATORS).unwrap(),
            &sid_bytes(&SID_USERS).unwrap(),
            &bootstrap_security::default_dacl(),
            0,
        )
        .unwrap();
        assert!(check_file_descriptor(&default, &token, 4).is_err());
    }

    #[test]
    fn container_inheritance_keeps_creator_placeholders_for_grandchildren() {
        let mut acl = Dacl::new(2);
        acl.push(0, INHERITANCE, 0x4000_0000, &CREATOR_OWNER)
            .unwrap();
        acl.push(1, OBJECT_INHERIT | NO_PROPAGATE, 2, &CREATOR_GROUP)
            .unwrap();
        let owner = sid_bytes(&SID_USERS).unwrap();
        let group = sid_bytes(&SID_ADMINISTRATORS).unwrap();
        let directory = inherit_dacl(&acl.bytes, &owner, &group, true).unwrap();
        assert_eq!(directory.count, 2);
        assert_eq!(directory.bytes[9], INHERITED);
        let propagated = 8 + 8 + owner.len();
        assert_eq!(
            directory.bytes[propagated + 1],
            INHERITED | INHERIT_ONLY | INHERITANCE
        );
        assert_eq!(&directory.bytes[propagated + 8..], CREATOR_OWNER.as_slice());
        let file = inherit_dacl(&directory.bytes, &group, &owner, false).unwrap();
        assert_eq!(file.count, 1);
        assert_eq!(&file.bytes[16..], group.as_slice());
    }
}
