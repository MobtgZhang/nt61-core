use crate::netstack::wfp::{
    FilterAction, FilterDirection, FirewallPolicy, FirewallRule, MAX_FIREWALL_RULES,
};
use alloc::vec::Vec;
use nt61_abi::session_bridge::FIREWALL_RULE_LIMIT;

use super::CORRUPT;

const _: () = assert!(MAX_FIREWALL_RULES == FIREWALL_RULE_LIMIT);

/// Version, enabled flag, then records containing flags, ports and a UTF-8 name.
pub(super) fn encode(policy: &FirewallPolicy) -> Vec<u8> {
    let mut bytes = alloc::vec![1, u8::from(policy.enabled)];
    append_rules(&policy.rules, &mut bytes);
    bytes
}

pub(super) fn append_rules(rules: &[FirewallRule], bytes: &mut Vec<u8>) {
    for rule in rules {
        bytes.extend_from_slice(&[
            u8::from(rule.direction == FilterDirection::Outbound),
            u8::from(rule.action == FilterAction::Block),
            rule.protocol.unwrap_or(0),
            rule.name.len() as u8,
        ]);
        bytes.extend_from_slice(&rule.local_port.unwrap_or(0).to_le_bytes());
        bytes.extend_from_slice(&rule.remote_port.unwrap_or(0).to_le_bytes());
        bytes.extend_from_slice(rule.name.as_bytes());
    }
}

pub(super) fn decode(bytes: &[u8]) -> Result<FirewallPolicy, u32> {
    let [1, enabled @ (0 | 1), records @ ..] = bytes else {
        return Err(CORRUPT);
    };
    let mut remaining = records;
    let mut policy = FirewallPolicy {
        enabled: *enabled != 0,
        rules: Vec::new(),
    };
    while !remaining.is_empty() {
        if policy.rules.len() >= MAX_FIREWALL_RULES {
            return Err(CORRUPT);
        }
        let (rule, tail) = decode_rule(remaining).ok_or(CORRUPT)?;
        policy.rules.push(rule);
        remaining = tail;
    }
    Ok(policy)
}

pub(super) fn decode_rule(bytes: &[u8]) -> Option<(FirewallRule, &[u8])> {
    let [direction @ (0 | 1), blocked @ (0 | 1), protocol, length, l1, l2, r1, r2, body @ ..] =
        bytes
    else {
        return None;
    };
    let (name, tail) = body.split_at_checked(*length as usize)?;
    let name = core::str::from_utf8(name).ok()?;
    let local = u16::from_le_bytes([*l1, *l2]);
    let remote = u16::from_le_bytes([*r1, *r2]);
    let rule = FirewallRule {
        name: name.into(),
        direction: if *direction == 0 {
            FilterDirection::Inbound
        } else {
            FilterDirection::Outbound
        },
        action: if *blocked == 0 {
            FilterAction::Permit
        } else {
            FilterAction::Block
        },
        protocol: (*protocol != 0).then_some(*protocol),
        local_port: (local != 0).then_some(local),
        remote_port: (remote != 0).then_some(remote),
    };
    rule.is_valid().then_some((rule, tail))
}
