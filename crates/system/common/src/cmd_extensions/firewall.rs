use crate::netstack::wfp::{FilterAction, FilterDirection, FirewallRule, MAX_FIREWALL_RULES};
use crate::se::token::ImpersonationLevel::{SecurityAnonymous, SecurityIdentification};
use alloc::{format, string::String};

use super::output_line;
use crate::servers::guest_program::{firewall_policy, update_firewall_policy};

const INVALID_PARAMETER: u32 = 87;
const NOT_FOUND: u32 = 1168;

pub(super) fn execute(arguments: &str) -> u32 {
    let args = match crate::servers::command_tools::arguments(arguments) {
        Ok(args) => args,
        Err(error) => {
            output_line(error);
            return INVALID_PARAMETER;
        }
    };
    let result = match &args[1..] {
        [help] if help == "/?" => {
            usage();
            Ok(())
        }
        [show, profiles] if word(show, "show") && word(profiles, "allprofiles") => {
            firewall_policy().map(|policy| {
                output_line(&format!(
                    "IPv4 firewall state: {}",
                    if policy.enabled { "ON" } else { "OFF" }
                ));
            })
        }
        [set, profiles, state, value]
            if word(set, "set") && word(profiles, "allprofiles") && word(state, "state") =>
        {
            let enabled = match value.to_ascii_lowercase().as_str() {
                "on" => true,
                "off" => false,
                _ => return report(Err(INVALID_PARAMETER)),
            };
            edit_policy(|policy| {
                policy.enabled = enabled;
                Ok(())
            })
        }
        [firewall, operation, rule, options @ ..]
            if word(firewall, "firewall") && word(rule, "rule") =>
        {
            rule_command(operation, options)
        }
        _ => Err(INVALID_PARAMETER),
    };
    report(result)
}

fn word(candidate: &str, expected: &str) -> bool {
    candidate.eq_ignore_ascii_case(expected)
}

fn usage() {
    output_line("netsh advfirewall show allprofiles");
    output_line("netsh advfirewall set allprofiles state on|off");
    output_line("netsh advfirewall firewall add rule name=<name> dir=in|out action=allow|block [protocol=TCP|UDP|ICMPv4|any] [localport=<port>] [remoteport=<port>]");
    output_line("netsh advfirewall firewall show rule name=<name>|all");
    output_line("netsh advfirewall firewall delete rule name=<name> [dir=in|out]");
}

fn report(result: Result<(), u32>) -> u32 {
    match result {
        Ok(()) => 0,
        Err(error) => {
            match error {
                5 => output_line("The requested operation requires an administrator."),
                INVALID_PARAMETER => usage(),
                NOT_FOUND => output_line("No rules match the specified criteria."),
                _ => output_line(&format!("Firewall configuration failed (error {error}).")),
            }
            error
        }
    }
}

fn edit_policy(
    edit: impl FnOnce(&mut crate::netstack::wfp::FirewallPolicy) -> Result<(), u32>,
) -> Result<(), u32> {
    let identity = crate::ps::effective_token::get_current_thread_token()
        .snapshot_for_worker()
        .map_err(|_| 5u32)?;
    let token = identity.token.token();
    if matches!(identity.level, SecurityAnonymous | SecurityIdentification)
        || !(token.is_local_system()
            || crate::se::seaccess::token_sid_is_enabled(
                token,
                &crate::se::sid::SID_ADMINISTRATORS,
            ))
    {
        return Err(5);
    }
    update_firewall_policy(edit)?;
    output_line("Ok.");
    Ok(())
}

fn rule_command(operation: &str, options: &[String]) -> Result<(), u32> {
    match operation.to_ascii_lowercase().as_str() {
        "add" => {
            let rule = parse_rule(options)?;
            edit_policy(|policy| {
                if policy.rules.len() >= MAX_FIREWALL_RULES {
                    return Err(8);
                }
                policy.rules.push(rule);
                Ok(())
            })
        }
        "show" | "delete" => {
            let mut name = None;
            let mut direction = None;
            for option in options {
                let (key, value) = option.split_once('=').ok_or(INVALID_PARAMETER)?;
                match key.to_ascii_lowercase().as_str() {
                    "name" if name.is_none() && !value.is_empty() => name = Some(value),
                    "dir" if direction.is_none() => direction = Some(parse_direction(value)?),
                    _ => return Err(INVALID_PARAMETER),
                }
            }
            let name = name.ok_or(INVALID_PARAMETER)?;
            let all = word(name, "all");
            let matches = |rule: &FirewallRule| {
                (all || nt61_boot_types::unicode::eq_ignore_case(&rule.name, name))
                    && direction.is_none_or(|value| value == rule.direction)
            };
            if word(operation, "delete") {
                if all {
                    return Err(INVALID_PARAMETER);
                }
                return edit_policy(|policy| {
                    let before = policy.rules.len();
                    policy.rules.retain(|rule| !matches(rule));
                    (policy.rules.len() != before)
                        .then_some(())
                        .ok_or(NOT_FOUND)
                });
            }
            let policy = firewall_policy()?;
            let mut rules = policy.rules.iter().filter(|rule| matches(rule)).peekable();
            if rules.peek().is_none() {
                if !all {
                    return Err(NOT_FOUND);
                }
                output_line("No firewall rules are configured.");
            }
            for rule in rules {
                show_rule(rule);
            }
            Ok(())
        }
        _ => Err(INVALID_PARAMETER),
    }
}

fn parse_rule(options: &[String]) -> Result<FirewallRule, u32> {
    let mut name = None;
    let mut direction = None;
    let mut action = None;
    let mut protocol = None;
    let mut local_port = None;
    let mut remote_port = None;
    for option in options {
        let (key, value) = option.split_once('=').ok_or(INVALID_PARAMETER)?;
        match key.to_ascii_lowercase().as_str() {
            "name" if name.is_none() => name = Some(value.into()),
            "dir" if direction.is_none() => direction = Some(parse_direction(value)?),
            "action" if action.is_none() => {
                action = Some(match value.to_ascii_lowercase().as_str() {
                    "allow" => FilterAction::Permit,
                    "block" => FilterAction::Block,
                    _ => return Err(INVALID_PARAMETER),
                })
            }
            "protocol" if protocol.is_none() => {
                protocol = Some(match value.to_ascii_lowercase().as_str() {
                    "tcp" | "6" => Some(6),
                    "udp" | "17" => Some(17),
                    "icmpv4" | "1" => Some(1),
                    "any" => None,
                    _ => return Err(INVALID_PARAMETER),
                })
            }
            "localport" if local_port.is_none() => local_port = Some(parse_port(value)?),
            "remoteport" if remote_port.is_none() => remote_port = Some(parse_port(value)?),
            _ => return Err(INVALID_PARAMETER),
        }
    }
    let rule = FirewallRule {
        name: name.ok_or(INVALID_PARAMETER)?,
        direction: direction.ok_or(INVALID_PARAMETER)?,
        action: action.ok_or(INVALID_PARAMETER)?,
        protocol: protocol.flatten(),
        local_port: local_port.flatten(),
        remote_port: remote_port.flatten(),
    };
    rule.is_valid().then_some(rule).ok_or(INVALID_PARAMETER)
}

fn parse_direction(value: &str) -> Result<FilterDirection, u32> {
    match value.to_ascii_lowercase().as_str() {
        "in" => Ok(FilterDirection::Inbound),
        "out" => Ok(FilterDirection::Outbound),
        _ => Err(INVALID_PARAMETER),
    }
}

fn parse_port(value: &str) -> Result<Option<u16>, u32> {
    if word(value, "any") {
        return Ok(None);
    }
    value.parse().map(Some).map_err(|_| INVALID_PARAMETER)
}

fn show_rule(rule: &FirewallRule) {
    let direction = if rule.direction == FilterDirection::Inbound {
        "In"
    } else {
        "Out"
    };
    let action = if rule.action == FilterAction::Block {
        "Block"
    } else {
        "Allow"
    };
    let protocol = match rule.protocol {
        Some(1) => "ICMPv4",
        Some(6) => "TCP",
        Some(17) => "UDP",
        _ => "Any",
    };
    let port =
        |value: Option<u16>| value.map_or_else(|| "Any".into(), |number| format!("{number}"));
    output_line(&format!(
        "Rule Name: {}\r\nDirection: {direction}\r\nAction: {action}\r\nProtocol: {protocol}\r\nLocalPort: {}\r\nRemotePort: {}\r\n",
        rule.name, port(rule.local_port), port(rule.remote_port),
    ));
}
