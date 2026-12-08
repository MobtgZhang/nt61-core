use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use crate::{bcd::BcdStore, font::BitmapFont, renderer::Framebuffer};

pub fn get_boot_entry_descriptions(bcd: &BcdStore) -> Vec<String> {
    let mut entries = Vec::new();
    for index in 0..bcd.entry_count {
        if let Some(entry) = bcd.get_entry(index) {
            let description = entry
                .description
                .as_slice()
                .iter()
                .filter(|&&code| code != 0 && code != 0xFF)
                .filter_map(|&code| char::from_u32(code as u32))
                .collect::<String>();
            entries.push(if description.is_empty() {
                String::from("Unknown Entry")
            } else {
                description
            });
        }
    }
    entries
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvancedAction {
    Repair,
    #[cfg(not(target_arch = "mips64"))]
    AutomaticRepair,
    SafeMode,
    SafeModeNetworking,
    SafeModeCommandPrompt,
    BootLogging,
    LowResolution,
    LastKnownGood,
    DirectoryServices,
    Debugging,
    DisableAutoRestart,
    DisableDriverSignature,
    StartNormally,
}

pub type AdvancedOption = (AdvancedAction, &'static str, &'static str);

const ADV_OPTIONS: [AdvancedOption; 12] = [
        (AdvancedAction::Repair, "Repair Your Computer", "View a list of system recovery tools you can use to repair startup problems, run diagnostics, or restore your system."),
        (AdvancedAction::SafeMode, "Safe Mode", "Start Windows with only the core drivers and services. Use when you cannot boot after installing a new device or driver."),
        (AdvancedAction::SafeModeNetworking, "Safe Mode with Networking", "Start Windows in safe mode along with the network drivers and services needed to access the Internet or other computers on your network."),
        (AdvancedAction::SafeModeCommandPrompt, "Safe Mode with Command Prompt", "Start Windows in safe mode with a command prompt window instead of the usual Windows interface. For advanced users only."),
        (AdvancedAction::BootLogging, "Enable Boot Logging", "Create a file (ntbtlog.txt) that lists all the drivers that are installed during startup and that might be useful for advanced troubleshooting."),
        (AdvancedAction::LowResolution, "Enable low resolution video 640x480", "Start Windows using your current video driver and low resolution and refresh rate settings. You can use this mode to reset your display settings."),
        (AdvancedAction::LastKnownGood, "Last Known Good Configuration advanced", "Start Windows with the last registry and driver configuration that worked successfully."),
        (AdvancedAction::DirectoryServices, "Directory Services Restore Mode", "Start Windows domain controller running Active Directory so that the directory service can be restored. For advanced users and IT pros only."),
        (AdvancedAction::Debugging, "Debugging Mode", "Start Windows in an advanced troubleshooting mode intended for IT professionals and system administrators."),
        (AdvancedAction::DisableAutoRestart, "Disable automatic restart on system failure", "Prevent Windows from automatically restarting if an error causes Windows to fail."),
        (AdvancedAction::DisableDriverSignature, "Disable Driver Signature Enforcement", "Allows drivers containing improper signatures to be installed."),
        (AdvancedAction::StartNormally, "Start Windows Normally", "Start the normal Windows desktop without advanced boot switches."),
    ];

pub fn advanced_options(no_recovery_entries: bool) -> &'static [AdvancedOption] {
    if no_recovery_entries {
        &ADV_OPTIONS[1..]
    } else {
        &ADV_OPTIONS
    }
}

pub mod colors {
    use crate::renderer::Color;

    pub const BG: Color = Color(0xFF_00_00_00);
    pub const FG: Color = Color(0xFF_C0_C0_C0);
    pub const BAR_BG: Color = Color(0xFF_C0_C0_C0);
    pub const BAR_FG: Color = Color(0xFF_00_00_00);
    pub const SEL_BG: Color = Color(0xFF_C0_C0_C0);
    pub const SEL_FG: Color = Color(0xFF_00_00_00);
}

// =====================================================================
// Low-level text rendering helpers
// =====================================================================

pub fn draw_gop_main_screen(
    fb: &mut Framebuffer,
    font: &mut BitmapFont,
    entries: &[String],
    selected: usize,
    countdown: u32,
    tools_selected: bool,
) {
    let width = fb.width();
    let height = fb.height();

    fb.fill_rect_fast(0, 0, width, height, colors::BG);

    let title_top = (height as f32 * 0.026) as u32;
    let title_left = (width as f32 * 0.15) as u32;
    let title_right_margin = (width as f32 * 0.147) as u32;
    let title_right = width - title_right_margin;
    let title_height = 32u32;

    fb.fill_rect_fast(
        title_left,
        title_top,
        title_right - title_left,
        title_height,
        colors::BAR_BG,
    );

    let title_text = "Windows Boot Manager";
    let title_y_offset = (title_height - font.line_height()) / 2;
    font.draw_text_centered(
        fb,
        title_text,
        (width / 2) as i32,
        (title_top + title_y_offset) as i32,
        colors::BAR_FG,
        None,
    );

    let body_top = (height as f32 * 0.095) as u32;
    let body_left = (width as f32 * 0.147) as u32;

    let prompt_text = "Choose an operating system to start, or press TAB to select a tool:";
    font.draw_text(
        fb,
        prompt_text,
        body_left as i32,
        body_top as i32,
        colors::FG,
        None,
    );

    let line_height = font.line_height();
    let hint_y = body_top + line_height + 8;
    let hint_text = "(Use the arrow keys to highlight your choice, then press ENTER.)";
    font.draw_text(
        fb,
        hint_text,
        body_left as i32,
        hint_y as i32,
        colors::FG,
        None,
    );

    // === OS LIST ===
    // Width: 78% of available space
    let os_list_top = hint_y + line_height + 16;
    let item_height = line_height + 12;

    for (i, entry) in entries.iter().enumerate() {
        let y = os_list_top + (i as u32) * item_height;
        let is_selected = i == selected && !tools_selected;
        let text_y_offset = (item_height - font.line_height()) / 2;

        if is_selected {
            // Selected: gray background
            let item_width = ((width as f32 * 0.78) - body_left as f32) as u32;
            fb.fill_rect_fast(body_left, y, item_width, item_height - 1, colors::SEL_BG);
            // Chevron ">"
            font.draw_text(
                fb,
                "> ",
                (body_left + 6) as i32,
                (y + text_y_offset) as i32,
                colors::SEL_FG,
                None,
            );
            // Entry text
            font.draw_text(
                fb,
                entry,
                (body_left + 24) as i32,
                (y + text_y_offset) as i32,
                colors::SEL_FG,
                None,
            );
        } else {
            // Not selected: just text
            font.draw_text(
                fb,
                "  ",
                (body_left + 6) as i32,
                (y + text_y_offset) as i32,
                colors::FG,
                None,
            );
            font.draw_text(
                fb,
                entry,
                (body_left + 24) as i32,
                (y + text_y_offset) as i32,
                colors::FG,
                None,
            );
        }
    }

    // === MIDBLOCK ===
    // Position: top: 49%
    let mid_top = (height as f32 * 0.49) as u32;

    // F8 hint
    let f8_text = "To specify an advanced option for this choice, press F8.";
    font.draw_text(
        fb,
        f8_text,
        body_left as i32,
        mid_top as i32,
        colors::FG,
        None,
    );

    // Countdown line - make it prominent
    let count_y = mid_top + line_height + 8;

    // Build countdown string
    let count_text = alloc::format!(
        "Seconds until the highlighted choice will be started: {}",
        countdown
    );
    font.draw_text(
        fb,
        &count_text,
        body_left as i32,
        count_y as i32,
        colors::FG,
        None,
    );

    // === TOOLS SECTION ===
    // Position: below countdown
    let tools_top = count_y + line_height + 24;

    // Tools label
    let tools_label = "Tools:";
    font.draw_text(
        fb,
        tools_label,
        body_left as i32,
        tools_top as i32,
        colors::FG,
        None,
    );

    // Tool item
    let tool_y = tools_top + line_height + 8;
    let tool_text = "Windows Memory Diagnostic";
    let tool_x = body_left + 48; // margin-left: 3em = ~48 pixels at this scale
    let tool_text_y_offset = (line_height + 4 - line_height) / 2;

    if tools_selected {
        let (tool_text_w, _) = font.measure(tool_text);
        fb.fill_rect_fast(
            tool_x - 6,
            tool_y,
            tool_text_w + 12,
            item_height - 1,
            colors::SEL_BG,
        );
        font.draw_text(
            fb,
            tool_text,
            tool_x as i32,
            (tool_y + tool_text_y_offset) as i32,
            colors::SEL_FG,
            None,
        );
    } else {
        font.draw_text(
            fb,
            tool_text,
            tool_x as i32,
            (tool_y + tool_text_y_offset) as i32,
            colors::FG,
            None,
        );
    }

    // === STATUS BAR ===
    // Position: bottom with 3% margin, taller bar
    let margin_bottom = (height as f32 * 0.03) as u32; // 3% bottom margin
    let status_height = 32u32; // Larger status bar
    let status_bottom = height - margin_bottom - status_height;
    let status_left = (width as f32 * 0.15) as u32;
    let status_right = width - title_right_margin;

    fb.fill_rect_fast(
        status_left,
        status_bottom,
        status_right - status_left,
        status_height,
        colors::BAR_BG,
    );

    // Status text: "ENTER=Choose  TAB=Menu  ESC=Cancel"
    let status_left_text = "ENTER=Choose";
    let status_mid_text = "TAB=Menu";
    let status_right_text = "ESC=Cancel";

    let text_y_offset = (status_height - font.line_height()) / 2;
    font.draw_text(
        fb,
        status_left_text,
        (status_left + 10) as i32,
        (status_bottom + text_y_offset) as i32,
        colors::BAR_FG,
        None,
    );
    font.draw_text_centered(
        fb,
        status_mid_text,
        (width / 2) as i32,
        (status_bottom + text_y_offset) as i32,
        colors::BAR_FG,
        None,
    );
    // Right-align the last text
    let (right_text_width, _) = font.measure(status_right_text);
    font.draw_text(
        fb,
        status_right_text,
        (status_right - right_text_width - 10) as i32,
        (status_bottom + text_y_offset) as i32,
        colors::BAR_FG,
        None,
    );
}

/// Windows 7 Advanced Boot Options screen
/// Matches exactly the HTML layout
pub fn draw_gop_advanced_screen(
    fb: &mut Framebuffer,
    font: &mut BitmapFont,
    entries: &[(AdvancedAction, &str, &str)], // (action, label, description)
    selected: usize,
) {
    let width = fb.width();
    let height = fb.height();

    // Clear to black
    fb.fill_rect_fast(0, 0, width, height, colors::BG);

    // === TITLE BAR ===
    // Position: top: 1.6%, left: 8%, right: 8%
    let title_top = (height as f32 * 0.016) as u32;
    let title_left = (width as f32 * 0.08) as u32;
    let title_right = width - title_left;
    let title_height = font.line_height() + 16;

    fb.fill_rect_fast(
        title_left,
        title_top,
        title_right - title_left,
        title_height,
        colors::BAR_BG,
    );

    let title_text = "Advanced Boot Options";
    let title_y_offset = (title_height - font.line_height()) / 2;
    // Use regular bitmap font for title
    font.draw_text_centered(
        fb,
        title_text,
        (width / 2) as i32,
        (title_top + title_y_offset) as i32,
        colors::BAR_FG,
        None,
    );

    // === HEADER ===
    // Position: top: 9%
    let line_height = font.line_height();
    let header_top = (height as f32 * 0.09) as u32;
    let header_left = (width as f32 * 0.08) as u32;

    let header1 = "Choose Advanced Options for: Windows 7";
    let header2 = "(Use the arrow keys to highlight your choice.)";
    font.draw_text(
        fb,
        header1,
        header_left as i32,
        header_top as i32,
        colors::FG,
        None,
    );
    font.draw_text(
        fb,
        header2,
        header_left as i32,
        (header_top + line_height + 4) as i32,
        colors::FG,
        None,
    );

    // === MENU ITEMS ===
    // Position: top: 20%
    let menu_top = header_top + line_height * 2 + 16;
    let menu_left = (width as f32 * 0.08) as u32;
    let item_height = line_height + 8;

    let mut y = menu_top;
    for (i, (_, label, _desc)) in entries.iter().enumerate() {
        // Gap before certain items (like "Enable Boot Logging" and "Start Windows Normally")
        let has_gap_before = *label == "Enable Boot Logging"
            || *label == "Start Windows Normally"
            || *label == "Disable automatic restart on system failure"
            || *label == "Disable Driver Signature Enforcement";

        if has_gap_before && i > 0 {
            y += line_height; // Add gap
        }

        let is_selected = i == selected;
        let text_y_offset = (item_height - font.line_height()) / 2;

        if is_selected {
            // Selected item: gray background
            // Note: The HTML uses padding-left: 3.4em for text alignment
            let text_x = menu_left + 32; // ~3.4em
            let (text_w, _) = font.measure(label);
            fb.fill_rect_fast(menu_left, y, text_w + 32 + 16, item_height, colors::SEL_BG);
            font.draw_text(
                fb,
                label,
                text_x as i32,
                (y + text_y_offset) as i32,
                colors::SEL_FG,
                None,
            );
        } else {
            let text_x = menu_left + 32;
            font.draw_text(
                fb,
                label,
                text_x as i32,
                (y + text_y_offset) as i32,
                colors::FG,
                None,
            );
        }

        y += item_height;
    }

    // === STATUS BAR === (defined before description panel)
    let margin_bottom = (height as f32 * 0.03) as u32;
    let status_height = 32u32;
    let status_bottom = height - margin_bottom - status_height;
    let desc_left = (width as f32 * 0.08) as u32;
    let desc_right = width - (width as f32 * 0.06) as u32;

    // === DESCRIPTION PANEL ===
    // Position: bottom area, above status bar
    // Two rows: label + text (stacked vertically)
    let char_h = font.line_height() as i32;
    let desc_label_y = (status_bottom as i32 - status_height as i32 - 16 - char_h * 2 - 8) as u32;
    let desc_text_y = desc_label_y + font.line_height() + 4;

    // Clear description area completely (in case old text was longer)
    let desc_area_height =
        (status_bottom as i32 - status_height as i32 - 16 - desc_label_y as i32 + 4) as u32;
    fb.fill_rect_fast(
        desc_left,
        desc_label_y.saturating_sub(4),
        desc_right - desc_left,
        desc_area_height,
        colors::BG,
    );

    // Description label
    let desc_label = "Description:";
    font.draw_text(
        fb,
        desc_label,
        desc_left as i32,
        desc_label_y as i32,
        colors::FG,
        None,
    );

    // Description text with proper word wrapping
    if let Some((_, _, desc)) = entries.get(selected) {
        // Approximate avg char width for word-wrap. With TTF we can
        // measure exact width per word, but that would require a
        // measurement-only pass. A simpler approach: just emit the
        // description across as many lines as we can fit, each line
        // broken on whitespace. We compute the max pixel width per
        // line by assuming a per-glyph width based on font.line_height.
        // TTF characters average around 0.55x the line height for
        // proportional fonts, so use that as a rough heuristic.
        let char_w = ((font.line_height() as f32) * 0.55) as u32;
        let max_chars_per_line = ((desc_right - desc_left - 96) / char_w.max(1)) as usize;
        let mut lines: alloc::vec::Vec<alloc::string::String> = alloc::vec![];
        let mut current_line = alloc::string::String::new();

        for word in desc.split_whitespace() {
            let test_line = if current_line.is_empty() {
                alloc::string::String::from(word)
            } else {
                alloc::format!("{} {}", current_line, word)
            };

            if test_line.chars().count() > max_chars_per_line {
                if !current_line.is_empty() {
                    lines.push(core::mem::take(&mut current_line));
                }
                // Handle long words by wrapping them
                let mut remaining = word;
                while remaining.chars().count() > max_chars_per_line {
                    let wrap_point = remaining
                        .char_indices()
                        .nth(max_chars_per_line)
                        .map(|(i, _)| i)
                        .unwrap_or(remaining.len());
                    lines.push(remaining[..wrap_point].to_string());
                    remaining = &remaining[wrap_point..];
                }
                current_line = remaining.to_string();
            } else {
                current_line = test_line;
            }
        }
        if !current_line.is_empty() {
            lines.push(current_line);
        }

        // Draw the lines
        let mut y_pos = desc_text_y as i32;
        let line_spacing = font.line_height() as i32 + 2;
        let max_y = status_bottom as i32 - status_height as i32 - 16;
        for line in lines {
            if y_pos + font.line_height() as i32 > max_y {
                // Add ellipsis if no more room
                let ellipsis_line = if line.chars().count() > max_chars_per_line {
                    line.chars()
                        .take(max_chars_per_line.saturating_sub(1))
                        .collect::<alloc::string::String>()
                        + ".."
                } else {
                    line
                };
                font.draw_text(
                    fb,
                    &ellipsis_line,
                    (desc_left + 96) as i32,
                    y_pos,
                    colors::FG,
                    None,
                );
                break;
            }
            font.draw_text(fb, &line, (desc_left + 96) as i32, y_pos, colors::FG, None);
            y_pos += line_spacing;
        }
    }

    // === STATUS BAR ===
    // Position: bottom: 3% margin, total height ~32px
    let margin_bottom = (height as f32 * 0.03) as u32; // 3% bottom margin
    let status_height = 32u32; // Larger status bar
    let status_bottom = height - margin_bottom - status_height; // Top of status bar
    let status_left = (width as f32 * 0.08) as u32;
    let status_right = width - (width as f32 * 0.08) as u32;

    fb.fill_rect_fast(
        status_left,
        status_bottom,
        status_right - status_left,
        status_height,
        colors::BAR_BG,
    );

    let status_left_text = "ENTER=Choose";
    let status_right_text = "ESC=Cancel";

    font.draw_text(
        fb,
        status_left_text,
        (status_left + 10) as i32,
        (status_bottom + 8) as i32,
        colors::BAR_FG,
        None,
    );
    let (right_text_width, _) = font.measure(status_right_text);
    font.draw_text(
        fb,
        status_right_text,
        (status_right - right_text_width - 10) as i32,
        (status_bottom + 8) as i32,
        colors::BAR_FG,
        None,
    );
}
