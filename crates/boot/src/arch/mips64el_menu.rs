use alloc::{string::String, vec};
use core::ptr;
use nt61_arch::mips64el::boot::{
    bochs::{Display, HEIGHT, WIDTH},
    efi::{InputKey, SystemTable},
    keyboard::Keyboard,
};

use crate::{
    bcd::{BcdStore, BootEntry},
    bcd_parser::BcdHive,
    font::BitmapFont,
    graphics::FramebufferInfo,
    menu::BootMenu,
    menu_screen::{self, AdvancedAction, AdvancedOption},
    renderer::Framebuffer,
};
use super::log;

enum Screen {
    Main { tools: bool },
    Advanced(usize),
    Notice(&'static str),
}

pub unsafe fn choose<'a>(
    system: &SystemTable,
    store: &'a BcdStore,
    hive: &BcdHive<'_>,
) -> Option<&'a BootEntry> {
    let boot = &*system.boot;
    let mut menu = BootMenu::new(store);
    let entries = menu_screen::get_boot_entry_descriptions(store);
    let mut keyboard = Keyboard::open(boot);
    if keyboard.is_some() {
        log(format_args!("MIPS64EL QEMU keyboard ready"));
    }
    let mut display = Display::open();
    if display.is_some() {
        log(format_args!("MIPS64EL graphical menu: {WIDTH}x{HEIGHT}"));
    } else {
        log(format_args!(
            "MIPS64EL graphical device unavailable; using serial menu"
        ));
    }
    let mut pixels = vec![
        0u32;
        if display.is_some() {
            (WIDTH * HEIGHT) as usize
        } else {
            0
        }
    ];
    let mut fb = Framebuffer::with_ptr(
        FramebufferInfo {
            base: pixels.as_ptr() as u64,
            size: (pixels.len() * 4) as u64,
            width: WIDTH,
            height: HEIGHT,
            stride: WIDTH * 4,
        },
        pixels.as_mut_ptr().cast(),
    );
    let mut font = display.as_ref().map(|_| {
        let mut font = BitmapFont::new();
        font.set_size(16);
        font
    });
    let mut screen = Screen::Main { tools: false };
    let mut advanced = menu_screen::advanced_options(false);
    let mut redraw = true;
    let mut timer = ptr::null_mut();
    let mut ticks = 0;
    loop {
        if redraw {
            if let (Some(display), Some(font)) = (&mut display, &mut font) {
                match screen {
                    Screen::Main { tools } => menu_screen::draw_gop_main_screen(
                        &mut fb,
                        font,
                        &entries,
                        menu.selected_index(),
                        menu.countdown(),
                        tools,
                    ),
                    Screen::Advanced(selected) => {
                        menu_screen::draw_gop_advanced_screen(&mut fb, font, advanced, selected)
                    }
                    Screen::Notice(message) => {
                        fb.fill_rect_fast(0, 0, WIDTH, HEIGHT, menu_screen::colors::BG);
                        font.draw_text(&mut fb, message, 80, 96, menu_screen::colors::FG, None);
                        font.draw_text(
                            &mut fb,
                            "Press any key to return to the boot menu",
                            80,
                            128,
                            menu_screen::colors::FG,
                            None,
                        );
                    }
                }
                display.present(&pixels);
            } else {
                draw_serial(&screen, &menu, &entries, advanced);
            }
            if ticks == 0 {
                log(format_args!("[BOOT-MENU] ready"));
            }
            redraw = false;
        }
        if menu.is_counting()
            && ticks == 0
            && (boot.create_event)(0x8000_0000, 8, 0, 0, &mut timer) == 0
            && (boot.set_timer)(timer, 1, 10_000_000) != 0
        {
            (boot.close_event)(timer);
            timer = ptr::null_mut();
        }
        let key = keyboard.as_mut().and_then(Keyboard::read_key).or_else(|| {
            let mut key = InputKey::default();
            (!system.input.is_null() && ((*system.input).read_key)(system.input, &mut key) == 0)
                .then_some(key)
        });
        if let Some(key) = key {
            menu.cancel_auto();
            redraw = true;
            screen = match (screen, key.scan, key.unicode) {
                (Screen::Notice(_), _, _) => Screen::Main { tools: false },
                (Screen::Main { .. }, 0x12, _) => {
                    let recovery = menu
                        .select()
                        .and_then(|entry| hive.windows_recovery_entries(entry.guid.0, false));
                    advanced = menu_screen::advanced_options(
                        recovery.is_some_and(|entries| entries.is_empty()),
                    );
                    Screen::Advanced(0)
                }
                (Screen::Advanced(_), 0x12 | 0x17, _) => Screen::Main { tools: false },
                (Screen::Main { tools }, 0, 9) => Screen::Main { tools: !tools },
                (Screen::Main { .. }, 1, _) => {
                    menu.move_up();
                    Screen::Main { tools: false }
                }
                (Screen::Main { tools }, 2, _) => {
                    menu.move_down();
                    Screen::Main { tools }
                }
                (Screen::Main { tools: true }, 0, 10 | 13) => {
                    Screen::Notice("Windows Memory Diagnostic is not yet available on MIPS64EL.")
                }
                (Screen::Main { tools: false }, 0, 10 | 13) => break,
                (Screen::Advanced(selected), 1, _) => Screen::Advanced(selected.saturating_sub(1)),
                (Screen::Advanced(selected), 2, _) => {
                    Screen::Advanced((selected + 1).min(advanced.len() - 1))
                }
                (Screen::Advanced(selected), 0, 10 | 13) => {
                    if advanced[selected].0 == AdvancedAction::StartNormally {
                        break;
                    }
                    Screen::Notice("This advanced boot option is not yet available on MIPS64EL.")
                }
                (screen, _, _) => screen,
            };
        }
        if menu.is_counting() {
            if menu.countdown() == 0 {
                break;
            }
            if if timer.is_null() {
                ticks != 0 && ticks % 100 == 0
            } else {
                (boot.check_event)(timer) == 0
            } {
                if menu.tick() {
                    break;
                }
                redraw = true;
            }
        }
        ticks += 1;
        (boot.stall)(10_000);
    }
    if !timer.is_null() {
        (boot.close_event)(timer);
    }
    store.get_entry(menu.selected_index())
}

fn draw_serial(
    screen: &Screen,
    menu: &BootMenu<'_>,
    entries: &[String],
    advanced: &[AdvancedOption],
) {
    match screen {
        Screen::Main { tools } => {
            log(format_args!("Windows Boot Manager"));
            for (index, label) in entries.iter().enumerate() {
                let marker = if !tools && index == menu.selected_index() {
                    '>'
                } else {
                    ' '
                };
                log(format_args!("{marker} {label}"));
            }
            log(format_args!(
                "{} Windows Memory Diagnostic",
                if *tools { '>' } else { ' ' }
            ));
            log(format_args!(
                "ENTER=Choose  TAB=Menu  F8=Advanced  Seconds: {}",
                menu.countdown()
            ));
        }
        Screen::Advanced(selected) => {
            log(format_args!("Advanced Boot Options"));
            for (index, (_, label, _)) in advanced.iter().enumerate() {
                log(format_args!(
                    "{} {label}",
                    if *selected == index { '>' } else { ' ' }
                ));
            }
        }
        Screen::Notice(message) => log(format_args!("{message}")),
    }
}
