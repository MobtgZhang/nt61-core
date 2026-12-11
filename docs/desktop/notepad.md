# Notepad implementation and regression checks

The Rust implementation lives in `crates/desktop/src/applications/notepad/`.
`mod.rs` owns state; `commands.rs`, `menus.rs`, `pointer.rs`, `layout.rs`,
`render.rs`, `dialogs.rs`, and `ui.rs` separate input, layout and presentation.
`crates/desktop/src/bin/notepad/main.rs` is the freestanding entry point and
includes the shared native application runtime. The disk builder packages that
runtime as Notepad; Explorer uses the same application/session implementation.

## Reference and local libraries

Behavior reference: <https://github.com/59de44955ebd/Notepatch>, examined at
`582606ac9aa50c1ff8df657ef9fc02c7b5594012`. In particular,
`src/Notepatch.cpp::LoadFile`, `IDM_FORMAT_FONT`, and
`src/Dialogs.cpp::GetOpenFilename` use Windows file services and common dialogs.
They provide a reference for file-open, transactional font selection and focus.
Notepatch also has newer extensions that are outside the Windows 7 baseline.
Its source and Microsoft artwork were not copied into this implementation.

Existing local components are reused:

- `nt61-fonts` and its existing `fontdue` dependency parse fonts, measure glyphs
  and rasterize text. `graphics::font::FontLib` provides the shared glyph cache.
- `graphics::font::FontLibrary` shares parsed faces across desktop chrome,
  document windows and font previews. Point-size changes reuse a face.
- `applications::document::Document` owns decoding, selection, editing, undo,
  searching and encoding. The editor retains the existing `TextBox` storage.
- `applications::file_dialog` and `file::FileSystem` provide the common VFS
  picker and mounted-volume read/write operations used by other applications.
- `user_allocator::ApplicationHeap` wraps the locally available, MIT-licensed
  `talc` 3.1.2 library with default features disabled. Its size bins and adjacent
  free-block coalescing replace linear free-list scans for Explorer and native
  applications. The process arena sizes stay at 64 MiB and 32 MiB respectively.
  The pre-existing static allocator remains available for other components.
- The existing compositor, surface drawing and native application runtime handle
  presentation and input routing.

These are local Rust components. This application does not yet invoke Win32
`GetOpenFileNameW` or `ChooseFontW`; the freestanding desktop runtime does not
provide a complete Win32 common-dialog backend. Calling an incomplete DLL entry
point would not supply that missing implementation.

## Unresponsive-window fixes

Previously each Font preview repaint parsed the entire TTF again. The document
renderer also reparsed fonts when creating windows or changing point sizes. On
the real guest, register samples showed the CPU spending seconds in the static
heap allocator during these operations. A steady old framebuffer could fool a
screen-stability test into accepting an operation before it had completed.

The process-local font library retains four recently used faces, with reference
counted ownership so eviction cannot invalidate live callers. UI and default
editor fonts are loaded at desktop initialization and shared with launched
sessions. Font preview repaints and point-size changes reuse parsed data; a
previously unused family/style still requires its first parse. The standalone
application performs its own initial font loading once per process.

Document layout is cached by actual text, font, client width and word-wrap
setting. Cursor movement, menu repaint and font-dialog repaint reuse the layout.
Edits, undo, file load, resize and font changes invalidate it. Newline selection
no longer rescans the document from the beginning for each visible row, and
unwrapped lines rasterize only visible glyphs. Passive mouse movement skips
editor layout entirely. First layout and text comparisons still scale with
file size; very large files are not an established performance guarantee.

A cold switch to Bold exposed a second issue after the repaint cache was fixed:
fontdue legitimately parses the newly requested face, but the process allocator
still scanned a long fragmented list for thousands of small allocations. The
application arena now delegates allocation and reclamation to Talc, rather than
implementing another custom allocator. Host stress tests cover non-address-order
freeing, coalescing, 4096-byte alignment, exhaustion without overwriting live
allocations, and concurrent allocation payloads. A host font-loading benchmark
fell from approximately 71–88 ms to 11–14 ms; real-guest checks cover cold and
warm Bold previews separately.

The native runtime polls the clock once per second. Small application icons are
now drawn in Explorer-hosted caption bars through the existing icon renderer.
The original Notepad artwork and its license are under
`crates/desktop/src/applications/notepad/resources/icon*`; the ICO has six sizes.

## Validation

Run from the repository root:

```sh
cargo test -q -p nt61-desktop --features resource-gen --lib
python3 -m unittest scripts/tests/test_notepad_keyboards.py scripts/tests/test_virtio_keyboard.py
cargo check -q -p nt61-desktop --bins --target x86_64-unknown-none
cargo check -q -p nt61-desktop --bins --target aarch64-unknown-none
cargo check -q -p nt61-desktop --bins --target riscv64gc-unknown-none-elf
cargo check -q -p nt61-desktop --bins --target loongarch64-unknown-none
make build ARCH=x86_64 FORMAT=ntfs NT61_LOG_LEVEL=debug
python3 scripts/test-notepad-responsive.py --cpus 1 --output reports/notepad/response-new-1
python3 scripts/test-notepad-responsive.py --cpus 4 --output reports/notepad/response-new-4
python3 scripts/test-desktop-boot.py x86_64 --format ntfs --gpu virtio --document-applications --timeout 300 --output reports/notepad/documents-new
```

Output directories must be new. VM tests use a disposable disk copy and QEMU
snapshot; they do not save guest changes back to the built image. The targeted
response test compares exact expected pixels rather than accepting an unchanged
screen. Each interaction has a three-second default deadline. Timings include
QMP transport, input pacing and framebuffer sampling, rather than representing
an in-guest profiler measurement. Boot time is recorded separately.

The tests cover launch and typing; Ctrl+O and VFS reopen; repeated Font previews,
cancel and size application; cold/warm Bold preview; Page Setup open/cancel;
Explorer directly opening a saved file and editing it. Host tests cover font object reuse, failed font
loads, cache invalidation, Unicode selection navigation and wrapped-line caret
position. The keyboard harness compiles the production PS/2, USB and VirtIO
translators and checks modifier/navigation sequences.

During this repair, the desktop library suite passed 219 tests with one manual
benchmark ignored. The four-core UEFI desktop/document suite passed all 18
checks, including Notepad's VFS round trip, dirty-close handling, Paint,
DiskPart and BCDEdit. Evidence is in `reports/notepad/desktop-tests-final.log`,
`keyboard-tests-final.log`, and `vm-final/x86_64/result.json`. The final VM run
used the Talc-backed image and passed all 18 document checks.

With Talc in the rebuilt image, the one-core and four-core response runs each
passed all 20 checks: `reports/notepad/responsive-binned-1/result.json` and
`reports/notepad/responsive-binned-4/result.json`. Launch took 0.177–0.182 s;
Ctrl+O, Font and Page Setup opened in 0.174–0.180 s; loading the saved file took
0.256–0.260 s; opening it from Explorer took 0.270 s. First Bold preview took
1.191–1.215 s and the cached repeat took 0.129–0.130 s. These are QEMU host
wall-clock observations including harness overhead, with a three-second limit
per check. The earlier `responsive-4-final` failure records the cold-font
problem before Talc; its failed result is retained for comparison.

The rebuilt disk is `build/x86_64/ntfs/images/disk.img`. Boot this image to test
the repair; an earlier image does not include the new Rust code. Interactive
VM checks exercise Explorer's Ring 3 application sessions. The independent
native entry points compile on all four architectures and use the shared fix,
but have not had the same independent-process interaction coverage.

## Remaining Windows 7 differences

This is not a claim of complete Windows 7 or syscall compatibility. Fonts are
licensed DejaVu substitutes; the picker/settings are rendered by local Rust UI
code rather than Win32 common dialogs. Printing has no platform backend and
reports that no printer is available. Settings persistence, command-line
`/a`, `/w`, `/p`, `/pt`, `.LOG` auto-timestamps, caret blinking, and mouse-wheel
ABI support remain incomplete. Tab-focus behavior in settings/search is also
simplified. These limitations are separate from the repeat-parse regression.
