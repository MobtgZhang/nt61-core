# WordPad: Windows 7 accessory baseline

The target is the built-in Windows 7 WordPad, with Home and View tabs, not the professional Microsoft Word feature set. The Rust implementation and original icons live together in `crates/desktop/src/applications/wordpad/`.

## Reference and architecture

Reviewed `Semagsoft/Document.Editor` at `1b966352e0fe8529ce34e6a0866afdb8d41bdeee`: `MainWindow.xaml` ribbon groups, the document editor control, and DOCX conversion/read paths. This WPF application provides useful UI/format reference but includes professional tabs beyond WordPad and does not supply binary DOC import. Its code and artwork were not copied. The implementation remains compatible with the project's no_std runtime.

Local services handle the common work: `Document` provides selection, undo and encoding, `FileSystem` and `file_dialog` provide mounted-file access, `FontLibrary`/`nt61-fonts`/fontdue handle cached font parsing and glyphs, and the existing compositor and application runtime handle windows and input. DOCX uses the existing locally available miniz_oxide, crc32fast and roxmltree crates rather than a new DEFLATE or XML implementation.

## Implemented scope

- Home ribbon: clipboard, family/size menus, bold/italic/underline/strike, text color/highlight, bullets, indentation and paragraph alignment, date/time, find/replace/select all. View: zoom, ruler, status bar and wrapping. The status zoom track and vertical scroll thumb accept pointer dragging.
- DOCX ZIP stored/DEFLATE import, paragraph/run styling, Unicode, text color, background highlight and bullets. Save emits a DOCX package with numbering relationships. An independent python-docx reader verifies the generated package.
- RTF Unicode and CP1252 import, escaped text, font/style/color tables and paragraph formatting; RTF export preserves supported styles.
- Word 97–2003 binary DOC CFB/piece-table text import. Save as RTF or DOCX is offered for this import path.
- Application-owned color icon in six sizes (16, 24, 32, 48, 64, 256); PE group/icon resources use all six entries. Original toolbar atlas at 16/32 pixels supplies the ribbon buttons.
- Opening/replacing a document clears layout and scroll caches even when its revision equals the previous document's revision. Popup choices retain the text selection underneath them.

## Module layout

`mod.rs` owns state and document painting; `commands.rs` maps formatting and keyboard operations; `ribbon.rs` uses one control list for rendering and hit testing; `pointer.rs` implements selection, scrolling and zoom dragging; `layout.rs` measures and caches rich text. `formats/` separates ZIP packaging, DOCX, RTF and legacy DOC parsing. `resources/` owns SVG sources, raster atlases, ICO and licenses.

All application resources have moved out of `assets/applications`. Each catalog application has its own `src/applications/<application>/resources/` directory. Shared fonts and toolbar drawing code live under `shared/`; upstream sources and license records remain in `shared/resources/`. Rebuild generated artwork with `scripts/generate-application-icons.py` and `scripts/generate-application-toolbars.py`.

## Validation

```sh
cargo test -q -p nt61-desktop --lib --target x86_64-unknown-linux-gnu
cargo test -q -p nt61-tools --lib --target x86_64-unknown-linux-gnu fs::applications
cargo check -q -p nt61-desktop --bins --target x86_64-unknown-none
cargo check -q -p nt61-desktop --bins --target aarch64-unknown-none
cargo check -q -p nt61-desktop --bins --target riscv64gc-unknown-none-elf
cargo check -q -p nt61-desktop --bins --target loongarch64-unknown-none
make build ARCH=x86_64 FORMAT=ntfs NT61_LOG_LEVEL=debug
python3 scripts/test-wordpad-responsive.py --cpus 1 --deadline 4 --output reports/wordpad/validated-1
python3 scripts/test-wordpad-responsive.py --cpus 4 --deadline 4 --output reports/wordpad/validated-4
```

The bounded QEMU test boots real x64 UEFI/Ring 3 Explorer sessions, compares the production renderer's expected pixels, checks popup cancellation in the popup region, clears the editor before reopening saved DOCX/RTF, and opens the saved file via Explorer's file association. Test output directories must be new. Native entry points compile across four architectures; the interactive checks exercise Explorer-hosted sessions, not independent native processes on every architecture.

The rebuilt image passed 22 WordPad checks each with one and four CPUs. Notepad passed 20 checks with four CPUs after the module moves. The desktop suite passed 232 tests with one ignored; packaging passed four tests and all four architecture checks succeeded. Evidence and screenshots are indexed by `reports/wordpad/README.md`.

## Current limits

DOC import is text-only and cannot write binary DOC. Complex table text is flattened; pictures and OLE objects are omitted with a warning. The save flow warns on lossy imports instead of silently replacing the source. Fonts use licensed DejaVu substitutes (two families/eight faces). Printing has no system backend. Embedded images, full page setup/print preview, settings persistence, ruler indent dragging, mouse wheel input and complete Win32 common-dialog behavior remain incomplete. Small windows clip ribbon groups. The parser is bounded to 16 MiB input, 1 MiB per ZIP part and 128 KiB document text, with bounded undo storage. This is neither full WordPad fidelity nor a claim that all NT/GUI syscalls are semantically complete.
