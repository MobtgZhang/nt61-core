# Common dialogs and controls

The native desktop shares dialog state and input handling between Notepad,
WordPad and Paint. The implementation is in
`crates/desktop/src/applications/common_dialogs/` and
`crates/desktop/src/applications/file_dialog.rs`.

This is a partial Windows 7 behavior implementation. Interpreted x86/x64 guest
DLL calls use a copied, pointer-free kernel broker to display the shared desktop
dialogs. Dialogs use the desktop Aero glass, shadow and caption controls; the
file picker and printer use the existing Windows 7 icon resources.

## Native desktop behavior

- Open/Save use the mounted VFS, navigation history, parent navigation, refresh,
  folder creation, filename sorting and stable selection. File filters and
  Notepad encoding use shared popups. Quoted paths, default extensions,
  case-insensitive `*`, `?`, semicolon patterns and extensionless `*.*` matches
  are supported. Save checks overwrite against the exact resolved path; choosing
  a filename does not itself write the file. The calling application owns the
  actual file write. WordPad offers RTF, DOCX and text output.
- Font changes are drafts until OK. Installed DejaVu Sans and DejaVu Sans Mono
  families have four styles and a rasterized sample. Sizes from 1 to 144 points
  are validated; WordPad also applies underline and strikeout.
- Color uses 48 basic colors, 16 session custom colors, RGB/HSL editing and
  captured dragging in the hue/saturation and luminosity selectors. Escape
  preserves the document color. Added custom colors survive cancellation.
- Page Setup edits A4/Letter, portrait/landscape, millimeter margins and
  header/footer. Validation rejects negative, nonfinite or out-of-paper margins.
  Settings are applied only on OK.
- Print exposes range, selection, copies and collate settings. The virtual
  NT61 PostScript Document Writer creates session jobs as
  `C:\Users\Administrator\Documents\Print-00000001.ps` and subsequent unique
  numbers. Jobs are limited to 1 MiB and acknowledged after the file is created
  in the system-volume RAM mirror. The current storage path does not flush that
  mirror to the backing disk; jobs do not survive a reboot.
  Native document and bitmap printing share this backend. This is a file printer;
  physical USB/network printers and Windows printer drivers are not supported.
- Dialogs consume owner input and defer owner close requests. Dropdown Escape
  dismisses the dropdown first. Content scrolls inside small windows, and Tab
  reveals the focused field while keeping OK/Cancel visible.

`widgets/popup_menu.rs` and `widgets/combo_box.rs` implement option lists and
single-level command popups: disabled items, separators, keyboard navigation,
page navigation, wheel scrolling, viewport placement and explicit acceptance
versus cancellation. These are native widgets, not Win32 HMENU objects.

`controls/list_view.rs`, `tree_view.rs` and `toolbar.rs` own live control models
with stable item IDs and typed notifications. List views support columns,
sorting, selection/range selection and checkboxes; tree views support hierarchy,
expansion, navigation and subtree deletion; toolbars support normal, check,
radio, dropdown and separator buttons. `ControlWindow` routes input and drawing
to these controls. The file picker uses the list-view model.

## Guest DLL boundary

`crates/tools/src/fs/win32_dlls.rs` generates NT61-owned PE32/PE32+ runtime thunks
for `comdlg32.dll` and `comctl32.dll`. COMDLG32 exports A/W variants of all six
requested APIs, `CommDlgExtendedError` and `GetFileTitle`. Ordinals are NT61
assignments, not an audited Windows ordinal contract.

`crates/arch/src/arch/common/btl/win32/{gui,dialogs,user,printing}.rs` checks
pointer widths, A/W structures and writable buffers, including packed x86
PRINTDLG and legacy OPENFILENAME sizes. Modal success copies accepted values
back; cancellation returns FALSE with zero extended error. Malformed inputs and
unavailable desktop transport report an error. Hooks, custom templates and
multiselect file buffers are not fully implemented. ANSI conversion remains
limited by the runtime's ASCII support.

`dialog_broker.rs` queues owned requests without retaining guest pointers or
holding a queue lock during a yield. Explorer polls requests and completes them
through the private desktop service. CMD executes commands on a system worker,
so a guest waiting for a modal does not block desktop input or composition.
The command bridge requires initialized thread quanta and a Running desktop
thread. Its worker retires an aligned kernel stack only after switching away;
freeing that stack during exit both used the wrong pool free API and reclaimed
the executing stack. `scripts/test-command-prompt.py` verifies actual desktop
command responses rather than echoed input.
On x86_64 the dispatcher changes CR3 and RSP in one assembly trampoline, after
saving the outgoing stack. Switching CR3 in Rust first faults when the old
stack belongs to a process whose mapping is absent from the incoming root.

Modal ownership is keyed by guest client and HWND: owner input, activation and
close requests are redirected to its modal.

Common-control classes are available after InitCommonControlsEx. The USER
boundary supplies HWND creation/destruction, registered WndProc callbacks,
SendMessage A/W and a bounded message queue. List/tree/toolbar/combo messages
marshal item text and state to desktop control models; returned notifications
copy NMHDR and supported nested payloads back into guest memory. Notifications
are currently delivered via GetMessage/DispatchMessage rather than the full
synchronous Windows notification contract. The supported message subset is
bounded; toolbar bulk insertion currently accepts one button per call.

PrintDlg RETURNDEFAULT can allocate movable DEVMODE/DEVNAMES and a virtual DC.
StartDoc/StartPage/TextOut/basic drawing/EndPage/EndDoc produce a bounded
PostScript job through the same backend. Invalid pre-existing output allocations
are rejected before DEVMODE is changed. AbortDoc discards the in-memory job.
Courier-based PostScript output does not provide full CJK font embedding.

COMCTL32 image lists currently retain handle/dimension/count metadata; they do
not render image-list pixels. Native popup/dropdown widgets are implemented, but
guest HMENU/TrackPopupMenu/submenus remain unsupported. Windows ordinal parity,
all Win32 flags and native architecture DLL runtime execution are not established.
These limits prevent a claim of complete Windows 7 compatibility.

## Validation

Run from the repository root:

```sh
cargo test -p nt61-desktop --lib
cargo test -p nt61-tools --test win32_dll_tests
python3 scripts/tests/test_btl.py
python3 scripts/tests/test_guest_dialog_fixture.py
cargo check -p nt61-desktop --lib --target x86_64-unknown-none
make build ARCH=x86_64 FORMAT=ntfs NT61_LOG_LEVEL=debug
python3 scripts/test-common-dialogs.py --cpus 1 --output reports/common-dialogs/vm-new
```

The VM test uses a disposable disk and exact dialog pixels from the production
renderer. Host tests cover accepted/cancelled dialogs, invalid buffers and
structures in both guest ABIs, list/tree/toolbar state transitions, popup input,
modal isolation, capture, clipping and small-window scrolling. The additional
portable fixture test executes PE32/PE32+ machine code against the built
production DLLs and a copied desktop adapter, checks six modal cancellations,
HWND item counts, print state, reopened spool bytes and process exit status.
Actual desktop transport requires the separate VM test:

```sh
python3 scripts/test-guest-dialogs.py --cpus 4 --output reports/common-dialogs/guest-new
python3 scripts/test-command-prompt.py --cpus 4 --output reports/command-prompt/new
```

The guest VM test also captures the live system-volume RAM mirror using QMP,
extracts the completed PostScript job and interprets it with Ghostscript.
`print-validation.json` explicitly records that this backing store is not
durable after reboot. Both guest ABIs independently reopen their spool files.

Verified on 2026-11-16:

- Desktop library: 289 passed, 1 ignored; generated-DLL tests: 14 passed;
  portable interpreter suite: 176 passed; PE32/PE32+ fixture checks: 33 passed.
- Desktop library checks passed for x86_64, AArch64, RISC-V and LoongArch
  freestanding targets. The x86_64 NTFS system image rebuilt successfully.
- Single-CPU x86_64 QEMU: all 15 common-dialog interaction checks passed.
  The evidence is in `reports/common-dialogs/native-final-20261116/result.json` and its
  PPM captures. Checks include opening/cancelling shared dialogs, popup Escape
  ordering and reopening Paint's color dialog.
- The four-CPU desktop/document regression passed all 18 interaction checks,
  including VFS text
  save/reopen, cancelling without document loss, saved-byte verification from
  CMD, and BMP save/reopen. The individual checks are recorded in
  `reports/common-dialogs/documents-20261116-1/x86_64/document-checks.json`.
- Four-CPU CMD regression: all four command-response checks passed (`ver`,
  environment expansion, VFS directory listing and an unknown command), in
  `reports/command-prompt/final-root-20261116/x86_64/result.json`.
- Four-CPU guest DLL/desktop regression: all 14 PE32/PE32+ modal, control,
  spool-reopen and process-exit checks passed. Ghostscript accepted the complete
  job extracted from the live NTFS mirror after restoring resident FILE-record
  sector tails. Evidence:
  `reports/common-dialogs/guest-session-fixed-20261116/x86_64/result.json` and
  `print-validation.json`. Both ABI jobs have identical payload bytes; each
  independently reopened its uniquely named file. This validates session
  printing, not disk durability or physical printer support.

The VM pixel comparisons use the same renderer as the desktop. They establish
input routing and rendered state consistency, not visual parity with an
independent Windows 7 installation. Cross-target compilation also does not
establish guest DLL or device support on those architectures.

For visual inspection, `application-preview` accepts scenarios `common-color`,
`common-font`, `common-print`, `common-page`, `common-page-popup`,
`common-page-footer`, `open-types` and `save-encoding`, followed by optional
width/height. For example:

```sh
cargo run -p nt61-desktop --features resource-gen --bin application-preview -- 17 '' /tmp/page.ppm common-page-popup 640 460
```
