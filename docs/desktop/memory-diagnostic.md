# Boot memory diagnostic

The operating-system selection page's **Windows Memory Diagnostic** entry runs
destructive tests on RAM exclusively reserved with UEFI AllocatePages. It starts
immediately with Standard, Default cache and two passes. The UEFI image
watchdog is disabled before testing so long sweeps and indefinite runs are not
reset by firmware after five minutes. A watchdog-disable hardware error is
shown before reserving or modifying test memory.

F1 opens options. Tab selects test mix, cache or pass count; arrows change a
selection; digits and Backspace edit the pass count. F10 applies and restarts the
suite. Esc discards option edits and resumes; Esc while testing cancels and
returns to Boot Manager. Pass count 0 repeats until cancelled; 1–99 are finite.

## Test coverage and ownership

- Basic: MATS+, INVC, SCHCKR.
- Standard: Basic plus LRAND, Stride6, CHCKR3, WMATS+, WINVC.
- Extended: Standard plus uncached MATS+, Stride38, WSCHCKR, WStride6,
  CHCKR4, WCHCKR3, ERAND, uncached Stride6 and CHCKR8.

Patterns are written across all reserved regions before verification. Ascending
and descending read/invert/write sweeps detect stuck bits and address aliases,
including aliases across allocation boundaries. Errors accumulate; testing
continues and retains the first failing physical address, expected and actual
values. Reported tested bytes count unique memory per completed pass, rather
than adding all pattern traffic together.

Firmware, loaded images and reserved descriptors are excluded. The controller
also leaves 16 MiB of free RAM for firmware input, graphics and allocation.
The report records available, tested and excluded bytes. This does **not** claim
that firmware-owned or boot-manager-owned RAM was tested. A zero-byte test
cannot produce a passing result.

On x86-64, Cache Off really changes CR0.CD/NW and flushes caches with WBINVD.
Original CR0 and interrupt state are restored before firmware calls, graphics,
input, options, cancellation and releasing memory. Other supported architectures
reject Off and Extended/Default until an architecture-specific cache controller
exists. Their cached sweeps still operate on real reserved memory.

## Result delivery

A completed finite suite saves a versioned, checksummed 88-byte result in the
nonvolatile `NT61MemoryDiagnostic` UEFI variable and cold-reboots. Save failure
is displayed instead of claiming that results will be delivered. Cancellation
is stored as cancellation, never success.

Winload validates the record, copies it into runtime-owned memory, and fills the
BootInfo memory-test fields. The kernel validates it again after mounting the
system volume and writes:

- `C:\Windows\MemoryDiagnosticResults.txt`: retained readable report.
- `C:\Windows\MemoryDiagnosticResults.bin`: pending desktop notification.
- `C:\Windows\MemoryDiagnosticResults.ack`: acknowledgement of the published run.

Completed results also enter the repository's System event backend under
`Microsoft-Windows-MemoryDiagnostics-Results`: 1201/Information for success,
1202/Error for failure. After logon, Explorer opens a result window and adds a
notification-area icon. The pending binary is consumed; the text report remains.
Closing the result window removes its notification icon.
Publication and acknowledgement explicitly flush the system-volume mirror to
its backing disk. Consuming the desktop notification also flushes the deletion.
On media whose storage backend cannot flush, NVRAM remains available for retry.

## Compatibility boundaries

This is an independent implementation of the Windows 7 diagnostic workflow and
test families. It has not been differentially validated against Microsoft's
proprietary SP1 `memtest.exe` algorithms or cache defaults. WMATS+/WINVC currently
share the walking-bit sweep engine. The UI uses the repository's terminal font.
The desktop result window is not a pixel-identical Windows 7 tray balloon, and
the System event backend does not provide SP1-compatible persistent `.evtx`
serialization. These remain parity gaps, rather than verified SP1 equivalence.

Winload retains the firmware variable until a subsequent boot can read an exact
on-disk acknowledgement. The kernel writes that acknowledgement only after
both the report and notification payload are saved. A persistent sequence number
distinguishes identical results from different diagnostic runs; a stale
acknowledgement cannot suppress a new result. A loader/kernel failure before
publication therefore leaves the result available for retry. If firmware cannot
save the sequence, testing still runs, but acknowledgement suppression is disabled.

## Reproducing verification

Host tests compile the production menu, destructive sweep engine, shared result
codec and framebuffer renderer. They cover healthy memory, stuck bits, aliases,
continued testing after faults, cancellation, cache restoration, checksums,
rejection of zero-byte success and suite membership. Publication tests compile
the production kernel publisher and verify report/notification write failures,
flush failures, acknowledgement ordering, corrupt handoffs and event IDs.

```sh
python3 -m unittest scripts/tests/test_boot_menu.py scripts/tests/test_memory_diagnostic_results.py
cargo test -p nt61-desktop --lib --target x86_64-unknown-linux-gnu boot_memory_result
```

Build an isolated image (the normal image can be in use by another VM):

```sh
target/debug/build-tool --build all --arch x86_64 \
  --build-dir build/memory-diagnostic --format-flag ntfs --size-mb 512
```

The QEMU runner copies the disk and snapshots firmware state. Each output
directory must be new. The complete and fault scenarios scan real guest RAM,
wait for automatic reboot, boot the OS, log on and check report publication,
System event creation and the rendered desktop result. A second reset verifies
durable acknowledgement and prevents repeated notifications. The default
integration guest has 2 GiB RAM; cancel/options can run with 256 MiB.

```sh
python3 scripts/test-memory-diagnostic.py --scenario cancel --memory-mib 256 \
  --images-dir build/memory-diagnostic/images --output /tmp/memdiag-cancel
python3 scripts/test-memory-diagnostic.py --scenario options --memory-mib 256 \
  --images-dir build/memory-diagnostic/images --output /tmp/memdiag-options
python3 scripts/test-memory-diagnostic.py --scenario complete --test-timeout 1800 \
  --images-dir build/memory-diagnostic/images --output /tmp/memdiag-complete
python3 scripts/test-memory-diagnostic.py --scenario fault --test-timeout 1800 \
  --images-dir build/memory-diagnostic/images --output /tmp/memdiag-fault
```

The options scenario inspects x86 CR0 to prove Cache Off is effective and checks
restoration of the cache/interrupt flags while options are open. Fault injection
only writes a page explicitly reserved by the diagnostic, and stops before that
memory can be released. It requires detected errors, continued scanning, failed
result persistence and the failed desktop notification. TCG timings vary;
`--test-timeout` changes the harness deadline, not the tested memory or algorithm.

On an x86-64 host with KVM, append `--accel kvm` to either full-scan command.
This keeps the tested RAM and diagnostic unchanged while using hardware
virtualization. If `/tmp` is constrained, set `TMPDIR` to a writable disk-backed
directory for the disposable guest disk and fault-injection RAM backing.

## Verified build (2026-11-17)

The isolated image is `build/memory-diagnostic/images/disk.img`; its SHA-256 and
machine-readable outcomes are recorded in
`build/memory-diagnostic/verification/results.json`.

- Cancel and options passed on the final image under QEMU TCG with 256 MiB.
  The options check reads CR0 and verifies cache/interrupt restoration.
- Complete and fault passed under QEMU KVM with 2 GiB. Each scanned
  2,068,307,968 bytes using Basic / Cache On / one pass. This is the end-to-end
  integration configuration; Standard and Extended families are additionally
  covered by the production-engine host tests, not by a full VM sweep here.
- The healthy run found zero errors; fault injection found 5,632 errors and
  continued through all Basic tests. Both saved their results, rebooted,
  published the appropriate System event and report, displayed the desktop
  notification, then survived a second abrupt reset without repeated notices.
- The five-minute watchdog regression was reproduced before the fix. With the
  fix, both TCG diagnostics remained running beyond seven minutes. Those TCG
  runs were then stopped; their full-sweep results are not claimed as passed.
- Production-engine/codec/renderer and kernel-publication host tests passed,
  as did both desktop notification tests. ARM64, RISC-V and LoongArch boot
  compilation checks passed; they are compilation evidence, not runtime proof.

The `verification/complete` and `verification/fault` directories contain serial
logs and PNG captures of the running test, 100% completion, desktop result and
second desktop. `verification/watchdog-regression` keeps the premature-reset
logs and post-fix observations.
