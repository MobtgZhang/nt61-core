# Native service regression fixtures

`services.c` runs the same selected assertions through real native syscalls on
x86_64, aarch64, riscv64 and loongarch64. The small assembly files only adapt
the initial stack and syscall register/stack conventions.

Build the requested architecture first, then run from the repository root:

```sh
make build ARCH=aarch64 FORMAT=ntfs
python3 scripts/test-native-sync.py --fixture native-services --arch aarch64 --cpus 1 --output build/native-services-aarch64
```

The runner copies staging into a disposable image and replaces its LogonUI PE.
Its compiler must support the requested architecture; RISC-V uses the project's
rv64gc baseline rather than the distribution compiler's default extensions.
Results record source, trampoline, executable and staged-kernel SHA256 values.
Guest assertion failures, user faults and kernel panics fail the run.

`--fixture native-thread` also imports the six dynamic TLS and last-error
functions directly from the staged native `System32/kernel32.dll`. It checks
the slot limit, zero initialization, index reuse, pointer-width values and
last-error semantics. Its report includes the DLL's SHA-256 as well as the
kernel's. The host `native_sync` tests exercise cross-thread value isolation
and thread removal in the same slot implementation. Neither check exercises
the PE static TLS directory or DLL attach and detach callbacks.
On RISC-V, the Ring 3 fixture also checks that the initial `tp` is zero and
that a user `tp` survives a syscall that accesses kernel per-CPU state.

On x86-64, `scripts/win7_tls.py` compares the fixture's 12 `[NATIVE-TLS]`
observations with original Windows 7 SP1 `KernelBase.dll` and `ntdll.dll`
code in Unicorn. The reference uses a synthetic TEB and preallocated
expansion slots, so this comparison covers get/set and last-error behavior,
not Windows heap allocation or slot allocation and release.

The installed LogonUI caller has a Users token. Registry assertions therefore
check the current volatile backend's `SOFTWARE` key information, mutation access
denials, and rejected input. Successful create/rename/timestamp/value mutations
are covered by `cargo test -p ntoskrnl --test native_registry`, which runs the
production implementation and access checker with a LocalSystem test token.
The separate experimental `native-registry/x86_64.S` fixture requires a
privileged caller; the default LogonUI runner reaches `STATUS_ACCESS_DENIED`
at its first create. No privilege bypass is provided by these fixtures.

Window cases create a 600-unit counted UTF-16 title, replace it, check bounded
retrieval and its output canary, clear it, and destroy the window. ARM64 also
checks GPR and SIMD/FP preservation across SVC. The 15-argument creation call
exercises arguments captured from the user stack on each architecture.

Session object cases open WinSta0 and Default through captured native object
attributes. They check UTF-16 name sizes, short-output canaries, bad pointers,
desktop switch access, reserved arguments, process station assignment, refusal
to close the assigned station, and stale handles after close. These exercise
the installed single-session backend through the actual syscall dispatcher.

These are backend regression checks. They do not establish canonical registry
namespace support, writable user hives, complete GUI semantics, Windows
differential equivalence, or compatibility of the complete service catalog.

The instruction-cache cases allocate a private RW page, change it to RX and
flush the cache before executing it. They switch the page back to RW before
each rewrite, repeat across 32 generations, and release it after the last call.
The fixture's PE has no writable/executable section. Separate memory capture
cases verify that bad BaseAddress and RegionSize pointers return access
violations without faulting the kernel or changing other outputs.
AMD64 native CI runs these checks independently with `--fixture native-services
--vm-only`. The final report requires the audited kernel, native fixture PE,
four vCPUs and the corresponding Ring 3 serial markers.

Pen cases query actual legacy and extended objects, check exact output lengths
and canaries, and retain selections across SaveDC until DC deletion. Pattern/DIB
brushes, wide/styled drawing and full GetObject class coverage remain incomplete.
