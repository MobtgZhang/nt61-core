# 脚本目录

这里只保留当前构建、资源生成、回归测试和原版 Windows 7 SP1 核对仍有用途的工具。
新增一次性实验放在 `scripts/local/` 或 `build/`；日志、截图、磁盘和生成报告放在
`build/` 或本地 `reports/`，不要和维护中的脚本混放。

## 构建与运行

- `download.sh`、`firmware/`：四架构固件下载、校验和固件输入，供 Makefile 使用。
- `ensure-qemu-bridge.sh`、`setup-qemu-bridge.sh`：当前 Makefile 的桥接网络入口。
- `test-arches-fs.sh`：Makefile 中的架构／文件系统启动检查。
- `test-boot-matrix.py`：当前架构／容器矩阵；支持恢复和 `--compact` 无损截图压缩。
- `test-window-snap.py --aero --resize`：原版实测对应的窗口放置、输入门禁、缩放及软件玻璃回归；使用已有镜像，不能替代完整 Aero／DWM 验收。命令、日志及限制见 [`docs/desktop/test-matrix.md`](../docs/desktop/test-matrix.md)。
- `test-desktop-boot.py`：其他桌面测试复用的 QEMU／QMP 启动和截图基础设施。
- `test-winsock-http.py --staging-root <暂存目录> --output <新输出目录>`：使用 Zig 构建双位宽 PE 探针，在自编译 NTFS 镜像内经 VirtIO 网卡连接本机 HTTP 服务。要求两个探针各自读到响应标记并正常退出，同时保留串口、抓包和服务端记录；不代表 Firefox、TLS 或公网连接通过。

从仓库根目录查看可用入口：

```sh
make help
python3 scripts/test-boot-matrix.py --help
python3 scripts/test-desktop-boot.py --help
```

## 资源生成

- `generate-application-icons.py`：所有应用图标的统一入口，支持 `--app notepad`
  和 `--app wordpad`；已替代重复的两个单应用脚本。
- `generate-application-toolbars.py`：附件应用的工具栏资源。
- `generate-boot-labels.py`：启动动画标签掩码。
- `generate-shell-theme.py`：从本地 SP1 参考资源生成 Shell 主题及来源记录。
- `generate-wordpad-fixtures.py`：重建 WordPad 的独立 DOCX 测试夹具。

这些工具会写入生成资源；清理目录时不会执行它们重建资源。

## 测试与夹具

- `test-*.py`：各功能的客户机回归入口；按相应 `docs/desktop/` 文档运行。
- `tests/`：宿主机回归测试和编译测试用的 Rust 源码；被 Python 测试按路径加载。
- `fixtures/`：客户机程序、原版行为采集器和 SP1 服务采集输入。
- `import-win7-services.py`、`test-win7-service-baseline.py`：服务参考数据导入与校验。

例如，以下检查不启动虚拟机：

```sh
python3 -B -m unittest discover -s scripts/tests -p test_boot_matrix.py
python3 -B -m unittest discover -s scripts/tests -p test_shell_theme.py
```

完整测试包含 Rust 编译、虚拟机和额外 Python 依赖，按需选择入口；
不能把单个宿主机检查通过当成整机验收。

跨架构 Win32 回归可以用同一组命令运行，将 `ARCH` 和 `--arch` 都设为
`x86_64`、`aarch64`、`loongarch64` 或 `riscv64`：

```sh
make build-ntfs ARCH=x86_64 SYSTEM_SIZE_MB=1024
python3 scripts/test-guest-programs.py --arch x86_64 --win32-runtime \
  --check-ui-language --output build/guest-win32-regression
```

测试通过桌面 CMD 启动独立的 x86/x64 PE，先验证解释执行 `BSWAP`、非 `LOCK` 的
`CMPXCHG` 和 `XADD`，再经生产 Win32 DLL 读取 NTFS 文件、写控制台并验证退出码 37。
`--check-ui-language` 另外验证运行时固定的 `en-US` LANGID。
这验证共享解释器路径，不代表生产 JIT 或未修改的 Windows 应用已通过。

`test-guest-programs.py --check-file-mapping --output <新输出目录>` 同时要求
双位宽进程在客户机中确认映射写回与 `FlushFileBuffers` 成功，并在 QEMU 退出后
从保留的可写 GPT/NTFS 磁盘读取两个文件、逐字节比对。`result.json` 的
`disk_readback` 给出盘面证据；这不是重启或断电恢复测试。x86_64 主机可用
`--accel kvm` 缩短启动时间。

## SP1 原版对照与验收

- `compare-win7-boot.py`、`disassemble-win7-boot.py`：ISO 提取、PE 表面和静态指令证据。
- `audit-win7-syscalls.py`、`audit-syscall-coverage.py`：原版 syscall 身份和分发表覆盖。
- `audit-advapi32.py`、`audit-advapi-runtime.py`：原版 ADVAPI 与当前运行时产物核对。
- `audit-nt61-compatibility.py`：目标程序导入及实现候选清单。
- `audit-sp1-desktop-contract.py`：已交付 DLL 的原盘名称／序号／导入边界及两位数 PE 头核对；缺失选定导出时退出 1。
- `audit-sp1-foundation.py`：校验固定 ISO/WIM，生成原版元数据与 `pe-headers.json`；不会安装微软二进制。
- `audit-sp1-*.py`：基础文件、运行时、CAT、INF 包、计划状态与有限整机证据。
- `compare-advapi-text.py`、`compare-rtl-*.py`、`compare-sp1-crt.py`：有限原版差分验证。
- `compare-sp1-relocations.py`：用 WIM 索引 4 的 `System32` 和 `SysWOW64` 原版 NTDLL 对照客体 PE 的 `HIGH`、`LOW`、`HIGHADJ` 运算。
- `probe-windows-app.py`、`verify-*.rs`：PE、加载、内容哈希及签名验证探针。

这些工具仍被测试、审计链或当前计划使用，保留原路径以免破坏依赖。
它们需要本地原版 ISO／WIM、构建产物及各自说明中的依赖；不是普通构建的前置步骤。
原版二进制只留在忽略的 `build/` 中。报告和参考数据的保留规则见
[`reports/README.md`](../reports/README.md)。

构建待对照的镜像后，可复现原版启动链差异和项目原生产物检查：

```sh
audit=build/win7-sp1-alignment
python3 scripts/compare-win7-boot.py "$WIN7_SP1_ISO" --output "$audit" --result comparison.json
python3 scripts/disassemble-win7-boot.py --comparison "$audit/comparison.json" --output "$audit/disassembly.json"
rustc --edition=2021 scripts/verify-native-images.rs -o "$audit/verify-native-images"
"$audit/verify-native-images" . "$audit/original/4/Windows/System32"
python3 scripts/compare-rtl-bitmap.py \
  --reference "$audit/original/4/Windows/System32/ntoskrnl.exe" \
  --output "$audit/rtl-bitmap-differential.json"
python3 scripts/compare-rtl-crc32.py \
  --reference "$audit/original/4/Windows/System32/ntoskrnl.exe" \
  --output "$audit/rtl-crc32/differential.json"
python3 scripts/compare-rtl-strings.py \
  --reference "$audit/original/4/Windows/System32/ntoskrnl.exe" \
  --output "$audit/rtl-integer-formats/differential.json"
python3 scripts/compare-rtl-epoch.py \
  --reference "$audit/original/4/Windows/System32/ntoskrnl.exe" \
  --output "$audit/rtl-epoch/differential.json"
```

`WIN7_SP1_ISO` 指向本地 Windows 7 SP1 AMD64 安装镜像。对照报告的名称和序号匹配不等于 ABI 兼容；
产物检查验证 NTFS 镜像暂存树中各架构的 `winload.efi`、内核、HAL 和驱动 PE 的映射和重定位，
并在 x86‑64 Linux 宿主按 Microsoft x64 ABI 调用重定位后的项目 RTL 导出。
`cargo test -p nt61-tools --test pe_factory_tests --test win32_dll_tests` 额外检查原生 PE 链接器的
稀疏导出序号、转发、PE32/PE32+ IAT 宽度，以及未解析导入时保持映像不变。
原版内核与 HAL 双向导入。启动集回归用四种机器类型验证两边的 IAT 都指向最终加载地址，并验证后处理模块的重定位损坏时，整组映像均未修改。
位图差分包含 `RtlFindClearRuns` 的两种选段模式，比较返回数量、并列次序及输出缓冲区未写入的字节。
整数差分包含基数、符号、回绕、输出宽度及描述符写入顺序。`RtlCharToInteger` 遇到首字节 NUL 时，项目在终止符停止，报告单列原版探读后续字节的反例。
时间差分检查 1970 和 1980 纪元、ULONG 上界、亚秒截断，以及转换失败时保持输出缓冲区原值。
`test-guest-programs.py --win32-runtime --check-ui-language --check-rtl-epoch` 验证 x86 和 AMD64 客体的原子逻辑、
SSE2 字与字节重排、NTFS 文件大小与定位、通过生产 `ntdll.dll` 调用的整数及纪元转换，以及无静态 TLS 的 DLL 在动态加载和卸载时执行 `DllMain`。
宿主的 `test_runtime_dlls.py` 还验证两种客体 ABI 的 DLL 依赖顺序、引用计数和初始化失败回滚。
追加 `--check-pe-relocations` 时，两个客体 DLL 的首选基址与 EXE 冲突，`DllMain` 先检查三种拆分字重定位的结果，再报告加载成功。
追加 `--check-gdi-metrics` 时，客体使用生产 `gdi32.dll` 创建内存 DC，验证旧映射模式、旧范围写回、`LPtoDP` 坐标转换以及 `GetTextExtentPoint32W` 的宽高和空串结果。I386 Win32 夹具同时调用生产 `kernel32.dll` 的五个 `Interlocked` 导出，验证旧值、新值、比较未命中和 32 位溢出。
对真实应用运行 `probe-windows-app.py` 时，应记录首次失败位置和能否进入入口；该探针不验证应用安装、GUI 或整机运行。
要单独验证项目生产 DLL，应把原版 EXE 放在隔离目录。探针会优先搜索 EXE 所在目录，以便加载应用自带 DLL。

## Git 与本地内容

维护中的脚本、测试、夹具和固件可纳入版本控制；`scripts/local/`、
`scripts/results/`、Python 缓存被忽略。`reports/` 默认只允许本目录说明和
`issues-files.md` 进入普通 `git add`，其余本地报告不会自动上传。
这里的忽略规则不影响已经跟踪的文件，也不阻止显式使用 `git add -f`。

## 已清理的旧入口（2026-11-17）

- `run_tests.sh`、`coverage.sh`：引用已不存在的 `nt61/` 子目录、旧包和脚本，且吞掉部分失败。
- `openssh-{stage,inject,attach-test,e2e}.sh`：旧布局下的一整套实验流程；当前构建未调用。
- `qemu-bridge-{docker,inner}.sh`：缺少 Dockerfile，内部仍写死旧 `/work/nt61` 路径。
- `idx_dump.py`、`mft_dump.py`、`mft_dir_dump.py`、`ntfs_inspect.py`：无人调用、假定特定磁盘布局的一次性探针。
- `generate-notepad-icon.py`、`generate-wordpad-icon.py`：与统一图标生成器重复。

具体删除记录和截图映射保存在本地
`build/directory-cleanup-20261117/manifest.json`，不保留被删除脚本的备份副本。
