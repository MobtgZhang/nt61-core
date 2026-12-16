# 当前桌面架构与 Windows 7 SP1 对齐边界

核对日期：2026-11-17。源码基点为 `841a7d89c47b193096bd44acafa0325649ec2c9b`，包含工作树中的未提交修改。本文记录实际生产路径；原计划中的新 crate 和独立进程不能据此视为已实现。

## 参考依据

窗口放置的历史样本来自 `cn_windows_7_ultimate_with_sp1_x64_dvd_u_677408.iso`，SHA-256 为 `70cdfb0cdcbeb2659163e9417d5c242b37ae564da810e7da21dac5c8492ab72f`，使用 install.wim 第 4 项 Windows 7 Ultimate AMD64 SP1。

`baselines/win7-sp1-window-placement/provenance.json` 记录原版 VM、采集脚本和文件摘要。该 VM 为单屏、800×600、96 DPI、Windows 7 Basic，DWM composition 关闭。已采集窗口放置、36 组最大化拖动、52 个系统指标和 31 个系统色；这些记录不构成 Aero 外观或动画基线。

开机动画、登录会话、控制面板和开始菜单使用从英文 `en_windows_7_ultimate_with_sp1_x64_dvd_u_677332.iso` 启动和安装的来宾作为视觉参考。光盘文件加载条按读取字节计数。Winload 在加载系统卷、内核、驱动和注册表 hive 期间沿 UEFI 时钟绘制，退出 UEFI 服务时将播放进度交给内核。SMSS 准备会话期间继续播放，待 LogonUI 首次提交绘制或普通 CMD 就绪时淡出。 [开机动画报告](../../reports/boot-desktop-multiarch.md#四架构开机动画)

开始菜单对照英文来宾的初始程序列表、右栏、Getting Started 和电源菜单。Getting Started 使用英文来宾采集的九个任务图标。All Programs 在左栏内展开嵌套文件夹，滚轮、滚动箭头、滑块拖动和键盘选中项共用滚动位置。部分原版快捷方式仍缺对应的 NT61 程序。 [开始菜单样本](../../build/boot-animation-english/reference/installed/start-main.png) · [程序树样本](../../build/boot-animation-english/reference/installed/programs-collapsed.png)

冷启动登录、切换用户和注销后都显示账号选择页。无密码账号选中后直接提交系统认证，有密码的账号进入凭据页。冷启动认证成功后提交 `Welcome` 首帧并交接预加载的 Explorer。当前会话的账号在切换用户时标有 `Logged on`。会话画面共用英文资源、电源控件和底部 Windows 7 Ultimate 标识。注销和关机的进度页隐藏鼠标指针，各保留 250 ms 绘制窗口后提交系统会话服务。注销成功后先显示 `Please wait...`，再重新加载账号并显示磁贴。 [切换用户样本](../../build/boot-animation-english/reference/installed/switch-user.png) · [注销样本](../../build/boot-animation-english/reference/installed-slow-boot-10m/logoff-00.85.png) · [注销过渡样本](../../build/boot-animation-english/reference/installed-slow-boot-10m/logoff-01.73.png) · [关机样本](../../build/boot-animation-english/reference/installed/shutting-down-b.png)

## 实际生产路径

- `crates/desktop/src/bin/explorer/main.rs`：Explorer 事件循环、应用窗口绘制、输入分派、局部重绘和 framebuffer 提交。
- `crates/desktop/src/shell.rs` 与 `shell/placement.rs`：桌面、任务栏、窗口列表、正常/贴边/最大化/最小化状态，以及恢复矩形和标题栏拖动。
- `crates/desktop/src/session.rs`：当前登录和安全界面状态；窗口快捷键在安全界面受到限制。
- `crates/desktop/src/compositor/aero.rs` 与 `scene.rs`：进程内软件玻璃及保留场景。不存在已验证的独立 `dwm.exe` 生产合成链。
- `crates/desktop/src/graphics/font.rs` 与 `crates/fonts/src/lib.rs`：fontdue 运行时字形栅格化，内嵌 DejaVu Sans/Mono。没有完成 Segoe UI 度量、ClearType、CJK/IME/复杂文字等价实现。
- `crates/arch/src/arch/common/desktop_service.rs`、`crates/abi/src/desktop_bridge.rs` 和 `session_bridge.rs`：项目私有桌面桥接。标准 Win32 ABI 的验收不能由该桥接的成功替代。
- `crates/desktop/src/personalization.rs`：读取系统安装目录的 JPEG 壁纸，按事件循环逐张生成缩略图、预览与五种图片位置；保存通过会话服务写入当前认证用户的 REGF `NTUSER.DAT`。图库仍缺原版布局和完整主题功能。
- `crates/arch/src/arch/common/dialog_broker.rs`：异步 CMD 请求在提交时保留调用者的有效令牌快照，后台系统线程作用域模拟该身份，执行完成后恢复；不借用可随切换用户变化的全局用户名。该机制只修复内部桥接命令身份，不代表标准进程／会话安全已完整实现。
- `crates/fs/src/fs/volume_lock.rs`：系统卷忙时调度让出并等待锁，避免后台保存与 Explorer 目录读取竞争被错误报告为 I/O 失败。
- `crates/hal/src/hal/common/desktop_hotkeys.rs`：有界快捷键 FIFO，维持重复及先后顺序；安全/会话快捷键优先，饱和时丢弃新窗口快捷键。
- `crates/drivers/src/drivers/input/virtio_input.rs` 和 HAL PS/2 键盘路径：设备键码到内部 HID 方向键的转换。

`crates/desktop/src/window/ipc.rs` 存在窗口所有权和 surface 模型；尚无证据证明它已形成普通第三方 Win32 进程的完整跨进程窗口、回调、绘制、消息阻塞及销毁闭环。内核 win32k、内部 USER32/GDI32 Rust 模块和 Explorer 的窗口模型也不能被当成同一个已经统一的权威对象系统。

## DLL 与系统服务边界

`crates/tools/src/fs/win32_dlls.rs` 生成 PE DLL 骨架；其中占位代码仍不能执行原版行为。系统构建还会以运行时目录替换其中 9 个 DLL，导出面可能比骨架小。`crates/arch/src/arch/common/btl/win32/catalog.rs` 定义私有网关目录，交付标准函数名和原版序号不等于交付了原生 Windows 调用路径。

Windows 7 SP1 的 NTDLL 负责 native Nt*/Zw*/Rtl*/Ldr* 接口；USER/GDI 的 win32k 调用入口不应伪造为 NTDLL 的 NtUser*/NtGdi* 命名导出。本轮移除了这类虚构导出/导入，并按原盘核对已交付命名导出的序号。`FillRect`、`DrawEdge` 属于 USER32；GDI32 使用 `GdiAlphaBlend`；UXTHEME 使用 `EnableTheming` 和 `GetThemeMetric`。DXGI 目标为 1.1，不能引入 Windows 8 的 Factory2/SwapChain1 作为 SP1 要求。

`crates/desktop/src/resource_generator.rs` 仍生成仅含资源的 shell32/imageres PE，OS/subsystem 版本已修正为 6.1，空导出目录已移除。按原盘区分 shell32 的 GUI 子系统与 imageres 的 CUI 子系统。普通 DLL 的子系统也按模块、位数取自原版证据，COMCTL32 保留 6.0 子系统版本。API-set 生成只使用对应位数原盘已观测的模块；旧手写表中的 6 个无所选 SP1 依据的合同不再交付，未知名称不再走转发回退，staging 若残留未交付 API-set 则拒绝写入。shell32 的图标资源不提供 `ShellExecuteExW` 等可调用函数。

## 已按原版修正的窗口行为

单屏下，同方向 Win+Left/Right 循环经过两侧与正常位置；反方向或 Win+Down 恢复正常矩形。Win+Up 最大化，Win+Down 先恢复再最小化；最小化的后台窗口不会被 Win+Up 重新显示。标题栏拖至边缘在释放时提交贴边，调整大小不触发贴边。

800×600、工作区 800×560 时，原版最大化外框为 `(-8,-8,816,576)`。模型保留该屏幕外框，绘制时裁剪。贴边拖出与最大化拖出分别保留原版观测到的标题栏锚点；最大化拖动使用首次移动事件恢复，不能仅按最终鼠标位置推导结果。原版 36 组不同宽度、起点和移动步数记录由 `shell/aero_tests.rs` 验证。

QEMU 截图回归测量可见客户区，不能借截图证明 guest `GetWindowRect` ABI 已完成。多显示器、DPI 改变、其他主题、任意样式窗口和原版拖动阈值仍需补充差分。

## 后续迁移的门槛

独立 Win32 GUI PE 应通过标准 USER32/GDI32 接口创建、绘制、响应消息并销毁窗口，验证错误码、所有权和线程行为后，才能替代私有桥接。独立 DWM 还需真实 surface 共享、IPC、呈现、会话隔离和崩溃回退证据。迁移完成前应保留可启动的生产入口。

当前测试和差距分别见 [test-matrix.md](test-matrix.md) 与 [known-issues.md](known-issues.md)。基础组件完整清单见 [issues-files.md](../../reports/issues-files.md)。
