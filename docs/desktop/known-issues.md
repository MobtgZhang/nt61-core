# 桌面已知差距

核对日期：2026-11-17。资源恢复使用默认 `build/x86_64/ntfs/`；完整实施计划仍未完成。各次构建和运行证据见 `test-matrix.md`。

## 标准接口与系统分层

- 所选桌面 DLL 契约审计仍失败，缺少 49 个选定导出：NTDLL 1、USER32 18、GDI32 22、SHELL32 8。详细函数清单见 `build/1g-desktop-contract-final.json`。
- 缺少 `RtlUserThreadStart`、`BeginPaint`、`EndPaint`、大量 GDI 绘制接口及 Shell API。UXTHEME、DWMAPI、OLE 等骨架中的返回零代码仍是占位实现，不能用导出名和原版序号证明行为。
- 内部 USER32 与 win32k 系统指标已接入共享的 96 DPI Basic 度量模型，并从活动显示尺寸计算屏幕和工作区。任务栏仍固定在底部且高 40 像素，多屏、主题、DPI 和标准第三方 PE 导出调用路径尚未完整验收，不能称为完整 `GetSystemMetrics` 兼容。
- Explorer 软件合成器运行在进程内，尚未交付独立 DWM、标准 USER/GDI 到权威 win32k 对象的完整链路、D2D/DirectWrite/DXGI 1.1/D3D11 ABI 或 WDDM 兼容性。
- 安全界面快捷键隔离回归已通过；这不足以证明原版 Winlogon/LSA 认证、安全桌面 ACL、Session/WindowStation/Desktop 隔离已经完成。

## 视觉、输入和窗口

- 原版 VM 使用 Basic 主题，Aero composition 关闭；没有可用来验收“与原版 Aero 一模一样”的像素基线。TOML 中玻璃色调、按钮宽度、Orb、开始菜单和动画参数仍包含项目现有值，已标记未验证。
- 窗口放置实测为单屏、96 DPI、原版记事本。多屏循环、DPI 切换、最小/最大跟踪尺寸、所有窗口样式、触屏及辅助功能需要独立差分。
- 最大化拖出匹配已采集 36 个样本，尚未覆盖系统拖动阈值和不同输入设备/事件合并的全部行为。
- 最终 QEMU 使用 virtio GPU、NTFS、x64；其他三架构的构建/静态检查不能替代桌面启动与交互验证。
- fontdue/DejaVu 能提供运行时抗锯齿字形，不具备原版 Segoe UI、ClearType、完整 CJK fallback、文字整形或输入法兼容证据。

## 资源、稳定性与基础组件

- Media Player 已提供 Rust WAV／MP3 播放、WPL、本地 Library／Now Playing 和真实 HDA 输出；视频、其他 codec、DRM、刻录、同步、流媒体、元数据分类和独立 PE 音频会话仍未完成。Task Manager 已补充 SP1 页签菜单与子菜单，但原版所有可选列、Applications 多选、账户显示全名及完整进程右键菜单仍有差距。支持范围和专项证据见 [media-player.md](media-player.md)。

- 仓库和生产入口仍使用 Windows 7 壁纸、光标、开始按钮和提取的 Shell 资源；“完全原创矢量/不含微软资产”不符合当前树。来源清单并不授予再分发权，完整许可清单尚未完成，见 [theme-license.md](theme-license.md)。
- 已按用户要求恢复既有图标、媒体和内置应用资源；完整接入及选择界面缺口见 [asset-usage.md](asset-usage.md)。NTFS 新建记录从 `$MFT::$DATA` 读取容量；当前仅支持连续 MFT，耗尽后返回失败，尚无 MFT 在线扩展和碎片化映射支持。
- 背景选择已接入真实媒体和 NTUSER.DAT，但尚缺原版图库布局、Browse、幻灯片、主题／光标方案和键盘导航；profile hive 尚未挂载至标准 HKCU。
- 没有完成 2 小时窗口 soak、句柄/内存泄漏量化、独立 Explorer/DWM 崩溃恢复、帧时间/FPS 预算或完整截图像素回归。
- `reports/issues-files.md` 的 162 个完整 DLL/SYS/CAT 任务仍未达到验收；SetupAPI 安装、CAT 与驱动加载接入、WDM/KMDF、RPC、完整网络/音频 ABI 和 WOW64 等仍有缺口。
- 前一轮注册表 guest 修改用例仍因根键权限拒绝失败；宿主 ACL 回归通过不等于 guest 修改通过。Task Manager／Media Player 专项验证了媒体 HDA 输出，但未重新验证完整网络、通知声混音或注册表修改。

不得通过添加返回固定成功值的函数、借用较新 Windows 接口、改写原版基线或删掉失败断言来消除这些差距。
