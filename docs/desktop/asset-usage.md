# 既有桌面资源接入

按用户要求复用 `crates/desktop/assets/windows7/` 和既有内置应用资源。系统 DLL、驱动和应用行为由项目 Rust 实现生成；本次没有从 ISO 复制原版可执行文件进项目。

## 图标与桌面

- `icons/imageres/` 的 219 组 ICO、2406 幅图像，按原有 `icon-order.csv` 生成 Rust 资源 DLL `imageres.dll`。
- `icons/shell32/` 的 306 组 ICO、2338 幅图像，以同样方式生成 `shell32.dll`。资源测试核对 ICO 内的实际像素，保留各尺寸和资源编号。
- Explorer 使用既有桌面壁纸、开始按钮 normal/hover/pressed、Aero 光标及窗口缩放光标；登录与会话界面使用既有登录背景。
- `start_button.png` 是状态图集，三个分离状态用于实际绘制；不需要将图集作为额外按钮显示。CSV 和来源 Markdown 是生成依据及元数据。

## 安装到系统镜像的媒体

`crates/tools/src/fs/system.rs::prepare_system_media` 安装以下 645 个文件。`crates/tools/tests/original_gate_tests.rs` 逐文件比较安装结果与仓库原件：

- 306 个声音文件到 `Windows/Media`。
- 162 个光标文件到 `Windows/Cursors`。
- 32 个桌面壁纸文件到 `Windows/Web/Wallpaper`。
- 108 个区域壁纸到 `Windows/Globalization/MCT/MCT-XX/Wallpaper`。
- 37 个账户图片到 `ProgramData/Microsoft/User Account Pictures`。

安装完整资源集不代表所有资源都已有选择界面。个性化页已接入安装目录中的 139 张 JPEG 桌面及区域壁纸、缩略图、实时预览、五种图片位置、保存与取消。现有分页布局尚缺原版分组、滚动、Browse、自定义图片、幻灯片及完整主题／光标方案选择，不能标记为完整 SP1 界面。User Accounts 已有既有默认头像选择入口；声音目前仅接入有限事件与方案，完整行为仍需继续验证。

## 登录资源

LogonUI 使用既有品牌图、用户图框、密码框 normal/hover/focus、提交按钮 normal/hover/pressed、轻松访问按钮、关机按钮及分裂箭头状态、busy 动画。`keyboard.bmp` 尚未接入完整输入语言切换功能，不能因此声称全部登录资源已在交互中覆盖。

## 内置应用

保留 `crates/desktop/src/applications/` 下的既有图标、工具栏及应用实现。`scripts/generate-application-icons.py` 默认从已有 ICO 生成 PNG/RGBA，各原生尺寸保留原像素，不覆盖源 ICO。全部 23 个内置应用按显示尺寸选取既有 16／24／32／48／64／256 像素图标；开始菜单的 Command Prompt 同样使用应用资源，不再临时绘制替代图标。记事本、画图、写字板和任务管理器的既有 ICO 在显式 `--from-svg` 时也受保护。

部分应用原有图标来源为自制或其他图标集，现有 provenance 声明也有待核对。复用它们符合本次恢复要求，但不能把全部既有图标标记为 Windows 7 SP1 原版。

## 验收边界

资源恢复、媒体安装、Rust 资源 DLL 生成与系统兼容性是不同验收项。当前还没有原版 Aero 像素 golden，字体也不是 Segoe UI；不能将资源恢复描述为已与 Windows 7 SP1 完全一致。许可与来源状态另见 `theme-license.md`。

## 背景设置的持久化边界

设置保存至当前认证用户的 `C:\Users\<user>\NTUSER.DAT`，使用真实 REGF 格式和 SP1 的 `Control Panel\Desktop` 下 `Wallpaper`、`WallpaperStyle`、`TileWallpaper` 三个 REG_SZ。五种位置依次为 `10/0`、`6/0`、`2/0`、`0/1`、`0/0`。现有键和值树会保留，但共享 HiveWriter 不保留原安全单元与键时间戳；该 profile hive 尚未挂载为 CM 的 HKCU，不能据此声称标准注册表 API 已在线可见。

## 默认磁盘容量

`Makefile` 的 `SYSTEM_SIZE_MB` 默认值为 1024，`make run` 默认 x64/NTFS 系统分区为 1,073,741,824 字节（1 GiB）。EFI 分区另占 67,108,864 字节（64 MiB），加上分区对齐和 GPT 后整盘为 1,141,916,160 字节。资源文件和 Rust 组件占用系统分区；可用容量以生产 NTFS 位图统计为准，不能把分区后的 GPT／对齐空间计入可用簇。测试脚本使用临时磁盘副本，不修改交付镜像。
