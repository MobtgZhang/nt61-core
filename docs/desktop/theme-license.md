# 桌面视觉资源来源与许可状态

核对日期：2026-11-17。本文更正原有文档将目标政策写成已完成事实的问题。当前资源审计尚未完成；来源、技术对齐和再分发许可是分别需要证据的事项。

## 当前使用情况

`crates/desktop/src/bin/explorer/main.rs` 实际内嵌 `crates/desktop/assets/windows7/` 中的 Windows 壁纸、登录背景、开始按钮和 Aero 光标。Explorer 还使用 `crates/desktop/src/applications/explorer/resources/shell/` 的 PNG/RGBA 资源。其 `sources.json` 记录从原版 `ExplorerFrame.dll`、`shellbrd.dll` 以及 imageres 图标生成的资源、输入摘要和输出摘要；生成入口包括 `scripts/generate-shell-theme.py`、`generate-application-icons.py` 和 `generate-application-toolbars.py`。

这些是当前文件树和生产入口的事实，不能描述为“全部原创路径、全部运行时矢量、没有微软资产”。来源记录或 ISO 哈希不等于获得再分发授权。现有文件没有在本轮被删除、替换或重新声明为开源。

按用户最新要求，已恢复既有资产消费路径，Rust 生成完整图标资源 DLL，并将声音、光标、桌面及区域壁纸、账户图片安装到系统路径。资源接入范围与尚缺的选择界面见 [asset-usage.md](asset-usage.md)。应用图标生成脚本默认保留已有 ICO；记事本、画图、写字板和任务管理器的既有原生图标也不会被旧 SVG 生成流程覆盖。

应用目录中的 `resources/provenance.json` 和共享 `sources.json` 各自记录部分来源；其中部分声明 MIT/Apache 等许可证，尚需逐个确认原始作品、派生关系、实际文件与许可文本是否匹配。一个目录中的声明不能覆盖其他来源的图像。

## 字体

JPEG 壁纸解码使用 `zune-jpeg` 0.4.21 及 `zune-core` 0.4.12；两者的上游许可证字段均为 MIT OR Apache-2.0 OR Zlib。直接依赖版本固定在 `crates/desktop/Cargo.toml`，解析版本和 checksum 记录于工作区 `Cargo.lock`，未把其源码或任何 ISO 二进制复制进项目。

实际 fontdue 运行时默认字体为 `crates/fonts/assets/DejaVuSans.ttf` 和 `DejaVuSansMono.ttf`，许可文本位于同目录 `DejaVu-LICENSE.txt`。这两个字体用于运行时字形栅格化，不能描述为只在启动时使用，也不能当作 Segoe UI 或完整中文排版等价实现。

`resources/fonts/` 还保存 Liberation、Open Sans、DejaVu、JetBrains Mono、Source Code Pro 等字体及各自许可文本。目录存在不代表所有字体均进入最终镜像或被运行时选用。TOML 中的 Segoe UI 是对齐目标名称；Noto/Arphic fallback、GB2312 子集和自动保留许可的构建流程仍未完整交付。

## 程序化绘制与待完成工作

`crates/desktop/src/compositor/aero.rs` 实现软件玻璃，桌面还包含程序化边框、阴影及控件绘制。但这些能力不消除当前位图资源的存在，也不证明其效果已与原版 Aero 像素对齐。计划中的 `crates/gfx`、`crates/theme` 和 `crates/shell/explorer` 目录不是当前生产实现路径。

此前文档所述 `crates/tools/tests/theme_license_tests.rs` 不存在，禁止路径扫描也未成为已验证门禁。完整逐文件清单、进入镜像的资源清单、第三方许可/版权通知核验和最终再分发结论仍待完成。在这些工作完成前，不应声称许可审计已通过，也不应使用来源不明的重新绘制图标代替用户要求的 SP1 对齐证据。
