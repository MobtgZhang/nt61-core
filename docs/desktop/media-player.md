# Media Player 与任务管理器专项

核对日期：2026-11-17。参考为用户提供的 Windows 7 Ultimate SP1 x64（6.1.7601.17514），不是较新 Windows 的播放器或任务管理器。原版截图和采集条件见 [provenance.json](baselines/win7-sp1-task-manager-media-player/provenance.json)。原版 VM 为中文、800×600、96 DPI、Basic；这些截图用于菜单结构和布局核对，不能证明 Aero 像素一致。

## Media Player

开始菜单搜索 `wmplayer`，或从 Explorer 打开 `.wav`、`.mp3`、`.wpl`。应用使用 Rust 绘制 Library、Now Playing、播放控制栏和图标；没有复制 ISO 中的 wmplayer.exe、解码器 DLL 或播放逻辑。既有桌面资源和内置应用继续保留。

实现范围：

- 本地 WAV PCM 8/16 bit，单声道／双声道，8–192 kHz；MP3 MPEG Layer III 使用纯 Rust `nanomp3` 解码。以分块 PCM 输出到真实 HDA DMA，统一为 48 kHz 双声道。
- 打开、播放／暂停、停止、前一首／后一首、跳转、随机、重复、独立媒体音量和静音；关闭窗口清空媒体声道。通知声音保留自己的混音数据。
- Music 目录扫描、文件名搜索、播放列表、移除／清空、WPL SMIL 保存和读取；支持本地绝对路径与相对路径，XML 转义可往返。
- Ctrl+O 打开，Ctrl+P 或空格播放／暂停，Ctrl+S 停止，Ctrl+F／B 切换曲目，Ctrl+H 随机，Ctrl+T 重复。
- 编码文件上限 32 MiB，WPL 上限 1 MiB／2048 项；PCM 每次最多 100 ms，输出队列有界。媒体原始字节使用共享所有权，鼠标输入不复制整个媒体文件。

尚未实现：视频、WMA／AAC 等其他 codec、DRM、CD 刻录、便携设备同步、网络流媒体、ID3 元数据分类和完整 WMP 选项。Artist／Album／Genre 当前回到音频文件列表；Organize 是有限的本地文件操作菜单，尚未完成原版 Manage Libraries／Layout／Options。Burn／Sync／Stream 明确显示未提供后端的提示。不能将当前实现称为完整 Windows Media Player 12 兼容。

当前整机验收覆盖 Explorer 内置播放器路径。安装目录也生成 Rust 原生 `Program Files/Windows Media Player/wmplayer.exe`，但独立 PE 进程的媒体权限与音频会话仍未接通；不能把 shell 内播放通过外推为独立 PE 播放通过。

## Services 鼠标响应

原鼠标路径反复复制服务快照、排序并格式化全部服务行。现在普通列表悬停先走无需构建控件的路径；服务排序保留索引，仅格式化屏幕可见行。服务元数据随采样周期刷新，F5 强制刷新并保留暂停状态。列表行本来没有 hover 外观，因此鼠标移动只更新光标。

回归使用 `scripts/test-task-manager-responsiveness.py`，通过 QMP 移动光标并从帧缓冲实际出现的位置计时，包含 QMP／截图成本。修复前 Services 中位数 87–96 ms、最高 246 ms；交付镜像 16 次采样中位数 22.45 ms、最高 51.48 ms，分别通过 60／150 ms 门限。此前修复镜像的一次并行负载下 165.78 ms 峰值失败记录也保留，见 [test-matrix.md](test-matrix.md)。这些数据来自 QEMU TCG，不能代替实体硬件帧时间。

## Task Manager 菜单

- File：New Task (Run...)、Exit Task Manager。
- Options：Always On Top、Minimize On Use、Hide When Minimized；Networking 的 Tab Always Active、Show Cumulative Data、Auto Scale、Reset、Show Scale；Users 的 Show Full Account Name。
- View：Refresh Now／F5、Update Speed（High／Normal／Low／Paused）；Services 只显示 Refresh Now；Performance 增加 CPU History 和 Show Kernel Times；Networking 增加 Network Adapter History；Processes／Networking／Users 可选择现有真实数据列。
- Windows 只在 Applications 出现：Tile Horizontally／Vertically、Minimize、Maximize、Cascade、Bring To Front。
- Help：本地帮助、About；Alt+F/O/V/W/H、方向键、Enter、Escape、F1/F5；鼠标横向切换菜单、悬停展开子菜单。

菜单弹窗使用屏幕边界定位，允许延伸出所属窗口；绘制、窗口命中测试和输入路由采用同一弹窗范围。关闭或激活其他窗口时清理弹窗。键盘方向键跳过分隔线和灰显项，Enter 与鼠标采用相同的禁用条件。F1 帮助按实际内容增长，默认窗口中末行及 OK 按钮保持可见。最小化后隐藏的 Task Manager 可从通知区域恢复。

仍有明确差距：Applications 尚无多选，平铺／层叠当前作用于其他 shell 窗口；Select Columns 只包含已有遥测字段，未提供原版所有进程／网络列；账户协议没有显示全名字段，Show Full Account Name 当前只控制账户域前缀；帮助是本地说明，并非原版 CHM。原版进程右键优先级／亲和性菜单也尚未完整复现。上述限制不能通过返回固定成功或虚构遥测来掩盖。
