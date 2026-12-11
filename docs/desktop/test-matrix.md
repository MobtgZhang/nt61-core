# 桌面测试与证据

核对日期：2026-11-17。所有命令从仓库根目录运行。输出目录使用新路径，避免覆盖旧测试；不同 staging 的结果不能合并为一次整机通过。

## 本轮 Task Manager／Media Player 交付镜像

默认 staging 仍为 `build/x86_64/ntfs/`。`make build-x86_64-ntfs` 六步通过，日志在 `build/task-manager-media-verification/build.log`。交付磁盘 SHA-256 为 `2adbb2c01be6d0707ce495d94f26771914d64139d7370e2ea1558b9ae4c157ea`；系统分区 1,073,741,824 字节，EFI 分区 67,108,864 字节，整盘 1,141,916,160 字节。GPT、相关源码及脚本摘要见 `build/task-manager-media-verification/staging-evidence.json`。

Windows 7 SP1 对照截图、ISO 哈希及采集环境位于 `baselines/win7-sp1-task-manager-media-player/provenance.json`。它们用于 Task Manager 菜单结构和 WMP 12 控件布局核对；原版为中文 Basic 主题，不能据此声称 Aero 像素一致。实现范围和未完成项见 [media-player.md](media-player.md)。

- `cargo test -p nt61-desktop --lib --features resource-gen`：359 通过、0 失败、1 忽略，68.26 秒；日志 `build/task-manager-media-verification/desktop-tests.log`。包含窗口外子菜单路由、灰显项键盘禁用、帮助框完整可见、New Task／Exit 与六种 Windows 菜单动作到真实 shell 窗口的回归，以及 WAV／MP3 分块解码和 WPL 回读。
- `build/task-manager-latency-delivery/x86_64/result.json`：TCG、4 CPU、virtio GPU、NTFS，4 项通过。Services 16 次实际光标显示延迟中位数 22.45 ms、最高 51.48 ms；Applications 中位数 6.66 ms、最高 36.20 ms。门限保持中位数小于 60 ms、最高小于 150 ms；QMP／帧缓冲采集成本包括在内。未在延迟测试时并行运行本任务的构建或其他测试。
- `build/task-manager-menus-delivery/x86_64/result.json`：KVM 整机菜单交互 29 项通过，包括超出窗口边界的子菜单点击、暂停后 F5 保持暂停、CPU／网络历史、Select Columns、Users、About、F1 帮助末行与关闭按钮，以及退出后重新打开。
- `build/media-player-delivery/x86_64/result.json`：KVM、真实 HDA DMA 到 QEMU WAV 后端，21 项通过。WAV 输出 RMS 767.112，独立音量从 50% 调至 20% 后 RMS 306.394；MP3 为 291.132；WPL 重开为 306.453。所有可听采样中的 440 Hz 信号功率占比约为 1；暂停、静音、停止、关闭的 RMS 均为 0。保存和重新打开 WPL 已实测。

前三项镜像验证使用交付镜像的独立副本。媒体脚本向自己的副本注入 ffmpeg 生成的 30 秒 440 Hz WAV／MP3，故其记录的输入磁盘摘要为 `b466fdd51370ff25a7fdf0da37485f74da00a9735183a87c36267f1dc563fe11`；保存 WPL 也只修改测试副本。交付镜像中没有测试音频或保存结果。播放器验收路径为 Explorer 内置应用，不能外推为独立 PE 音频会话已接通。

失败记录同样保留：中间镜像 `build/task-manager-latency-final/x86_64/pointer-latency.json` 曾在并行编译／虚拟机负载下出现 165.78 ms 峰值并正确判失败；同版独立重跑 `build/task-manager-latency-isolated/x86_64/result.json` 为中位数 20.90 ms、最高 28.99 ms。交付镜像上另行复测结果见上文。灰显项键盘回归的修复前失败和修复后通过日志位于 `build/task-manager-media-verification/disabled-keyboard-{before,fixed}.log`。未提高延迟门限或删除失败断言。

复现本轮专项（输出目录应选新路径）：

```bash
make build-x86_64-ntfs
cargo test -p nt61-desktop --lib --features resource-gen
python3 scripts/test-task-manager-responsiveness.py --images-dir build/x86_64/ntfs/images --output build/task-manager-latency-repro
python3 scripts/test-task-manager-menus.py --images-dir build/x86_64/ntfs/images --output build/task-manager-menus-repro --kvm
python3 scripts/test-media-player.py --images-dir build/x86_64/ntfs/images --output build/media-player-repro --kvm
```

运行延迟检查时应避免同时编译或启动本任务的其他虚拟机；功能检查也支持去掉 `--kvm` 使用 TCG。

## 原版基线

`baselines/win7-sp1-window-placement/` 保存 `placement.json`、`maximized-drag.json`、`metrics.json`、`pe-scaffold-exports.json`、`pe-headers.json` 和 `provenance.json`。对应 fixture 位于 `scripts/fixtures/win7-sp1-*.ps1`。原盘哈希、采集环境和局限见 provenance；Basic 窗口行为不等于 Aero 像素验收。

## 前一轮资源恢复构建和专项验证

该轮 staging 使用 `build/x86_64/ntfs/`；本轮已更新此目录，以下旧结果不能继承为新镜像通过。该轮 `make build-x86_64-ntfs` 六步构建通过；日志 `build/1g-desktop-verification/build-final.log`。磁盘 SHA-256 为 `302748f6bdc8de6a82fd72d918c07124f0f484479dfee644785c3eec8bbb6cf4`。系统分区 1,073,741,824 字节（1 GiB），EFI 分区 67,108,864 字节；完整磁盘 1,141,916,160 字节。该轮生产 NTFS 位图统计可用 547,315,712 字节（约 522 MiB），不把分区后的空间计入可用簇；这不是加入播放器后的可用空间测量。`build/1g-desktop-verification/staging-evidence.json` 记录 GPT 分区、源码、关键 PE 和验证脚本摘要。

未复制 ISO 原版可执行组件；既有媒体按用户要求保留。各日志除另行标注外均位于 `build/1g-desktop-verification/`。

- 桌面库（含 resource-gen）344 通过、1 忽略，日志 `desktop-tests.log`。包含完整 shell32／imageres 图标组、真实资源 DLL 读取与全部 139 张已安装 JPEG 解码。
- REGF 桌面 profile 21 项、系统卷竞争锁 2 项通过，日志 `desktop-profile-volume-lock-tests.log`；保留现有二进制和 DWORD 值、缺省值、损坏 hive 拒绝均有检查。后台保存与 Explorer 目录轮询竞争时会让出调度等待，不再把卷忙伪报为 I/O 失败。
- 异步命令调用者身份宿主回归 15 项通过，日志 `worker-identity-tests.log`。覆盖主令牌的独立快照、调用者退出模拟后身份保留、后台线程执行身份、原身份恢复及异常展开恢复。
- 既有媒体／staging 门禁 3 通过、1 默认忽略；645 个安装文件逐字节回读一致，日志 `media-tests.log`。原版依赖项在此前轮次以外部只读参考显式执行并通过，见历史 `build/restored-assets-verification/executable-gate.log`；该测试不是本次重新执行。
- 真实最终镜像的生产 NTFS 创建、120 文件压力、跨 1024 记录边界、追加／替换／读回／中文重命名／删除通过，日志 `ntfs-mutations-final.log`。MFT 当前 2048 槽、首次空闲记录 912；仍不支持 MFT 在线扩展或碎片化映射。
- PE 审计 2535 条已交付检查通过，核对 48 个 x64、43 个 x86 DLL 的原盘头字段与 API-set 依据。仍缺 49 个选定导出（NTDLL 1、USER32 18、GDI32 22、SHELL32 8），整体 `passed=false`、退出 1；报告 `build/1g-desktop-contract-final.json`，日志 `contract-final.log`。导出存在不能证明完整调用语义。

此前 NTFS builder 8、宿主 framebuffer／目录等 8 项通过记录在 `build/restored-assets-verification/`；DLL／PE 工厂 18／16、ABI 22、元数据 2、指标 12、快捷键 2 的历史专项在 `build/desktop-plan-sp1-only-tests.log`、`build/desktop-plan-header-contract-tests.log`，不能替代本轮整机证据。

## 前一轮 1 GiB 镜像整机回归

- `build/1g-desktop-shell-final/x86_64/result.json` 整体通过：登录界面 7、Shell 交互 68、软件玻璃 3、窗口缩放 36 项；115.132 秒到桌面，563.5 秒完成，日志 `shell-final.log`。
- 应用完整回归输出为 `build/1g-desktop-apps-final/x86_64/`；壁纸保存与重启输出为 `build/1g-desktop-background-final/x86_64/`，完成状态以各自 `result.json` 为准。

这些运行使用独立临时磁盘副本，`result.json` 均记录实际输入镜像 SHA-256。测试副本中的文件保存或 profile 修改不会写回交付镜像。

本轮中间产物的背景 9 项通过记录保留在 `build/1g-desktop-background-fixed/x86_64/`，其磁盘 SHA-256 为 `7bc0a4cc0372c8675f482e97182aa55b7fd347ca073ed62f5159c86bcc841b19`，不继承为最终镜像通过。此前应用身份失败在 `build/1g-desktop-apps/x86_64/`；修复身份后的 `build/1g-desktop-apps-fixed/x86_64/` 通过身份与文件操作，但被动态 CPU 计数页面的整屏稳定采样超时中止。测试现只在稳定签名中排除 CPU 数字行，保留原始截图与原有断言，并新增计数器实际刷新检查。

512 MiB 资源恢复历史证据仍在 `build/restored-assets-{shell,apps}-verified/x86_64/`，其摘要和结果不外推至本轮镜像。

## 历史产物与回归拒绝

`build/sp1-desktop-final/` 的磁盘摘要为 `b5326617eb3259b44ded134b2759d01fd25b8524b54fd8890feab11b5d517299`；旧 E2E 为 `build/desktop-plan-final-e2e-20261117/x86_64/result.json`，30 项放置/输入、37 项缩放、3 项软件玻璃通过，81.858 秒到桌面，总耗时 256.4 秒。旧的 1674 项 PE 检查没有覆盖逐模块子系统，不作为当前合格证明；新审计针对该产物的拒绝记录为 `build/desktop-plan-preheader-regression.json`。

`build/sp1-desktop-headers/` 的磁盘摘要为 `7d471517ec9ed8f8a52c03c1d248b36a8dfe2dea8c873be0ad6f09b2ea8ddcdb`；旧 E2E 为 `build/desktop-plan-header-e2e-20261117/x86_64/result.json`，96.173 秒到桌面、267.7 秒完成，同样通过 30/37/3 项专项。其原 2166 项 PE 检查记录另存为 `build/desktop-plan-header-contract-historical.json`。新增 API-set 门禁后，该产物因两位数仍有 6 个无原盘依据合同而失败，见 `build/desktop-plan-header-extra-contract-audit.json`；不能将旧通过继承给当前镜像。

`make verify-strict` 修复 CI fixture 的 catalog/hash 依赖后曾通过，日志 `build/desktop-plan-verify-strict-fixed.log`；PE 头修正后的历史运行也通过，日志 `build/desktop-plan-header-verify-strict.log`。首次失败日志 `build/desktop-plan-verify-strict.log` 保留。当前 API-set 策略下使用新的 VERIFY_DIR 运行，避免旧 staging 残留。

## 复现入口

```bash
make test-desktop-win32
cargo test -p nt61-desktop --lib
make build-x86_64-ntfs

python3 scripts/test-desktop-boot.py x86_64 --format ntfs --images-dir build/x86_64/ntfs/images --gpu virtio --timeout 300 --shell-ui --window-resize --aero --output build/desktop-restoration-repro-shell
python3 scripts/test-desktop-boot.py x86_64 --format ntfs --images-dir build/x86_64/ntfs/images --gpu virtio --timeout 300 --applications --document-applications --output build/desktop-restoration-repro-apps
python3 scripts/test-desktop-background.py --images-dir build/x86_64/ntfs/images --output build/desktop-restoration-repro-background
python3 scripts/audit-sp1-desktop-contract.py --system32 build/x86_64/ntfs/system/Windows/System32 --output build/desktop-restoration-repro-contract.json
```

Makefile 的 `test-desktop-boot`、`test-desktop-placement`、`test-desktop-aero` 使用已有镜像，不自动构建。最后一项增加软件玻璃和缩放检查，没有覆盖 Peek/Shake/Flip、独立 DWM、D3D 或原版 Aero 像素差分。`test-desktop-shell`、`test-desktop-regression` 和 `capture-desktop` 仍是原计划的建议目标。

## 尚未取得的证据

标准第三方 Win32 GUI PE 的完整创建/绘制/消息/销毁、原版 Aero 截图 golden、独立 DWM 及崩溃回退、CJK/IME、跨会话安全、其他架构 GUI、2 小时 soak、内存/句柄泄漏和性能预算均未验收。其他文档中的既往应用、网络、声音和注册表结果有各自 staging，不能外推为最终磁盘通过。
