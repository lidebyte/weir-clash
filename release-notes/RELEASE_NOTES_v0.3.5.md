# Weir v0.3.5 Release Notes / 发布说明

## Core Runtime, TUN & Subscription Safety / 内核运行时、TUN 与订阅安全

**English**

- **TUN rule-provider cache staging and GeoIP completeness:** pathless `rule-providers` caches are now staged into the TUN runtime generation, `ASN.mmdb` is carried with GeoIP data, and empty rule providers emit an explicit warning instead of being skipped silently, restoring IP/GeoIP direct rules for pure-IP UDP traffic.
- **TUN-only whitelist gating:** per-app whitelist rules are gated to `tun_enabled && mode == "rule"` so ordinary core and system-proxy modes never inherit incomplete allowlist behavior.
- **Delete-last subscription safety:** removing the last subscription now removes `last-good-subscription.yaml`, preventing a deleted profile from being resurrected after restart.
- **Small-workspace and high-DPI fit:** window sizing, presentation gating, and compact page layouts keep controls and navigation reachable on scaled and short work areas.
- **Elevation and policy hardening:** UAC elevation verifies the installer or self-image through a locked read-only handle and SHA-256 digest before launch; the TUN service recursively validates `dns`, `tun`, `geox-url`, and legacy `override` documents while keeping protected `Administrators` root ownership compatibility and `SAFE_PATHS` delete/re-import support.
- **Transactional state machine and Windows recovery:** subscription jobs use tokens and transactional delete rolls back on failure, profile/TUN sync failures roll back effective and last-good state, and session-end cleanup, system-proxy policy handling, and orphan TUN reclaim recover cleanly after interrupted exits.

**简体中文**

- **TUN 规则集缓存暂存与 GeoIP 完整性：** 无路径 `rule-providers` 缓存现会暂存进 TUN 运行时配置，`ASN.mmdb` 随 GeoIP 数据一并搬运，空规则集产生显式告警而非静默跳过，恢复纯 IP UDP 连接的 IP/GeoIP 直连规则。
- **白名单严格门控在 TUN 规则模式：** 分应用白名单仅作用于 `tun_enabled && mode == "rule"`，普通内核与系统代理模式不再受不完整白名单影响。
- **删除最后一个订阅防幽灵复活：** 删空最后一个订阅时同步清理 `last-good-subscription.yaml`，避免已删除配置在重启后被重新恢复。
- **小工作区与高 DPI 适配：** 窗口尺寸、呈现门禁与紧凑页面布局在缩放或低高度工作区下保持控件与导航可达。
- **提权与服务端策略加固：** UAC 提权在启动前以只读独占锁定句柄校验安装器或自身镜像的 SHA-256 摘要；TUN 服务递归校验 `dns`、`tun`、`geox-url` 与 legacy `override` 文档，同时保留受保护 `Administrators` 根目录属主兼容与 `SAFE_PATHS` 删除重导入支持。
- **状态机事务与 Windows 自愈：** 订阅任务引入 token 与事务化删除并在失败时回滚，配置/TUN 同步失败会回滚生效配置与 last-good 状态；会话结束清理、系统代理策略处理与无会话 TUN 自愈在异常退出后可靠恢复。

## UI, Feedback & Release Engineering / 界面交互与发布工程

**English**

- **Two-line capsules and bottom-safe scrolling:** bottom capsules and toasts now adapt up to two lines with full redacted tooltips, long import summaries truncate safely before action buttons, and Settings, Traffic, and Proxies scroll areas reserve bottom space whenever a capsule is visible.
- **Dialog reachability and subscription feedback:** the feedback form scrolls independently while submit, copy, and cancel stay fixed and reachable in compact 800x640 English layouts; low-height windows show a compact update entry instead of dropping the notice; subscription busy states show a loading banner and disable schedule controls.
- **Motion and shortcut coordination:** the explicit reduced-motion preference is unioned with the system setting, and Ctrl+K is guarded while the CLI console is open to avoid background navigation.
- **Version and QA preparation:** the workspace is unified at `0.3.5` with bilingual release notes, aligned installer fallback constants, and an extended GUI QA matrix covering subscriptions, the 4x4 dot-matrix loader, traffic tooltips, long toasts, scroll safety, and compact feedback dialogs.

**简体中文**

- **双行胶囊与底部安全留白：** 底部胶囊与 Toast 最多两行自适应高度并提供完整脱敏 Tooltip，长域名导入摘要安全截断避免挤出操作按钮；设置、流量与节点页滚动区域在胶囊可见时自动追加底部安全留白。
- **弹窗可达性与订阅反馈：** 反馈表单内容独立滚动，提交、复制与取消按钮固定在滚动区外，英文紧凑 800×640 下主路径完全可达；低高度窗口显示紧凑更新入口而不丢弃通知；订阅处理中显示加载横幅并禁用定时控件。
- **动效与快捷键协调：** 应用内减少动效偏好与系统设置取并集；CLI 控制台打开时屏蔽 Ctrl+K，避免后台静默跳页。
- **版本与巡检准备：** 工作区统一升版至 `0.3.5`，配套中英双语发布说明、对齐的安装器回退常量，以及覆盖订阅管理、4×4 点阵加载器、流量悬停提示、长报错 Toast、滚动防遮挡与紧凑反馈弹窗的扩展 GUI QA 矩阵。
