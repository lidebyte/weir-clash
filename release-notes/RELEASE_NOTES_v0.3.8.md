# Weir v0.3.8 Release Notes / 发布说明

## Performance & Interaction / 性能与交互体验

**English**

- **Lower-allocation rendering and live rate charts:** render observability and live rate chart switching now use version-keyed zero-copy snapshots and fixed-capacity ring buffers, reducing allocations in visible state.
- **Out-of-order protection and guarded actions:** optimistic mode, node, and proxy operations now carry request sequence numbers to prevent stale out-of-order rollbacks, and subscription and whitelist buttons reject duplicate clicks while an action is pending.
- **Accurate error copying and localized `/quit`:** the bottom error capsule copies the real error category and exact error code, and `/quit` closes the console window using its localized title.

**简体中文**

- **更低分配的渲染与实时速率图：** 渲染观测与实时速率图切换改为版本号零拷贝快照与固定容量环形缓冲，降低可见态内存分配。
- **乐观操作防错序与按钮防连点：** 模式、节点、代理等乐观操作引入请求序号，避免过期请求触发错序回滚；订阅与白名单按钮在操作进行中拒绝重复点击。
- **精确错误复制与本地化 `/quit`：** 底部错误胶囊按真实错误类别与精确错误码复制；`/quit` 按控制台本地化窗口标题关闭窗口。

## Update Reliability & Security / 更新链路可靠性与安全

**English**

- **Safer full-package update handoff:** before handing off a full-package update, Weir stops the TUN service in order and includes all three TUN components in the termination check, reducing rollback risk from file locks.
- **Detached Minisign verification:** the production verification chain now supports detached Minisign signature verification for release assets.
- **Single-source preferences and update thread recovery:** preference settings load from a single source, and background update thread initialization failures now retry with backoff until healthy.

**简体中文**

- **整包更新交接更稳妥：** 整包更新交接前有序停止 TUN 服务，并将 TUN 三件套纳入终止检查，降低文件占用导致的回滚概率。
- **资产 detached Minisign 验签：** 生产校验链支持对发布资产执行 detached Minisign 验签。
- **偏好设置单源与更新线程自愈：** 偏好设置统一从单一来源加载，后台更新线程初始化受阻时改为退避重试直至恢复。

## Redaction, Core & System Boundaries / 脱敏、核心与系统边界加固

**English**

- **Unified redaction and core log coverage:** redaction rules are consolidated into a single contract source with coverage for JSON quoted keys, proxy URIs, SIDs, and paths; TUN service core logs apply the same redaction.
- **Shared protocol and Base64 handling:** protocol encoding/decoding and Base64 handling are now unified in a single source.
- **AI route state rollback and backup refresh:** failed AI route state persistence rolls back automatically, and repeated bindings refresh the backup on demand.
- **Fingerprint migration and bounded resources:** local subscription migration now follows content fingerprints for smooth upgrades, whitelist paths are measured in UTF-16 units, and RPC responses enforce a bounded upper limit.
- **Child process and boundary hardening:** core/CLI and TUN child process environments use tighter allowlists, the installer enforces a strict core-name whitelist, Unix socket permissions are restricted, and `kode-bridge`/`sysproxy` boundaries are hardened; default browser opening now uses native `ShellExecuteW`.

**简体中文**

- **脱敏规则单源与核心日志覆盖：** 脱敏规则收敛至单一契约源，并补齐 JSON 引号键、代理 URI、SID 与路径覆盖；TUN 服务核心日志同步应用脱敏。
- **协议与 Base64 单源：** 协议编解码与 Base64 处理统一至单一来源。
- **AI 路由状态回滚与备份刷新：** AI 路由状态落盘失败时自动回滚，重复绑定按需刷新备份。
- **内容指纹迁移与有界资源：** 本地订阅按内容指纹平滑迁移，白名单路径改按 UTF-16 计量，RPC 响应增加有界上限。
- **子进程与系统边界加固：** 核心/CLI 与 TUN 子进程环境收紧为白名单，安装器强制核心名白名单，收紧 Unix socket 权限与 `kode-bridge`/`sysproxy` 边界；默认浏览器打开改用原生 `ShellExecuteW`。
