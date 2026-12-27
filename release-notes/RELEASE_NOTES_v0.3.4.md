# Weir v0.3.4 Release Notes / 发布说明

## Core Runtime & TUN Service Safety / 内核运行时与 TUN 服务安全

**English**

- **Balanced mihomo runtime defaults:** the standard core defaults to `GOGC=100` and `GOMEMLIMIT=128MiB`, while the TUN-hosted core uses `GOGC=100` and `GOMEMLIMIT=160MiB` inside a cleared allowlist environment; explicit host `GOGC`/`GOMEMLIMIT` overrides still win for the standard core.
- **Standard geodata loader:** `geodata-loader` defaults to `standard` when neither the profile nor `override.json` sets it, improving GeoIP/GeoSite lookup latency while explicit `memconservative` or other values remain respected.
- **Stale TUN service upgrade guard:** TUN enable and startup adoption reject a service whose hash or protocol version is out of date with `TUN_SERVICE_UNAVAILABLE`; service updates safely disable active TUN first, clear stale session state, and refresh alignment after completion.
- **Neutral DNS and Fake-IP baseline:** default TUN DNS keeps neutral fallback resolvers (`1.1.1.1`, `8.8.8.8`) only when missing, injects no default `nameserver-policy`, and keeps the minimal 23-entry Fake-IP filter; explicit profile or `override.json` DNS values retain full priority.

**简体中文**

- **均衡的 mihomo 运行时默认值：** 普通内核默认使用 `GOGC=100` 与 `GOMEMLIMIT=128MiB`，TUN 托管内核在清空后的最小环境白名单中使用 `GOGC=100` 与 `GOMEMLIMIT=160MiB`；普通内核仍优先尊重宿主显式设置的 `GOGC`/`GOMEMLIMIT`。
- **标准 Geodata 加载器：** 当 profile 与 `override.json` 均未配置时，`geodata-loader` 默认使用 `standard`，降低 GeoIP/GeoSite 查询延迟，同时保留用户显式配置的 `memconservative` 等取值。
- **过期 TUN 服务升级拦截：** 开启 TUN 与启动采纳阶段以既有错误码 `TUN_SERVICE_UNAVAILABLE` 拒绝哈希或协议版本不一致的旧服务；更新服务前先安全停用 TUN，完成后清理陈旧会话状态并刷新对齐结果。
- **中性 DNS 与 Fake-IP 基线：** TUN 默认 DNS 仅在缺失时使用中性回退解析器（`1.1.1.1`、`8.8.8.8`），不注入默认 `nameserver-policy`，并保持 23 项极简 Fake-IP 过滤列表；profile 或 `override.json` 的显式 DNS 配置保持最高优先级。

## Release Engineering & Signing / 发布工程与签名

**English**

- **Workspace version source of truth:** all workspace crates inherit the unified `[workspace.package]` version, installer fallback constants stay aligned with `release-pins.json`, and lockfile updates touch only the five local packages.
- **Signing and Winget preparation:** the repository documents the SignPath code-signing policy and ships a Winget manifest generator with automated tests for package metadata, checksums, and installer field matching.

**简体中文**

- **工作区版本单一真源：** 所有工作区 crate 统一继承 `[workspace.package]` 版本，安装器回退常量与 `release-pins.json` 保持对齐，锁定文件仅更新 5 个本地包版本。
- **签名与 Winget 准备：** 仓库补充 SignPath 代码签名策略，并提供附带自动化测试的 Winget 清单生成器，校验包元数据、校验和与安装器字段一致性。
