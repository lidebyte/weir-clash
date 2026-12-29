# Weir v0.3.6 Release Notes / 发布说明

## TUN Reliability & Error Reporting / TUN 稳定性与错误反馈

**English**

- **TUN core naming and missing-component guidance:** installing or updating the TUN virtual NIC service now stages the bundled core as `weir-mihomo.exe`, matching the service's expected core name and eliminating `os error 2` startup failures. Missing TUN components now report the exact `bin/...` file, guide the user to check antivirus quarantine or re-extract/reinstall the complete package, and surface a one-click "Update service" action when the service core is missing.
- **Click-to-copy redacted errors:** error toasts and bottom error capsules can now be clicked to copy a complete, redacted report containing the version and short SHA, title, full error message, and error code, with in-place "Copied" feedback and no duplicate toast.

**简体中文**

- **TUN 核心命名与缺失组件引导：** 新装或更新 TUN 虚拟网卡服务时，核心文件统一暂存为 `weir-mihomo.exe`，与服务端预期名称一致，根治 `os error 2` 启动失败。缺失 TUN 组件时会明确提示具体的 `bin/...` 文件，引导用户检查杀毒软件隔离区或重新解压/重新安装完整包，并在服务缺少可信核心时提供「更新服务」一键引导。
- **点击一键复制脱敏报错：** 右上角错误 Toast 与底部错误胶囊现支持点击复制完整脱敏报错，包含版本与短 SHA、标题、完整错误信息和错误码，并原地显示「已复制」反馈，不会新增重复 Toast。
