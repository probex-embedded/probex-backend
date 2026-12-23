# probex-backend

[English](README.md) | 简体中文 · [架构说明](docs/ARCHITECTURE.md) · [接入指南](docs/INTEGRATION.md) · [贡献规范](CONTRIBUTING.md)

`probex-host-tools` 与 `probex-insight` 共用的无前端后端工作区，通过 Git submodule（HTTPS）引入。

## 分层架构

```text
  probex-host-tools (CLI / egui / gdbserver / MCP)     probex-insight (Tauri / WebUSB / WASM)
                         \                                /
                          \--- git submodule (HTTPS) ----/
                                         |
                                   probex-backend

Layer 4（原生宿主 I/O）：   probex-transport-native  （nusb、TCP/Unix 代理、Linux URB、HIL 测试）
Layer 3（Cortex-M 引擎）：  probex-cortex
Layer 2（会话与脚本）：     probex-core、probex-script
Layer 1（设备描述库）：     probex-targets           （HPM/RISC-V/WCH 纯数据描述，已解耦 probex-core）
Layer 0（纯叶子 crate）：   probex-proto、probex-clock、probex-flash-meta、
                            probex-step、rv32-breakpoint-step、probex-symbols、rsp、hpm-rtt
```

### 工作区 Crates（统一版本 `0.2.1`）

| 层级 | Crate | 职责 | `wasm32` |
| :---: | :--- | :--- | :---: |
| 0 | `probex-proto` | 纯协议类型与 WCH 定义（不含宿主 FFI 导入） | 支持 |
| 0 | `probex-clock` | 单调时钟与等待（原生走 `std`，`wasm32` 调浏览器 Worker 宿主导入） | 支持 |
| 0 | `probex-flash-meta` | `flash_map`、`Manifest` 以及 WCH / GD32VF103 代码 Flash 元数据 | 支持 |
| 0 | `probex-step` | 单步指令模拟规划器（支持 `thumb` / `rv32` feature 隔离） | 支持 |
| 0 | `rv32-breakpoint-step` | RV32 / XAndesPerf 指令模拟 | 支持（`--no-default-features`） |
| 0 | `probex-symbols` | 纯 ELF / DWARF / SVD 解析 | — |
| 0 | `rsp` | 纯 GDB Remote Serial Protocol 线协议编解码 | 支持 |
| 0 | `hpm-rtt` | HPMicro RISC-V 软件 RTT 实现 | 支持 |
| 1 | `probex-targets` | HPM/RISC-V 开发板、XPI 清单与 WCH 核分类表（`wch-cores.tsv`） | 支持 |
| 2 | `probex-script` | `.hpscript` 虚拟机 | 支持 |
| 2 | `probex-core` | 会话状态机、帧编解码、`TunnelTransport`、软 Flash 断点（无 `nusb`） | 支持 |
| 3 | `probex-cortex` | Cortex-M 目录、DFP/FLM 引擎、`cortex_flash`、`cortex_patch`、`cortex_points` | 支持（`bundled-catalog`） |
| 4 | `probex-transport-native` | 原生 `UsbTransport`、探针枚举、TCP/Unix 代理与实机 HIL 测试 | 仅原生 |

### 四线原始 JTAG

`Session::jtag_execute_packed` 严格按原向量发时钟。仅当目标允许多发空闲拍时，才对一条**完整向量**调用 `jtag_execute_packed_allow_idle`。传入已知初态（不确定就传 `None`）和当前探针上报的 `max_cycles`；只有能确认终态为 Run-Test/Idle 才向上补到 8 拍边界。例如 46 拍 DR 扫描可以在线上发 48 拍，返回的仍是原来的 46 位 TDO。时序敏感的操作及 cJTAG 不使用此接口。

### 共享资产

- `flashloader/`：WCH（`code_flash.c`，`#ifdef PROBEX_WCH_PACKAGE_ID` 开关保护）与 RV32 flashloader 源码及产物。
- `assets/`：`probex-cortex` 内嵌的 FLM 与目录资产。
- `tools/`、`fixtures/examples/cortex-m-attach.hpscript`：`probex-cortex` 引用的脚本与测试 fixture。
- `docs/flm-audit/page-debug-review.tsv`、`docs/stm32-sector-admission.tsv`：审核清单，由 `probex-cortex` 单测校验。

## 接入方式

```sh
git submodule add https://github.com/probex-embedded/probex-backend.git <path>
```

CI 检出请统一开启 `submodules: recursive`。所有后端修改都应提交到本仓库，再在消费方仓库 bump submodule 指针；详细步骤见 [docs/INTEGRATION.md](docs/INTEGRATION.md)。

## 本地校验

```sh
./scripts/verify.sh
```

分层规则、命名与注释规范、`wasm32` 约束见 [CONTRIBUTING.md](CONTRIBUTING.md)；关键状态机与宿主 ABI 契约见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。
