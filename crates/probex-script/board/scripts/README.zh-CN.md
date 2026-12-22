# HPM 目标板初始化脚本（`.hpscript`）

[English](README.md) | [简体中文](README.zh-CN.md) · [完整 `.hpscript` 使用指南](../../../../docs/hpscript.zh-CN.md) · [← 上位机工具工作区](../../../../README.zh-CN.md)

`probex-gdbserver` 内置的安全、资源受限型类 C 目标初始化与生命周期脚本引擎。通过 `.hpscript`，开发者无需依赖外部 OpenOCD Tcl 解释器或本地动态库，即可完成目标时钟、复位序列、XPI NOR Flash 参数配置、自定义 CSR 暴露与内存调试钩子定制。

## 目录内容

| 项目 | 说明 |
|---|---|
| 顶层 `*.hpscript`（28 个文件） | 从 HPM SDK 转换而来的板级基础初始化脚本 |
| [`targets/`](targets/)（`27` 个 `.hpscript` 文件） | **Board + SoC 组合脚本**（推荐用于完整联调，包含 XPI 参数、CSR 暴露与多核释放逻辑） |
| [`manifest.json`](manifest.json) | 原始 SDK CFG 元信息、SHA-256 摘要及 Flash 声明记录 |
| [`../hpscript-api.hpscript`](../hpscript-api.hpscript) | 全部内置 `PROBEX_*` API 的可选 C 原型声明文件（运行时已默认预声明） |

## 配合 `probex-gdbserver` 快速使用

通过 `--script` 加载 `.hpscript`。如需只传脚本路径即可启动，在脚本首行声明目标。

```c
// probex-target: hpm6p00evk jtag 1000000
```

声明依次填写目录中的板卡名或无歧义的芯片型号、可选调试接口和可选时钟（Hz）。命令行接口和时钟参数优先。若同时指定 `--device`，两处必须指向同一板卡。目录中同名且内容未修改的随附脚本也会选中对应板卡。其余脚本可以显式指定设备。

```sh
probex-gdbserver \
  --device hpm6p00evk \
  --hart 0 \
  --harts 0 \
  --transport jtag \
  --clock-hz 25000000 \
  --script ./crates/probex-script/board/scripts/targets/hpm6p00evk.hpscript
```

- 服务开始监听后会输出 `target remote HOST:PORT`。首个 GDB 客户端连入时，按顺序触发 `InitEMU` → `ConfigTargetSettings` → 连接目标 → `InitTarget` / `SetupTarget` → `AfterHalt`。
- 在 GDB 中执行 `monitor reset init` 会触发 `PROBEX_ResetInit()` 以执行额外的外设时钟或 SDRAM 初始化。
- 双核目标（如 `hpm6e00evk`）默认启用目录中声明的两个 hart。需要限制调试范围时，可显式指定 `--hart` 和 `--harts`。多核模式禁用软件断点，以免修改多个 hart 共用的指令内存。

---

## 生命周期回调函数（Hooks）

所有回调函数的返回值类型必须为 `int`（`>= 0` 表示成功，`< 0` 表示出错并中止当前流程）。除内存钩子接收 3 个整数参数外，其余回调均为 `void` 参数。

| 阶段 | 回调函数名 | 执行约束与说明 |
|---|---|---|
| 连接前 | `InitEMU(void)` | 在连接探针前执行；**严禁发起任何目标通信** |
| 连接前 | `ConfigTargetSettings(void)` | 在连接探针前执行；唯一允许调用 `PROBEX_ExposeCSR` 与 `PROBEX_DeclareFlashBank` 的钩子；**严禁发起目标通信** |
| 连接建立 | `InitTarget(void)` | 可选的自定义目标连接 / DTM 初始化 |
| 连接建立 | `SetupTarget(void)` | 首个 GDB 客户端连入时执行主初始化与 `PROBEX_ConfigureFlash(...)` 注册 |
| 复位流程 | `BeforeResetTarget(void)` | 目标复位前触发 |
| 复位流程 | `ResetTarget(void)` | 自定义复位序列（覆盖默认复位行为）；返回时必须保持目标处于 halted 状态 |
| 复位流程 | `AfterResetTarget(void)` | 目标复位后触发；返回时必须保持目标处于 halted 状态 |
| 复位流程 | `PROBEX_ResetInit(void)` | GDB 执行 `monitor reset init` 时触发（用于时钟 / SDRAM 初始化） |
| 运行控制 | `AfterHalt(void)` | 目标停核后触发 |
| 运行控制 | `BeforeGo(void)` | 目标恢复运行（`continue`/`step`）前立即触发 |
| 运行控制 | `OnDisconnectTarget(void)` | 调试端断开释放会话前触发 |
| Flash 烧录 | `HandleBeforeFlashProg(void)` | `vFlashDone` 烧录前触发；要求目标处于 halted 状态 |
| Flash 烧录 | `HandleAfterFlashProg(void)` | Flash 烧录完成后触发（失败清理路径也会尝试调用）；要求目标处于 halted 状态 |
| 内存访问 | `HandleBeforeMemAccessRead(U32 addr, U32 len, U32 flags)` | GDB 读内存前触发；要求 halted；**禁止嵌套调用 `PROBEX_MEM_*`** |
| 内存访问 | `HandleAfterMemAccessRead(U32 addr, U32 len, U32 flags)` | GDB 读内存后触发；要求 halted；**禁止嵌套调用 `PROBEX_MEM_*`** |
| 内存访问 | `HandleBeforeMemAccessWrite(U32 addr, U32 len, U32 flags)` | GDB 写内存前触发；要求 halted；**禁止嵌套调用 `PROBEX_MEM_*`** |
| 内存访问 | `HandleAfterMemAccessWrite(U32 addr, U32 len, U32 flags)` | GDB 写内存后触发；要求 halted；**禁止嵌套调用 `PROBEX_MEM_*`** |

---

## 内置 `PROBEX_*` API 参考手册

所有内置函数均位于 `PROBEX_` 命名空间并自动预声明（无需 `#include`；完整原型见 [`../hpscript-api.hpscript`](../hpscript-api.hpscript)）。

### 内存读写与临时保护

| API 函数 | 签名 / 参数 | 功能说明 |
|---|---|---|
| `PROBEX_MEM_ReadU8` / `U16` / `U32` | `(U32 address)` → `U8` / `U16` / `U32` | 读取目标内存（8 / 16 / 32 位） |
| `PROBEX_MEM_WriteU8` / `U16` / `U32` | `(U32 address, value)` → `int` | 写入目标内存（`U8` / `U16` / `U32`） |
| `PROBEX_MEM_Preserve` | `(U32 address, U32 bytes)` → `int` 句柄 | 备份目标 RAM 区间（单次钩子累计上限 **64 KiB**） |
| `PROBEX_MEM_Restore` | `(int handle)` → `int` | 恢复由 `PROBEX_MEM_Preserve` 备份的数据（句柄仅限当前钩子有效） |
| `PROBEX_MEM_Fill` | `(U32 address, U32 bytes, U8 value)` → `int` | 使用固定字节填充目标 RAM 区间 |

### 目标、复位与 Hart 控制

| API 函数 | 签名 / 参数 | 功能说明 |
|---|---|---|
| `PROBEX_TARGET_Halt` | `(void)` → `int` | 暂停当前活动 Hart |
| `PROBEX_TARGET_IsHalted` | `(void)` → `int` | 查询当前 Hart 是否处于 halted（非零为已暂停） |
| `PROBEX_ResetHalt` | `(void)` → `int` | 执行 NDM / Hart 复位并确认停核 |
| `PROBEX_SelectHart` | `(U32 hart)` → `int` | 切换当前活动 Hart 编号 |
| `PROBEX_Hart` / `PROBEX_HartCount` | `(void)` → `int` | 获取当前 Hart 编号 / 已声明 Hart 总数 |
| `PROBEX_ReadRegister` | `(U32 number)` → `U32` | 按 GDB 寄存器编号读取寄存器 |
| `PROBEX_WriteRegister` | `(U32 number, U32 value)` → `int` | 按 GDB 寄存器编号写入寄存器 |

### JTAG 与 RISC-V DMI 接口

| API 函数 | 签名 / 参数 | 功能说明 |
|---|---|---|
| `PROBEX_TIF_SetSpeed` | `(U32 khz)` → `int` | 在当前会话租约下重设 JTAG / cJTAG 时钟频率 |
| `PROBEX_JTAG_Reset` | `(void)` → `int` | 发送 5 个 `TMS=1` 时钟并回到 Idle 状态 |
| `PROBEX_JTAG_Write` | `(U32 tms, U32 tdi, U32 bits)` → `int` | 发送 1–64 bit 原始 JTAG 向量（低位优先） |
| `PROBEX_JTAG_WriteClocks` | `(U32 bits)` → `int` | 产生 1–64 个空闲 TCK 时钟 |
| `PROBEX_JTAG_Transfer` | `(U32 tms, U32 tdi, U32 bits)` → `U32` | 执行原始扫描并返回 TDO 采集值（建议单次 `<= 32` bit） |
| `PROBEX_DMI_Read` / `PROBEX_DMI_Write` | `(U32 address [, U32 value])` | 单字直接读写 RISC-V DMI 寄存器 |
| `PROBEX_RISCV_DMI_AutodetectDMISettings` | `(void)` → `int` | 自动探测 DTM 地址位宽与所需 Idle 周期 |
| `PROBEX_RISCV_DMI_SetDMISettings` | `(U32 abits, U32 idle, U32 timeout_ms)` → `int` | 显式设置 DMI 参数（`abits`: `1..30`，`idle`: `0..255`，`timeout_ms`: `1..5000`） |
| `PROBEX_RISCV_DMI_ClearState` | `(int abort_pending)` → `int` | 清除 DMI 粘滞错误标志，并可选中止挂起访问 |
| `PROBEX_RISCV_DMI_ReadReg` | `(U32 address, U32 *output)` → `int` | 读取 DMI 到指针变量（失败返回 `-1` 一般错、`-2` 超时、`-3` 异常中止） |
| `PROBEX_RISCV_DMI_WriteReg` | `(U32 address, U32 value)` → `int` | 写入 DMI 寄存器（失败返回 `-1` / `-2` / `-3`） |
| `PROBEX_RISCV_DMI_ReadRegMultiple` / `WriteRegMultiple` | `(U32 address, U32 *buf / const U32 *buf, U32 count)` → `int` | 重复批量读写同一 DMI 地址（访问硬件前整块校验缓冲区合法性） |

### Flash 配置、CSR 暴露与诊断工具

| API 函数 | 签名 / 参数 | 功能说明 |
|---|---|---|
| `PROBEX_ConfigureFlash` | `(U32 base, U32 controller, [U32 header,] U32 opt0, U32 opt1)` → `int` | 绑定统一 XPI NOR Flashloader 参数（4 参匹配 Manifest / 5 参显式传入 Header） |
| `PROBEX_DeclareFlashBank` | `(U32 base, U32 bytes, U32 block_size)` → `int` | 注册自定义 GDB Flash Bank 几何信息（仅限 `ConfigTargetSettings`） |
| `PROBEX_ExposeCSR` | `(U32 csr_address)` → `int` | 向 GDB Target XML 暴露 12 位 CSR 寄存器（仅限 `ConfigTargetSettings`） |
| `PROBEX_GetTime` | `(void)` → `int` | 返回会话已运行时间（毫秒） |
| `PROBEX_SYS_Sleep` | `(int milliseconds)` → `int` | 有界延时（单次上限 `5,000 ms`，单钩子累计上限 `10,000 ms`） |
| `PROBEX_SYS_Report` / `PROBEX_SYS_Report1` | `(const char *text [, int value])` → `int` | 向 `probex-gdbserver` 日志输出诊断信息（单钩子上限 `1 MiB`） |
| `PROBEX_Abort` | `(int code)` → `int` | 以指定错误码立即中止当前钩子 |

---

## 语言子集与沙箱安全限制

HPScript 由内存中的纯 Rust 解释器（`script_lang.rs` + `script.rs`）执行，脚本**绝对不会**编译或作为宿主机器码执行。

### 支持的类 C 语法
- **数据类型**：`int`、`unsigned`、`I32`/`U32`/`I16`/`U16`/`I8`/`U8`、`char`/`short`/`long`、`void` 辅助函数、单级指针（`U32 *p`、`const U32 *p`、`U32 *const p`、`const char *`）、具名/匿名 `enum` 枚举，以及定长数组（`1..1024` 元素）。
- **生命周期与持久性**：全局变量与 `static` 局部变量在单次调试器会话生命周期内持续保留状态；自动局部变量离开作用域即销毁，返回局部变量指针会在预检/运行时被拦截。
- **控制流**：`if`/`else`、`switch`/`case`/`default`（支持贯穿 fallthrough）、`for`、`while`、`do`/`while`、`break`、`continue`、`return`、强制类型转换、`sizeof`、函数前置声明与有界递归。
- **严格静态预检（Preflight）**：未定义变量/函数、与内置原型冲突的 `PROBEX_*` 声明、丢弃 `const` 限定符的赋值/强转、`JLINK_*` 调用及传统 Trace 钩子（`OnTrace*`、`SWO_*`、`StartETM*`）即使位于死分支（dead branch）也会在连接前被直接拒绝。
- **明确不支持的特性**：C 预处理器（`#include`、`#define`）、`struct`/`union`、`goto` 以及任意外部 FFI 调用。

### 资源与安全配额

| 资源项 | 硬性限制 |
|---|---|
| 脚本文件大小上限 | `256 KiB`（`262,144` 字节），强制要求 `.hpscript` 后缀 |
| 单次钩子指令预算 | `100,000` 条解释器指令 |
| 单次钩子运行墙钟超时 | `15` 秒 |
| 单次钩子硬件 API 调用次数 | `10,000` 次 |
| `PROBEX_SYS_Sleep` 延时预算 | 单次最高 `5,000 ms` / 单钩子累计最高 `10,000 ms` |
| `PROBEX_MEM_Preserve` 保护容量 | 单钩子最高 `64 KiB` |
| 数组长度 / 总存储单元上限 | 单数组 `1..1024` 元素 / 总存储 `16,384` Cells |
| 语法树与函数调用嵌套深度 | `64` 层 |
| `PROBEX_SYS_Report*` 日志输出 | 单钩子最高 `1 MiB`（`1,048,576` 字节） |

---

## 最小可用示例

```c
static int s_halt_count = 0;

int ResetTarget(void) {
  PROBEX_ResetHalt();
  PROBEX_SYS_Sleep(1);
  PROBEX_TARGET_Halt();
  return 0;
}

int SetupTarget(void) {
  // Flash 窗口 0x80000000，XPI0 0xF3000000，BootROM 配置字
  PROBEX_ConfigureFlash(0x80000000, 0xF3000000, 0xfcf90002, 0x5, 0x1000);
  if (ResetTarget() < 0) return -1;
  return 0;
}

int PROBEX_ResetInit(void) {
  if (ResetTarget() < 0) return -1;
  // 下载至 SRAM/SDRAM 前开启外设时钟
  PROBEX_MEM_WriteU32(0xf4000800, 0xffffffff);
  return 0;
}

int AfterHalt(void) {
  s_halt_count += 1;
  PROBEX_SYS_Report1("target halted, count = ", s_halt_count);
  return 0;
}
```

## 离线验证脚本与解析器

```sh
cargo test --locked -p probex-script --lib
```
