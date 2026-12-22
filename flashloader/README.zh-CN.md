# HPM XPI NOR Flashloader

参见[芯片支持表、Flash Bank 选择及 XPI1 配置](../docs/flash-support.zh-CN.md).

[English](README.md) | [简体中文](README.zh-CN.md) · [← 上位机工作区](../README.zh-CN.md)

面向先楫（HPMicro）XPI NOR Flash 的目标机驻留式高速烧录引擎，由 `probex-core`、`probex-cli`、`probex-gdbserver` 与 `probex-mcp` 统一调用。

![HPM XPI NOR Flashloader 三层架构图](flashloader-architecture.svg)

## 三层职责边界

1. **上位机层（`probex-core` / `probex-gdbserver` / `probex-cli` / `probex-mcp`）**：负责芯片 Manifest 匹配、ELF/HEX/BIN 镜像解析、稀疏扇区合并、目标 RAM 与核心寄存器备份恢复、擦除后全 `0xFF` 查空、CRC-32 校验、回滚日志与整体事务策略。
2. **探针固件层**：保持芯片无关（Target-Neutral），仅通过 ProbeX USB V2.0 提供 JTAG/cJTAG SBA 内存读写、RISC-V Abstract 寄存器访问以及停核/恢复控制，严禁在固件端硬编码具体芯片的 XPI 控制逻辑。
3. **目标 RAM 加载器（`unified/hpm_xpi_flash.bin`）**：位置无关的 RV32 目标代码，上传至目标核 Core-0 ILM 运行，直接调用片上 BootROM XPI NOR API，并在执行前后维护 Cache 一致性，通过 `ebreak` 返回执行状态。

## 目录结构

| 路径 | 内容说明 |
|---|---|
| [`unified/`](unified/) | 单一复用位置无关加载器源码（[`loader.c`](unified/loader.c)、[`func_table.S`](unified/func_table.S)、[`CMakeLists.txt`](unified/CMakeLists.txt)）、编译镜像（`hpm_xpi_flash.bin`，**4,176 B**）及 SoC 运行时 Manifest（[English](unified/README.md) · [简体中文](unified/README.zh-CN.md)） |
| [`unified/manifests/`](unified/manifests/) | [`hpm5151.json`](unified/manifests/hpm5151.json)、[`hpm6880.json`](unified/manifests/hpm6880.json)、[`hpm6p81.json`](unified/manifests/hpm6p81.json) 运行时参数配置（共用同一二进制镜像，仅传入各自 XPI 基址与配置字） |
| [`include/`](include/) | 上位机与加载器共用的 C ABI 头文件 |
| [`runtime/`](runtime/) | 轻量级 Flash 断点与 XIP 辅助运行时镜像（[`hpm_tiny_flash.bin`](runtime/hpm_tiny_flash.bin)，**646 B**）及 [`manifest.json`](runtime/manifest.json) |
| [`targets/`](targets/) | [HPM5151](targets/hpm5151/README.md)、[HPM6880](targets/hpm6880/README.md) 与 [HPM6P81](targets/hpm6p81/README.md) 芯片 Profile 参数与验证说明 |

## ABI 头文件索引（`include/`）

| 头文件 | 作用 |
|---|---|
| [`probex_flashloader_abi.h`](include/probex_flashloader_abi.h) | 160 字节标准邮箱结构（`magic = 0x414C4650` `"PFLA"`）、命令/状态/结果码以及校验模式定义（`CRC-32/ISO-HDLC`、`SHA-256`、逐字节比对） |
| [`probex_flashloader_pipeline.h`](include/probex_flashloader_pipeline.h) | 64 字节双缓冲 Ping-Pong 控制块（`magic = 0x474E4950` `"PING"`），支持 BootROM 烧录槽 A 的同时通过 SBA 并行填充槽 B |
| [`probex_flashloader_compression.h`](include/probex_flashloader_compression.h) | 80 字节压缩 Ping-Pong 控制块（`magic = 0x43504950` `"CPIP"`），支持 Raw（`0`）、PackBits（`1`）与 LZ4-Block（`2`）解压缩烧录 |
| [`probex_flashloader_erase.h`](include/probex_flashloader_erase.h) | 整块擦除对齐判断辅助头（`probex_flashloader_has_complete_block`） |
| [`probex_flashloader_runtime.h`](include/probex_flashloader_runtime.h) | 304 字节运行时导出 ABI（`magic = 0x31585046` `"FPX1"`），在 `flash_init` 后导出 ROM/驱动版本、XPI 控制器元数据、BootROM 函数指针及 256 字节 `nor_config` |

## 目标机调用契约与上下文保护

在执行任何 Flash 操作时，`probex-core`（`session/flashloader/mod.rs` 与 `session/flash.rs`）严格按以下步骤执行：

1. **校验镜像完整性**：比对二进制 SHA-256 与 Manifest 记录（`hpm_xpi_flash.bin` 当前摘要为 `2293508c0693867bcba9170ac9d3fd10bee033082cf8e635ef52334fb6d71fdf`）。
2. **完整现场备份**：暂停 Hart 0，备份借用的 `0x00000000..0x000050A0`（**20,640 B**）ILM 区间，以及将会修改的通用寄存器、`dpc`、`mstatus` 与 `fcsr`。
3. **函数表跳转与 `ebreak` 完成信号**：
   - 将函数参数写入 `a0..a7`（`0x100A..0x1011`）。
   - 将 `ra`（`0x1001`）设为对应入口 `completion_offset`（紧随 `jal <fn>` 之后的 `ebreak` 指令地址）。
   - 设置栈指针 `sp`（`0x1002`）为 `0x00005090`，将 `dpc`（`0x07B1`）设为入口偏移。
   - 恢复核心运行并等待其命中 `ebreak` 重新进入 Debug Mode，从 `a0` 读取返回值。
4. **强制反初始化与现场恢复**：无论成功或失败均调用 `flash_deinit`（`0x24`），由加载器失效过期 Cache 并恢复原始 `mcache_ctl`（及 HPM6200 BootROM `0x56010000` 下的 FPU 状态），随后上位机回填备份的 ILM 内存与寄存器。

> [!NOTE]
> `probex-gdbserver` 与 `.hpscript` 目标脚本通过 `PROBEX_ConfigureFlash(base, controller, header, option0, option1)` 向运行时声明 XPI 配置参数，再统一交由 `probex-core` 完成 Flash 事务执行。

## 内置产物校验信息

```text
unified/hpm_xpi_flash.bin   4,176 bytes   sha256: 2293508c0693867bcba9170ac9d3fd10bee033082cf8e635ef52334fb6d71fdf
runtime/hpm_tiny_flash.bin    646 bytes   sha256: 6a48c533ecbd7333d12004eebcf9c118cb899531647d74283c647006928204c1
```

完整的函数表偏移、ISA 约束（`rv32imafc_zicsr_zifencei`，禁用 B 扩展指令）以及 CMake 编译方法请参阅 [unified/README.zh-CN.md](unified/README.zh-CN.md)。
