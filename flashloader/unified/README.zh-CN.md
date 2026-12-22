# Unified HPM XPI NOR Flashloader（统一可复用加载器）

[English](README.md) | [简体中文](README.zh-CN.md) · [← Flashloader 总览](../README.zh-CN.md)

单一位置无关 RV32 XPI NOR 烧录加载器（`hpm_xpi_flash.bin`），在全系列先楫芯片上复用同一份二进制镜像。各芯片独有的 Flash 基址、XPI 控制器基址与 Option Words 均在 `flash_init` 调用时通过参数注入，无需为每块开发板单独编译二进制。

## 函数跳转表（[`func_table.S`](func_table.S)）

`.func_table` 段中每个入口由 4 字节 `jal <fn>` 紧接 2 字节压缩指令 `c.ebreak` 构成（**每项步长 6 字节**）。上位机把 `ra` 设为 `entry + 0x04`，等待核命中 `ebreak` 返回 Debug Mode 即可获取 `a0` 返回值。

| 入口偏移 | 完成偏移 | C 符号（[`loader.c`](loader.c)） | 功能说明 |
|---:|---:|---|---|
| `0x00` | `0x04` | `flash_init(flash_base, header, opt0, opt1, xpi_base)` | 写回并临时关闭 D-Cache，初始化 XPI NOR，归一化非读时钟 |
| `0x06` | `0x0A` | `flash_erase(flash_base, addr, size)` | 前置零碎扇区擦除 + BootROM 整块擦除 + 尾部零碎扇区擦除 |
| `0x0C` | `0x10` | `flash_program(flash_base, addr, data_ptr, size)` | 串行从目标 RAM 缓冲区向 Flash 写入数据 |
| `0x12` | `0x16` | `flash_read(flash_base, addr, out_ptr, size)` | 通过 BootROM XPI NOR 接口读出数据至目标 RAM |
| `0x18` | `0x1C` | `flash_get_info(flash_base, info_out)` | 写入 16 字节 `hpm_flash_info_t`（总容量、页、扇区与块大小） |
| `0x1E` | `0x22` | `flash_erase_chip(flash_base)` | 整片擦除（`rom_xpi_nor_erase_chip`） |
| `0x24` | `0x28` | `flash_deinit()` | 强制清理：失效过期 Cache 并恢复原 `mcache_ctl` 及 HPM6200 FPU 上下文 |
| `0x2A` | `0x2E` | `flash_verify_checksum(flash_base, addr, size, crc_out)` | 片上本地计算 CRC-32/ISO-HDLC 摘要（`0xEDB88320`，初始/异或 `0xFFFFFFFF`） |
| `0x30` | `0x34` | `flash_program_ping_pong(...)` | 双缓冲区 A/B 异步流水线写入（[`probex_flashloader_pipeline.h`](../include/probex_flashloader_pipeline.h)） |
| `0x36` | `0x3A` | `flash_program_ping_pong_compressed(...)` | 双缓冲区压缩写入，支持 Raw / PackBits / LZ4-Block（[`probex_flashloader_compression.h`](../include/probex_flashloader_compression.h)） |
| `0x3C` | `0x40` | `flash_recover_erase(...)` | Wait-busy 候选恢复入口（仅用于诊断，不替代完整 BootROM 擦除恢复） |
| `0x42` | `0x46` | `flash_read_jedec_id(...)` | 扩展 SPI 模式下读取 JEDEC ID（`0x9F`）与芯片 UID（`0x4B` / `0x90`）并恢复 XPI 配置 |
| `0x48` | `0x4C` | `flash_read_sfdp(...)` | 发送 `0x5A` + 24 位地址 + 8 dummy 读取 SFDP 表并恢复 XPI 配置 |
| `0x4E` | `0x52` | `flash_export_runtime(out, capacity)` | 导出 304 字节 [`probex_flash_runtime_t`](../include/probex_flashloader_runtime.h) 运行时快照 |

## ILM 内存布局（Core-0 ILM 共借用 20,640 B）

```text
0x00000000 .. 0x00001050   4,176 B   hpm_xpi_flash.bin（PIC 可执行代码 + .flash_algo.data）
0x00001050 .. 0x000040E0  12,432 B   共享工作区（0x3090 B）
                                       压缩模式布局：80 B 控制块 + 2×4,128 B 编码槽 + 4,096 B 解码区
0x000040E0 .. 0x000050A0   4,032 B   加载器专用栈（0x0FC0 B，初始 sp = 0x00005090）
```

## 内置 Manifest 配置（`manifests/`）

| Manifest 文件 | 芯片 / 参考板 | `expected_idcode` | `xpi_base` | `config_header` / `option0` / `option1` |
|---|---|---|---|---|
| [`manifests/hpm5151.json`](manifests/hpm5151.json) | `HPM5151` / `hpm5100evk` | `0x1000563d` | `0xF00E0000` | `0xFCF90002` / `0x5` / `0x1000` |
| [`manifests/hpm6880.json`](manifests/hpm6880.json) | `HPM6880` / `hpm6800evk` | `0x1000563d` | `0xF3000000` | `0xFCF90001` / `0x7` / `0x0` |
| [`manifests/hpm6p81.json`](manifests/hpm6p81.json) | `HPM6P81` / `hpm6p00evk` | `0x1000563d` | `0xF3000000` | `0xFCF90001` / `0x5` / `0x0` |

## 编译要求与指令集约束

[`CMakeLists.txt`](CMakeLists.txt) 以 `hpm5100evk` 为基准 SDK 环境编译，并强制约束：
- `-fpic -Os -march=rv32imafc_zicsr_zifencei` 与 `-mabi=ilp32f`
- **严格禁止生成 RISC-V B 扩展指令（`Zba`、`Zbb`、`Zbc`、`Zbs`）**，保证全系 HPM 内核通用

```sh
HPM_SDK_TOOLCHAIN_VARIANT=gcc \
GNURISCV_TOOLCHAIN_PATH=/path/to/riscv-toolchain \
cmake -S ./flashloader/unified -B build/unified-flashloader \
  -DBOARD=hpm5100evk -DHPM_BUILD_TYPE=ram -DHPM_SDK_BASE=/path/to/hpm_sdk
cmake --build build/unified-flashloader -j
```

> [!IMPORTANT]
> 仓库内置的 [`hpm_xpi_flash.bin`](hpm_xpi_flash.bin)（`sha256: 2293508c0693867bcba9170ac9d3fd10bee033082cf8e635ef52334fb6d71fdf`）与各 `manifests/*.json` 必须保持 SHA-256 严格一致；`probex-core` 单测与运行时均会在加载前强制校验摘要。
