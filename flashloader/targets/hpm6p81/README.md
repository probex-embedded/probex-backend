# HPM6P81 / `hpm6p00evk` Target Profile

[English](README.md) · [Flashloader Overview](../../README.md) · [Unified Loader](../../unified/README.md) · [简体中文总览](../../README.zh-CN.md)

Target profile for the HPMicro **HPM6P81** (`hpm6p00evk`), defined by [`manifest.json`](manifest.json) and mirrored in [`unified/manifests/hpm6p81.json`](../../unified/manifests/hpm6p81.json).

## XPI NOR Configuration

| Parameter | Value | Notes |
|---|---|---|
| Target / Board | `HPM6P81` / `hpm6p00evk` | 128 KiB Core-0 ILM (`0x00000000`) + 128 KiB Core-0 DLM (`0x00200000`) |
| `expected_idcode` | `0x1000563D` | Shared HPM JTAG IDCODE guard |
| Flash XIP Base | `0x80000000` | `XPI0` memory-mapped window |
| `xpi_base` | `0xF3000000` | HPM6P81 XPI0 controller base |
| Option Words | `header = 0xFCF90001`, `option0 = 0x00000005`, `option1 = 0x00000000` | HPM6P81-specific BootROM option words |
| Shared Image | [`../../unified/hpm_xpi_flash.bin`](../../unified/hpm_xpi_flash.bin) | `4,176 B`, `sha256: 2293508c0693867bcba9170ac9d3fd10bee033082cf8e635ef52334fb6d71fdf` |
| Borrowed ILM Range | `0x00000000..0x000050A0` (`20,640 B`) | `0x1050` loader + `0x3090` workspace + `0x0FC0` stack (`sp = 0x5090`) |

---

## Historical Hardware-in-the-Loop (HIL) Benchmarks

> Fixture note: Recorded on an HPM5100EVK ProbeX connected to an HPM6P00EVK target (`4 KiB` sectors). These dated measurements motivated making two-slot ping-pong the default programming path and enabling adaptive LZ4/PackBits compression at low JTAG clocks (`<= 4 MHz`).

### 1. Serial vs Two-Slot Ping-Pong (30 MHz JTAG, 256 KiB / 64 Sectors)

| Stage | Serial | Ping-Pong | Delta |
|---|---:|---:|---:|
| Pure write time / throughput | `1.446 s` (`177.0 KiB/s`) | **`0.898 s` (`285.2 KiB/s`)** | **`+61.1%`** |
| Erase + write throughput | `175.5 KiB/s` | **`281.2 KiB/s`** | **`+60.2%`** |
| Complete erase + blank-check + write + CRC verify | `161.7 KiB/s` | **`247.4 KiB/s`** | **`+53.0%`** |

### 2. Low-Clock Compression Crossover (1–12 MHz JTAG, 64 KiB Sparse Firmware, KiB/s)

Wire payload compressed from `65,536 B` down to `17,280 B` (PackBits, `26.37%`) and `16,784 B` (LZ4, `25.61%`).

| JTAG Clock | Serial | Raw Ping-Pong | PackBits Ping-Pong | LZ4 Ping-Pong |
|---:|---:|---:|---:|---:|
| `1 MHz` | 46.5 | 65.6 | 175.1 | **180.3** |
| `2 MHz` | 76.0 | 124.1 | **263.1** | 261.3 |
| `3 MHz` | 95.1 | 175.8 | **268.5** | 267.5 |
| `4 MHz` | 110.0 | 224.8 | **272.6** | 271.1 |
| `5–12 MHz` | 120.0–155.2 | 262.7–275.0 | 269.2–279.0 | **270.0–277.7** |

At `>= 5 MHz`, raw two-slot ping-pong already saturates target NOR programming speed (`~275–285 KiB/s`). Adaptive compression is therefore gated to `<= 4 MHz` clocks with a `>= 25%` size reduction threshold.
