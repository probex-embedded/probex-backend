# HPM6880 / `hpm6800evk` Target Profile

[English](README.md) · [Flashloader Overview](../../README.md) · [Unified Loader](../../unified/README.md) · [简体中文总览](../../README.zh-CN.md)

Target profile for the HPMicro **HPM6880** (`hpm6800evk`), defined by [`manifest.json`](manifest.json) and mirrored in [`unified/manifests/hpm6880.json`](../../unified/manifests/hpm6880.json).

## XPI NOR Configuration

| Parameter | Value | Notes |
|---|---|---|
| Target / Board | `HPM6880` / `hpm6800evk` | Attached target board (distinct from HPM53xx ProbeX hardware) |
| `expected_idcode` | `0x1000563D` | Shared with HPM5151/HPM6P81 — do not rely on IDCODE alone for profile selection |
| Flash XIP Base | `0x80000000` | `XPI0` memory-mapped window |
| `xpi_base` | `0xF3000000` | HPM6880 XPI0 controller base (differs from HPM5151 `0xF00E0000`) |
| Option Words | `header = 0xFCF90001`, `option0 = 0x00000007`, `option1 = 0x00000000` | HPM6880-specific BootROM option words |
| Shared Image | [`../../unified/hpm_xpi_flash.bin`](../../unified/hpm_xpi_flash.bin) | `4,176 B`, `sha256: 2293508c0693867bcba9170ac9d3fd10bee033082cf8e635ef52334fb6d71fdf` |
| Borrowed ILM Range | `0x00000000..0x000050A0` (`20,640 B`) | `0x1050` loader + `0x3090` workspace + `0x0FC0` stack (`sp = 0x5090`) |

> [!WARNING]
> Applying HPM5151 XPI parameters (`0xF00E0000` / `0xFCF90002`) to an HPM6880 target will hang inside BootROM XPI initialization. Always select the `hpm6880` profile or supply explicit HPM6880 parameters via `PROBEX_ConfigureFlash`.
