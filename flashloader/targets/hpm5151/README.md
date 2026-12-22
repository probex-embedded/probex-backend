# HPM5151 / `hpm5100evk` Target Profile

[English](README.md) · [Flashloader Overview](../../README.md) · [Unified Loader](../../unified/README.md) · [简体中文总览](../../README.zh-CN.md)

Target profile for the HPMicro **HPM5151** (`hpm5100evk`), defined by [`manifest.json`](manifest.json) and mirrored in [`unified/manifests/hpm5151.json`](../../unified/manifests/hpm5151.json).

## XPI NOR Configuration

| Parameter | Value | Notes |
|---|---|---|
| Target / Board | `HPM5151` / `hpm5100evk` | 32-bit RV32 core (`xlen_bytes = 4`) |
| `expected_idcode` | `0x1000563D` | Shared HPM JTAG IDCODE guard (not unique across HPM parts) |
| Flash XIP Base | `0x80000000` | `XPI0` memory-mapped window |
| `xpi_base` | `0xF00E0000` | HPM5151 XPI0 controller base |
| Option Words | `header = 0xFCF90002`, `option0 = 0x00000005`, `option1 = 0x00001000` | Board XPI NOR auto-config options |
| Shared Image | [`../../unified/hpm_xpi_flash.bin`](../../unified/hpm_xpi_flash.bin) | `4,176 B`, `sha256: 2293508c0693867bcba9170ac9d3fd10bee033082cf8e635ef52334fb6d71fdf` |
| Borrowed ILM Range | `0x00000000..0x000050A0` (`20,640 B`) | `0x1050` loader + `0x3090` workspace + `0x0FC0` stack (`sp = 0x5090`) |

## Operational Policy

- Uses the single shared position-independent loader image ([`unified/README.md`](../../unified/README.md)); no HPM5151-specific binary build is required.
- Default programming path uses adaptive two-buffer ping-pong (`flash_program_ping_pong` at `0x30`, or LZ4/PackBits compressed `0x36` below the configured clock threshold).
- Mandatory `flash_deinit` (`0x24`) restores `mcache_ctl`, invalidates stale XIP cache lines, and restores all backed-up ILM bytes and CPU registers before releasing the hart.
