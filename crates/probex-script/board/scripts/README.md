# HPM Target Scripts (`.hpscript`)

[English](README.md) | [简体中文](README.zh-CN.md) · [Full `.hpscript` Guide](../../../../docs/hpscript.md) · [← Host Tools](../../../../README.md)

Safe, bounded, C-like target initialization and lifecycle scripting engine embedded in `probex-gdbserver`. Target scripts configure clocks, resets, XPI NOR flash parameters, exposed CSRs, and custom memory/debug hooks without requiring external OpenOCD Tcl interpreters or native shared libraries.

## Directory Contents

| Item | Description |
|---|---|
| `*.hpscript` (top-level, 28 files) | Board-level initialization scripts converted from SDK board configs |
| [`targets/`](targets/) (`27` `.hpscript` files) | Composed **Board + SoC** scripts (recommended for full target attach, XPI config, CSR exposure & multicore release) |
| [`manifest.json`](manifest.json) | Source SDK CFG metadata, SHA-256 digests, and OpenOCD flash declarations |
| [`../hpscript-api.hpscript`](../hpscript-api.hpscript) | Optional copy-paste declarations for all built-in `PROBEX_*` APIs (all built-ins are predeclared automatically) |

## Quick Start with `probex-gdbserver`

Pass a `.hpscript` path with `--script`. To launch with the script alone, put a target declaration on its first line:

```c
// probex-target: hpm6p00evk jtag 1000000
```

The declaration consists of a catalog board or an unambiguous part number, followed by an optional interface and clock in Hz. CLI interface and clock flags override the script's defaults. A supplied `--device` must resolve to the same board. Unmodified bundled scripts whose names match catalog boards also select their board automatically. For other scripts, set the board explicitly:

```sh
probex-gdbserver \
  --device hpm6p00evk \
  --hart 0 \
  --harts 0 \
  --transport jtag \
  --clock-hz 25000000 \
  --script ./crates/probex-script/board/scripts/targets/hpm6p00evk.hpscript
```

- The server prints `target remote HOST:PORT` after it starts listening. The first GDB connection executes `InitEMU` → `ConfigTargetSettings` → attach → `InitTarget` / `SetupTarget` → `AfterHalt`.
- `monitor reset init` invokes `PROBEX_ResetInit()` after reset/halt.
- Dual-core targets such as `hpm6e00evk` use both catalog harts by default. Use `--hart` and `--harts` to narrow the session. Multiple harts disable software breakpoints.

---

## Lifecycle Hooks (Callbacks)

All callbacks return `int` (`>= 0` = success, `< 0` = error abort). Every callback takes `void` (0 arguments) except memory access hooks, which take 3 integer arguments.

| Phase | Hook Name | Constraints & Notes |
|---|---|---|
| Pre-attach | `InitEMU(void)` | Runs before probe attach; **target communication forbidden** |
| Pre-attach | `ConfigTargetSettings(void)` | Runs before probe attach; only place allowed to call `PROBEX_ExposeCSR` and `PROBEX_DeclareFlashBank`; **target communication forbidden** |
| Attach | `InitTarget(void)` | Optional custom target/DTM attach setup |
| Attach | `SetupTarget(void)` | Primary board/clock init & `PROBEX_ConfigureFlash(...)` setup on first GDB connect |
| Reset | `BeforeResetTarget(void)` | Runs right before target reset |
| Reset | `ResetTarget(void)` | Custom reset sequence (overrides default reset); must leave target halted |
| Reset | `AfterResetTarget(void)` | Runs immediately after reset; must leave target halted |
| Reset | `PROBEX_ResetInit(void)` | Triggered by GDB `monitor reset init` for extra clock / SDRAM setup |
| Execution | `AfterHalt(void)` | Runs after target halts |
| Execution | `BeforeGo(void)` | Runs immediately before target resume (`continue`/`step`) |
| Execution | `OnDisconnectTarget(void)` | Runs before releasing the session on client disconnect |
| Flash | `HandleBeforeFlashProg(void)` | Runs before `vFlashDone` programming; requires halted target |
| Flash | `HandleAfterFlashProg(void)` | Runs after flash programming (also attempted on error cleanup); requires halted target |
| Memory | `HandleBeforeMemAccessRead(U32 addr, U32 len, U32 flags)` | Runs before GDB memory read; requires halted target; **`PROBEX_MEM_*` calls forbidden** |
| Memory | `HandleAfterMemAccessRead(U32 addr, U32 len, U32 flags)` | Runs after GDB memory read; requires halted target; **`PROBEX_MEM_*` calls forbidden** |
| Memory | `HandleBeforeMemAccessWrite(U32 addr, U32 len, U32 flags)` | Runs before GDB memory write; requires halted target; **`PROBEX_MEM_*` calls forbidden** |
| Memory | `HandleAfterMemAccessWrite(U32 addr, U32 len, U32 flags)` | Runs after GDB memory write; requires halted target; **`PROBEX_MEM_*` calls forbidden** |

---

## Built-in `PROBEX_*` API Reference

All built-in functions live in the `PROBEX_` namespace and are predeclared (no `#include` needed; see [`../hpscript-api.hpscript`](../hpscript-api.hpscript) for exact C prototypes).

### Memory Access & Scratch Buffers

| Function | Signature / Args | Description |
|---|---|---|
| `PROBEX_MEM_ReadU8` / `U16` / `U32` | `(U32 address)` → `U8` / `U16` / `U32` | Read target memory (8 / 16 / 32-bit) |
| `PROBEX_MEM_WriteU8` / `U16` / `U32` | `(U32 address, value)` → `int` | Write target memory (`U8` / `U16` / `U32`) |
| `PROBEX_MEM_Preserve` | `(U32 address, U32 bytes)` → `int` handle | Snapshot target RAM range (total preserve budget: **64 KiB** per hook) |
| `PROBEX_MEM_Restore` | `(int handle)` → `int` | Restore snapshot captured by `PROBEX_MEM_Preserve` (valid for one hook) |
| `PROBEX_MEM_Fill` | `(U32 address, U32 bytes, U8 value)` → `int` | Fill target RAM range with a constant byte |

### Target, Reset & Hart Control

| Function | Signature / Args | Description |
|---|---|---|
| `PROBEX_TARGET_Halt` | `(void)` → `int` | Halt active hart |
| `PROBEX_TARGET_IsHalted` | `(void)` → `int` | Returns non-zero if active hart is halted |
| `PROBEX_ResetHalt` | `(void)` → `int` | Assert NDM/hart reset and verify halted |
| `PROBEX_SelectHart` | `(U32 hart)` → `int` | Switch active hart index |
| `PROBEX_Hart` / `PROBEX_HartCount` | `(void)` → `int` | Query active hart index / declared hart count |
| `PROBEX_ReadRegister` | `(U32 number)` → `U32` | Read GDB register number |
| `PROBEX_WriteRegister` | `(U32 number, U32 value)` → `int` | Write GDB register number |

### JTAG & RISC-V DMI

| Function | Signature / Args | Description |
|---|---|---|
| `PROBEX_TIF_SetSpeed` | `(U32 khz)` → `int` | Update probe JTAG/cJTAG clock speed under session lease |
| `PROBEX_JTAG_Reset` | `(void)` → `int` | Drive 5 `TMS=1` clocks + Run-Test/Idle |
| `PROBEX_JTAG_Write` | `(U32 tms, U32 tdi, U32 bits)` → `int` | Shift 1–64 raw bits (`tms`/`tdi` LSB-first) |
| `PROBEX_JTAG_WriteClocks` | `(U32 bits)` → `int` | Emit 1–64 idle TCK cycles per call |
| `PROBEX_JTAG_Transfer` | `(U32 tms, U32 tdi, U32 bits)` → `U32` | Raw scan returning captured TDO (`<= 32` bits recommended per call) |
| `PROBEX_DMI_Read` / `PROBEX_DMI_Write` | `(U32 address [, U32 value])` | Direct single-word RISC-V DMI register access |
| `PROBEX_RISCV_DMI_AutodetectDMISettings` | `(void)` → `int` | Auto-detect JTAG DTM address bits and idle cycles |
| `PROBEX_RISCV_DMI_SetDMISettings` | `(U32 abits, U32 idle, U32 timeout_ms)` → `int` | Explicit DMI config (`abits`: `1..30`, `idle`: `0..255`, `timeout_ms`: `1..5000`) |
| `PROBEX_RISCV_DMI_ClearState` | `(int abort_pending)` → `int` | Clear sticky DMI error state and optionally abort pending transfer |
| `PROBEX_RISCV_DMI_ReadReg` | `(U32 address, U32 *output)` → `int` | Read DMI register into script pointer (`-1` general, `-2` timeout, `-3` abort) |
| `PROBEX_RISCV_DMI_WriteReg` | `(U32 address, U32 value)` → `int` | Write DMI register (`-1` / `-2` / `-3` on error) |
| `PROBEX_RISCV_DMI_ReadRegMultiple` / `WriteRegMultiple` | `(U32 address, U32 *buf / const U32 *buf, U32 count)` → `int` | Repeated buffered DMI reads/writes (buffers pre-validated before hardware access) |

### Flash Configuration, CSRs & Diagnostics

| Function | Signature / Args | Description |
|---|---|---|
| `PROBEX_ConfigureFlash` | `(U32 base, U32 controller, [U32 header,] U32 opt0, U32 opt1)` → `int` | Bind unified XPI NOR flashloader parameters (4-arg manifest match or 5-arg explicit header) |
| `PROBEX_DeclareFlashBank` | `(U32 base, U32 bytes, U32 block_size)` → `int` | Register custom GDB flash bank geometry (`ConfigTargetSettings` only) |
| `PROBEX_ExposeCSR` | `(U32 csr_address)` → `int` | Expose 12-bit CSR to GDB target description (`ConfigTargetSettings` only) |
| `PROBEX_GetTime` | `(void)` → `int` | Elapsed session time in milliseconds |
| `PROBEX_SYS_Sleep` | `(int milliseconds)` → `int` | Bounded delay (`<= 5,000 ms` per call, `<= 10,000 ms` per hook) |
| `PROBEX_SYS_Report` / `PROBEX_SYS_Report1` | `(const char *text [, int value])` → `int` | Emit diagnostic message to `probex-gdbserver` log (`<= 1 MiB` per hook) |
| `PROBEX_Abort` | `(int code)` → `int` | Abort current hook immediately with error code |

---

## Language Subset & Sandbox Limits

HPScript is executed by an in-memory Rust interpreter (`script_lang.rs` + `script.rs`) — scripts are **never** compiled to or executed as native machine code.

### Supported C-like Features
- **Types**: `int`, `unsigned`, `I32`/`U32`/`I16`/`U16`/`I8`/`U8`, `char`/`short`/`long`, `void` helper functions, single-level pointers (`U32 *p`, `const U32 *p`, `U32 *const p`, `const char *`), named & anonymous `enum`, and fixed-size arrays (`1..1024` elements).
- **Storage Duration**: Global variables and `static` local variables persist across hooks for the lifetime of the debug session. Automatic locals stay scoped to their block; returning pointers to exited local variables is rejected.
- **Control Flow**: `if`/`else`, `switch`/`case`/`default` (including fallthrough), `for`, `while`, `do`/`while`, `break`, `continue`, `return`, casts, `sizeof`, helper prototypes, and bounded recursion.
- **Strict Preflight**: Undefined symbols/functions, incompatible `PROBEX_*` redeclarations, const-dropping assignments/casts, `JLINK_*` calls, and legacy trace hooks (`OnTrace*`, `SWO_*`, `StartETM*`) fail preflight before target attach — even inside dead branches.
- **Unsupported C Features**: Preprocessor directives (`#include`, `#define`), `struct`/`union`, `goto`, and arbitrary native FFI.

### Safety Budgets

| Resource | Hard Limit |
|---|---|
| Script file size | `256 KiB` (`262,144` bytes), `.hpscript` extension required |
| Instruction fuel per hook call | `100,000` instructions |
| Wall-clock execution time per hook call | `15` seconds |
| Hardware API calls per hook call | `10,000` operations |
| `PROBEX_SYS_Sleep` | `5,000 ms` max per call / `10,000 ms` total per hook |
| `PROBEX_MEM_Preserve` | `64 KiB` per hook |
| Array size / aggregate storage cells | `1..1024` elements per array / `16,384` cells total |
| Expression / call nesting depth | `64` levels |
| `PROBEX_SYS_Report*` output | `1 MiB` (`1,048,576` bytes) per hook |

---

## Minimal Example

```c
static int s_halt_count = 0;

int ResetTarget(void) {
  PROBEX_ResetHalt();
  PROBEX_SYS_Sleep(1);
  PROBEX_TARGET_Halt();
  return 0;
}

int SetupTarget(void) {
  // Flash window 0x80000000, XPI0 0xF3000000, BootROM config words
  PROBEX_ConfigureFlash(0x80000000, 0xF3000000, 0xfcf90002, 0x5, 0x1000);
  if (ResetTarget() < 0) return -1;
  return 0;
}

int PROBEX_ResetInit(void) {
  if (ResetTarget() < 0) return -1;
  // Enable peripheral clocks before downloading to SRAM/SDRAM
  PROBEX_MEM_WriteU32(0xf4000800, 0xffffffff);
  return 0;
}

int AfterHalt(void) {
  s_halt_count += 1;
  PROBEX_SYS_Report1("target halted, count = ", s_halt_count);
  return 0;
}
```

## Verify Bundled Scripts Offline

```sh
cargo test --locked -p probex-script --lib
```
