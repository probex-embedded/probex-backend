# Pico 2 SWD programming

Select the built-in `Pico2-RP2350` target only on a 4 MiB Pico 2 running secure Arm core 0
with the default XIP mapping. Reserve 8 KiB at 0x20070000 for the loader.
Stop DMA and watchdog resets, back up affected sectors and use exclusive probe access.
The backend checks both core identities, halts core 1 for the ROM transaction
and resumes it only if it was running or sleeping. A previously halted core
stays halted. On a transport failure inspect both cores before resuming.

Core 0 and core 1 use ADIv6 MEM-AP addresses `0x2000` and `0x4000`.
Use `--device Pico2-RP2350` for CLI debug commands as well as Flash.
A bare `--ap 0` still selects legacy APSEL. The loader uses core 0 and
checks the chip signature and both SIO core IDs. Use firmware supporting
extended DAP batches. The optional SRAM block read is not required.

For MCP, open an `arm_swd` session with `board` set to `Pico2-RP2350`.
Use logical `ap` 0 or 1 for status, halt, step, resume, register dumps,
register batches and memory reads and writes. Explicit `apv2_*` actions
still take a physical `apv2_base`. A stop guard that the APv2 command
cannot enforce is rejected before dispatch. Failed writes can be partial.
Read back the affected area before deciding whether to retry.

Use a Cortex-enabled probex-cli with the bundled catalog. In Insight select
Secure and AP0. GDBServer accepts the same device name with --device and
MCP accepts it as the device argument to probex_flash in a cortex-m-bundled
build.

```sh
probe() {
  probex-cli --probe "$PROBE" --daemon off --non-interactive --transport swd --clock-hz 20000000 "$@"
}
probe --device Pico2-RP2350 --ap 0 halt
probe --ap 0 --device Pico2-RP2350 flash "$IMAGE" --base "$ADDRESS" --dry-run
```

Set PROBE to your probe URI, IMAGE to a raw binary and ADDRESS to its approved
XIP address. Review the plan before removing --dry-run. Reset after replacing
executable firmware. Never resume into modified code or after a failed write.

The backend loads the FLM into SRAM over SWD. The algorithm uses the secure
RP2350 Boot ROM FLASH_OP entry with BOOTLOCK1 and invalidates affected XIP
cache lines before debugger readback. One logical 4096-byte program call
covers sixteen 256-byte pages. No USB boot mode is required.

## Flash software breakpoints

Use AP0 in secure privileged Thumb thread mode. The debugger backs up
the complete 4 KiB sector, programs BKPT and verifies the replacement.
Removing the point restores the original sector. Leave the work RAM free,
disable trace and keep core 1 away from the patched instruction during
execution. Core 1 is paused only while editing Flash. Prefer hardware points
for frequent changes to limit erase cycles.

## Rebuild the embedded algorithm

The catalog embeds the descriptor in this directory and the FLM under assets.
After changes, rebuild with GNU Arm Embedded and check the committed binary.

```sh
tools/rp2350-rom/build.sh /tmp/pico2
cmp /tmp/pico2/Pico2.FLM assets/rp2350/Pico2.FLM
```

## Destructive HIL test

The following historical comparison script requires a probe supporting
legacy AP aliases. Do not use that script on an APv2-only link.

Only use a board with four disposable blank sectors at 0x10200000 through
0x10203fff. For the older baseline halt both cores explicitly with
`probe --ap 1 halt` and `probe --ap 0 halt`. Then supply two CLI builds using the
same host revision and different backend revisions. Use a fresh output path.

```sh
python3 tools/rp2350-rom/hil.py --probe "$PROBE" --baseline "$OLD" --candidate "$NEW" \
  --output /tmp/pico2-trial --erase-blank-10200000
```

Six rotating trials compare 256-byte and 4096-byte calls on the baseline
and the built-in 4096-byte algorithm with grouped verification on the candidate. Stage times
in times.csv include transitions between progress events. Total time includes
process startup and teardown. Independent checks run outside the timed command.

The script checks both XIP aliases, neighbors, registers and work RAM. It tests
a partial update, restores the blank area on success and leaves both cores halted.
On interruption keep them halted. Inspect the target and backup.bin (includes a
neighbor on each side). Once safe, use restore.bin at 0x10200000 with the same
pack and compare the full 24 KiB at 0x101ff000 against backup.bin before resuming.
