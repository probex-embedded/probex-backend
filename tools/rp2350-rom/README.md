# Pico 2 SWD programming

Use this local device pack only on a 4 MiB Pico 2 running secure Arm core 0
with the default XIP mapping. Reserve 8 KiB at 0x20070000 for the loader.
Stop DMA and watchdog resets, back up the affected sectors and halt core 1
before core 0. Keep both halted between commands. Use exclusive probe access.

Build with GNU Arm Embedded and use a Cortex-enabled probex-cli.

```sh
tools/rp2350-rom/build.sh /tmp/pico2
probe() {
  probex-cli --probe "$PROBE" --daemon off --non-interactive --transport swd --clock-hz 20000000 "$@"
}
probe --ap 1 halt
probe --ap 0 halt
probe --ap 0 --device Pico2-RP2350 --dfp /tmp/pico2/ProbeX.Pico2.pdsc flash "$IMAGE" --base "$ADDRESS" --dry-run
```

Set PROBE to your probe URI, IMAGE to a raw binary and ADDRESS to its approved
XIP address. Review the plan before removing --dry-run. Reset after replacing
executable firmware. Never resume into modified code or after a failed write.

The backend loads the FLM into SRAM over SWD. The algorithm uses the secure
RP2350 Boot ROM FLASH_OP entry with BOOTLOCK1 and invalidates affected XIP
cache lines before debugger readback. One logical 4096-byte program call
covers sixteen 256-byte pages. No USB boot mode is required.

## Destructive HIL test

Only use a board with four disposable blank sectors at 0x10200000 through
0x10203fff. With both cores halted as above, supply two CLI builds using the
same host revision and different backend revisions. Use a fresh output path.

```sh
python3 tools/rp2350-rom/hil.py --probe "$PROBE" --baseline "$OLD" --candidate "$NEW" \
  --output /tmp/pico2-trial --erase-blank-10200000
```

Six rotating trials compare 256-byte and 4096-byte calls on the baseline
and 4096-byte calls with grouped verification on the candidate. Stage times
in times.csv include transitions between progress events. Total time includes
process startup and teardown. Independent checks run outside the timed command.

The script checks both XIP aliases, neighbors, registers and work RAM. It tests
a partial update, restores the blank area on success and leaves both cores halted.
On interruption keep them halted. Inspect the target and backup.bin (includes a
neighbor on each side). Once safe, use restore.bin at 0x10200000 with the same
pack and compare the full 24 KiB at 0x101ff000 against backup.bin before resuming.
