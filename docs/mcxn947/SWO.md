# MCXN947 core 0 SWO and concurrent SRAM reads

Prepare the [bundled HPScript TraceStart](../../crates/probex-cortex/src/swo/mcxn947.hpscript)
with `probex_cortex::swo::Selection::prepare` using the stable main clock.
Start the probe receiver and pass the prepared driver and baud to
`Session::with_swo_driver`. This requires secure AP0, P0_2 already on ALT1,
an idle trace clock, funnel and ITM, and an exact divider. The helper configures
TRACECLK, DEMCR, TPIU NRZ, ATB funnel input 0 and ITM stimulus port 0.
Stop the producer before the closure returns. The helper stops RX and attempts
to restore owned fields in reverse order. Check restoration errors, drain the
receiver and release it. Avoid accessing TPIU while its clock is gated.

Inside the closure, pass the expected byte offset to `arm_swo_read_step` with AP0.
Consume the trace reply on every step. Advance the memory cursor by the returned
byte count, which may be zero. A pending queue of 2048 B or a quarter of the ring
defers memory reads. The budget allows 96 SWD clocks per word and caps each
request at one negotiated MEM-AP frame (2042 words on the tested link). This is an opt-in native Session API.

## Historical hardware measurements before the TraceStart migration

PA6 GPIO application CRC32 `a078e1d7`, USB HS, J6-6 wired to P0_2 on MCX-N9xx-BRK,
J7 loopback at 3 Mbps 8N1. A 32-byte RAM producer ran at 48 MHz and emitted
a 5-byte ITM packet per incrementing 32-bit value. Check headers, sequence,
offsets, flags, SRAMX pattern and loopback bytes. Restore temporary RAM and clock,
then reset the target. No target flash programming was involved.

[Per-run data](swo-dma.csv) uses actual completed SRAM bytes during trace capture
and decimal MB/s. VCOM ran slightly longer to cover both ends of each capture.

| Requested SWD | 8 Mbps SWO | 9.6 Mbps SWO |
|---|---:|---:|
| 20 MHz (18.75 MHz setting) | 1.201 | 1.183 |
| 25 MHz | 1.522 | 1.494 |
| 30 MHz (above target rating) | 1.753 | 1.722 |

The six 15 s runs and a further 45 s at 25 MHz with 9.6 Mbps SWO all passed.
The extended run delivered 1.494 MB/s, 43,200,000 trace bytes and 13,650,432
loopback bytes per direction. Across all seven runs, 200,448,380 SRAM bytes,
122,400,000 trace bytes and 41,552,896 loopback bytes per direction verified
with no new UART framing or DMA errors.

An earlier 25 MHz / 9.6 Mbps trial saw ACK 0x07 and UART framing errors.
The cause remains unresolved. Earlier fixed-size accounting was also excluded
because the 20 MHz / 9.6 Mbps budget returns at most 7108 bytes per read.
