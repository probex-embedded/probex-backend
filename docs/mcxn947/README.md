# MCXN947 native Programmer measurements

MCU-Link PA6 (ProbeX 0.5.0, USB HS), MCX-N9xx-BRK, Cortex-M33 core 0,
AP0. The baseline was 2eace97. The optimized run used the same backend
with this change. Both native runs used the release build of the desktop
Programmer engine through `batch::prepare`, `Prepared::program`, the
bundled SetupTarget script, FLMs and native USB. Read tests used
`Arm::read_attached_flm`. The GUI was outside the timing interval.

The two **destructive scratch regions** were 32 KiB each, starting at
0x001E0000 (internal) and 0x807F8000 (W25Q64 profile). These addresses
are specific to the test board. Both regions were erased and verified
after the tests. The application was running after reset.

## Throughput

SWD 20 MHz setting for programming. Rates use decimal units. The read
rows below use the 30 MHz setting, above the target's rated limit.
These are requested clocks, without a scope measurement.

| Measurement | Python | HPScript bridge | Native baseline | Native optimized |
| --- | ---: | ---: | ---: | ---: |
| Internal program, kB/s | 191.38 | 188.17 | 100.73 | 242.66 |
| External program, kB/s | 259.48 | 256.86 | 131.81 | 348.26 |
| Internal read, MB/s | 1.885 | 1.894 | 1.920 | 1.908 |
| External read, MB/s | 1.876 | 1.878 | 1.837 | 1.823 |

[Throughput data](throughput.csv) covers 32 checked reads per clock and
request size. The first two runs used the same FLM code with 4096-byte
calls and Python USB transport. The second used the script VM for control.
All four used bulk MEM-AP reads. Programming includes upload and execution.
Native timing starts at the first Program event and ends at the last
TransferredBytes event. Each programming result represents one successful
task with the same payload (SHA-256
`5672bdd8cb220a61d6cfa936e11aafd5e4f9a137448057e44f3f21e6a66f20f8`).

| Initially blank 32 KiB, ms | Internal before | Internal after | External before | External after |
| --- | ---: | ---: | ---: | ---: |
| Program | 325.30 | 135.04 | 248.59 | 94.09 |
| Verify | 184.02 | 24.04 | 28.04 | 28.07 |
| Whole task | 563.76 | 225.28 | 784.76 | 217.41 |

Whole tasks include planning, attach, scratch RAM backup and restore,
erase decisions, programming, verification and disconnect. They exclude
catalog loading, separate readback tests and cleanup. Baseline timing
also excludes failed initialization and manual clearance of the stack
limit. The optimized run restored the original limit of 0x2004D800.

The bundled profile allows 12 KiB of scratch RAM for two 4 KiB buffers,
stack and loader. Smaller windows retain page transfers. Code digests
restrict multi-page calls to the tested FLMs. Internal verification uses
the FLM when an erased page could cause a direct ECC read fault.

## Cyclic stress

[Stress data](stress.csv) summarizes 32 rounds per bank at the 20 MHz
setting. All 384 tasks passed (160 internal, 224 external) without test
retries or timeouts. The 1696 transfer callbacks accounted for 6160384
bytes, including 1312 full 4096-byte chunks and 384 shorter chunks.
The 1440 transitions between consecutive chunks are inferred from
callback counts. The test did not trace physical erase commands.

Each round changed the input and ran these cases in order.

- `full` programmed eight distinct blocks into blank flash.
- `same` repeated the external image.
- `invert` inverted every bit, forcing replacement of the prior data.
- `partial` changed 37 bytes before and 66 bytes after a rotating sector
  boundary. Readback checked untouched bytes across the entire region.
- `sparse` mixed unchanged blocks, erased blocks and 512-byte holes.
- `repeat_sparse` repeated the external sparse image. All 64 external
  repeat tasks together reported zero programmed bytes and passed verify.
- `erase` explicitly erased and verified the test region.

In addition to native verification, fresh sessions checked the external
region and programmed internal pages. Erased internal pages relied on
FLM verification. P95 is the 31st sorted duration of 32. Program rates
use cumulative payload over cumulative programming time. External
replacement took 676 ms median and 1124 ms worst case. Blank external
programming took 219 ms median. This run did not exercise power loss,
cable removal or flash endurance limits.

See also [SWO configuration and concurrent SRAM measurements](SWO.md).
