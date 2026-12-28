# Bundled DFP SWO setup

Use the bundled-catalog feature of probex-cortex. Resolve a swo::Selection by vendor, device, processor and AP. Call prepare with the requested baud and SWD frequency before starting the receiver. Show fields() for consent. Recreate the plan from the same selection for capture and pass it to Session::with_swo_driver. The caller drains and releases the frozen receiver.

The HPScript VM binds __traceout to SWO bit 0 and __traceclockin and __traceclockout to the actual TPIU input and requested baud. These values apply only to a fresh script. See the [CMSIS-Pack debug description](https://open-cmsis-pack.github.io/Open-CMSIS-Pack-Spec/main/html/debug_description.html).

Outside the clock plans described below, the offline host rejects missing SWO routes, overlapping fields, mismatched AP or width, and unpaired or whole-register writes. The only unconditional sequence admitted is a complementary single-bit mux pair on the same peripheral bus whose TraceStop produces identical writes across the test patterns. The driver restores the original bits from its journal. The VM accepts aligned 8, 16 and 32 bit memory operations. Narrow transfers use native DAP batches and never widen to word accesses. For APv1 a pack may select AP0 for shared debug control at 0xe0042004 or 0xe0044004. All other accesses stay on the selected AP. The immutable address-to-bus map applies to verification and reverse restoration too. Multiple initial register patterns infer candidate masks. Live access must reproduce the masked values, verifies each write and journals before sending it. Reverse restoration preserves unrelated bits. TraceStop cannot reconstruct the original mux state. Reset, link loss or conflicting writes can prevent restoration.

The caller must verify the exact device, wiring, clock and exclusive use. A CPUID match checks only the core. A masked read-modify-write cannot establish electrical routing or prove that a peripheral has no side effects.

## Cortex-M33 and APv2

The desktop SWD path supports bundled Cortex-M3, M4, M7 and M33 profiles. The catalog resolves the selected logical AP. Generated HPScript uses DfpTraceStart to keep the pack's APID distinct from APSEL and the 52-bit APv2 component base. Older bundles can supply literal APID and component declarations via SetupTarget and DfpConfigureLink. The host inspects the syntax tree without executing either hook. The VM checks each AccessEx against the resolved architecture, DP and address. APv2 register accesses use single ADIv6 ExtendedMemAp operations. Concurrent RAM reads use arm_swo_apv2_read_step and require probe block-read support. Neither path retries as APv1.

The driver checks secure M33 routes against DAUTHSTATUS. Board descriptors can additionally require DPIDR, signature, core index and CPUID. Without TraceStart, APv2 can only configure standard CoreSight on an already routed target. The Pico 2 descriptor exercises APv2 wire handling in a model with a simulated NRZ TPIU. This does not establish that a physical RP2350 has the simulated trace hardware. A missing NRZ capability, locked ITM or failed route check aborts setup.

## TraceStart overlays

An attach-only pack can supply a separate bundled trace script. The [MCXN947 overlay](../crates/probex-cortex/src/swo/mcxn947.hpscript) takes MAIN_CLK as its input and selects a prescaler before the shared TPIU divisor. Its plan checks secure identity, enables the PORT0 clock through set/clear aliases, verifies P0_2 ALT1, routes TRACECLK and enables the idle funnel after TPIU configuration. The shared driver owns all writes and reverse restoration.

The restricted plan host accepts Require for masked range checks, Stable for clock checks repeated on exit, Edit for masked writes, SetAlias for single-bit atomic gates, Prescaler for the first clock division and AfterTpiu for the point before ITM enable. Checks preceding the first edit are also exported to Insight preview. This script does not replace the normal attach, reset or flash sequences.

## Offline regression before clock commands

Run `cargo test -p probex-cortex --features bundled-catalog --lib swo:: -- --nocapture` for grouped regression. To exercise every candidate, run `cargo test -p probex-cortex --features bundled-catalog --lib swo::tests::catalog_details -- --ignored --nocapture`. Compare the tab-separated ROW lines using vendor, part, processor, AP, core and script as the key. The model uses a 48 MHz input, 2 Mbps output and simulated NRZ capability.

Of 2,734 rows, 2,310 passed setup and restoration in 43 of 76 groups. Each passing row was also resolved through the public selection API. All 2,151 previously passing rows stayed green. The [583 original failures](swo-audit.tsv) include 159 newly passing rows and 424 remaining rejections. These are catalog entries, not hardware measurements.

| Rows | Profiles | Outcome |
|---:|---|---|
| 151 | STM32H5 | AP1 core and pins, AP0 shared debug control. Passed. |
| 8 | MSP432P | Byte-wide reversible pin selection. Passed. |
| 181 | CYT3/4/6 and XMC7200 | Writes the shared funnel even with trace disabled. Pin selection is parallel only. |
| 80 | SAM E/S/V and PIC32CZ | Keyed PMC unlock and clock commands lack reversible field semantics. |
| 69 | PSC3 | APID resolved. Clock divider commands at 0x42040000 cannot be undone by restoring a word. |
| 59 | PSE812 | APID resolved. Direct CSW security changes and clock commands require additional ownership logic. |
| 22 | LPC17 and one PSoC 6 entry | No SWO branch in the selected script. |
| 11 | CYW20829 | Whole-port GPIO changes and clock commands. |
| 2 | MSP432E | Timed clock poll followed by parallel pin widths only. |

The desktop transport tests inspect AP and access size on the wire during configuration and restoration. Eight representative targets including STM32H503CBTx and MSP432P4011 exercise 8 and 9.6 Mbps with acknowledgement loss injected at each setup write. A synthetic pack exercises APID 19, selector 3 and base 0x100003000, including rejection of a truncated base.

## Clock commands and protection recovery

The [219 clock candidates](swo-clock-audit.tsv) yielded 160 additional passes at a simulated 48 MHz input and 2 Mbps. All 2,310 earlier passes remained green. The new total is 2,470 of 2,734 rows with 264 rejections. This audit checks setup and restoration in a register model. It cannot verify board routing or signal integrity.

The planner matches ordered HPScript operations with multiple initial values. It separates state fields from enable and disable commands, polls status and refuses active resources. Use clock_input() to display the upstream source and fixed divider. The resulting TPIU clock must divide exactly by the requested baud with a ratio from 1 through 8192.

* 80 Microchip M7 rows use PCK3. The plan replaces the pack's zero source setting with MCK at divide-by-one, following [Microchip Trace Clock Setup](https://onlinedocs.microchip.com/oxy/GUID-819055F0-98A3-42F3-98AF-F2F9D87BC0EA-en-US-2/GUID-68AC3A84-96A9-4D73-BA33-0FF52C7F359A.html). It restores the original PMC lock state immediately after each protected operation. Tests cover readiness timeout and missing acknowledgements on unlock, disable and relock. A lost disable acknowledgement still reports an error. Restoration can proceed if status confirms the gate is closed.
* 69 PSC3 and 11 CYW rows use PERI_PCLK GR0 fractional divider 0. PSC3 requires an idle funnel. CYW changes only P1[0] mux and drive fields and preserves the port output latch.
* 59 rows sharing the PSE812 script were blocked before scoped access. PpcResolveAddr changes AP CSW security attributes and tests PPC access before selecting an alias. The scalar memory host cannot represent that sequence or restore its access context.

## Scoped APv2 access

All 59 rows sharing the PSE812 script passed with simulated PPC permission for PC2. Total 2,529 of 2,734 at 48 MHz and 2 Mbps, no regressions. Setup and rollback independently save and restore CSW and TAR, check permissions and reject changed mappings. GR7 keeps /7 when exact, otherwise uses the closest exact split (/8 then /3 here). Hardware remains untested.
