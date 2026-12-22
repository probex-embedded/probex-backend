# probex-core

> Status: **prototype**
> Crate: `probex-core`
> Audience: `hpm-probex-daemon`, tests

## Stability

This interface is **prototype** - breaking changes expected during P1.

## Public API

- USB transport: `list_probes()`, `auto_select_probe()`, `UsbTransport`
- Session engine: `Session` with halt/resume/step/read/write operations
- Protocol types: `InterfaceInfo`, `HartState`, capability flags
- Typed errors: `ProberError`, `FirmwareStatus` (16 codes)

Large `read_memory` operations use a single bounded firmware stream when
advertised. Large `write_memory` operations use two-frame streaming windows
when the target's SBA width and address range support them; other targets and
older firmware keep ordinary memory commands. Stream replies validate sequence,
offset, length, and committed byte counts. A failed write reports its committed
prefix and is never replayed automatically.

## Constraints

- **Thread safety**: NOT thread-safe. One session = one OS thread.
- **Zero locks**: No mutexes within session operations (Gate #7).
- **USB exclusive**: This is the ONLY crate that may depend on USB libraries.
- **Data-point execution**: At an M-mode trigger stop, Step/Resume can step
  past an owned exact-address type-2 data point with before timing. Scalar
  integer, floating-point, compressed and atomic memory encodings supply the
  actual base/offset and access kind. Other points/harts remain armed. Missing
  reads refuse execution; failed restoration retains ownership and blocks retry.
  This execution preparation does not publish inferred data-hit attribution.

## See Also

- DAEMON-DESIGN.md §2 (architecture layering)
- CONTRACTS.md (IPC types, built on top of this)
