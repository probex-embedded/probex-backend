# Session capabilities and recovery

## Discover before use

HELLO negotiates protocol major 2. Older minors can omit the timebase and
optional capabilities. The return value of `init()` describes that handshake.
`interface_info()` publishes RISC-V capabilities only after target discovery.
Neither a second HELLO nor a transport release preserves the previous link.
Use `reset_session()` for explicit reset and reconnect. Re-query capabilities
after changing a probe, session or link.

`CAP_DM_INFO` is bit 5. The former `CAP_HART_RESET` constant now uses u64
to represent bit 34. Consumers should use `InterfaceInfo::capability_mask()`
and check both `CAP_BOUNDED_RESET` and `CAP_BOUNDED_HART_RESET` before
offering bounded hart reset. Check reset-halt support separately when needed.
Callers that previously compared the alias to a u32 need to migrate.

## SWO and TDO

A passive receiver needs HELLO and a positive SWO capability response. Target
configuration requires an SWD owner. The application must serialize debug
operations, block new SWD/SWO work on a JTAG switch, stop and drain capture,
release the receiver, then release the debug link before configuring JTAG.
A failed START may have enabled capture. If `swo_start_uncertain()` is true,
reset the session instead of guessing an ID. Never assume that an absent
capture ID proves TDO is free. Raw tunnel users must enforce pin ownership.

## RISC-V repeatable RAM

`try_fill_memory`, `try_write_memory_batch` and `try_read_memory_batch` require
bit 29. Use widths of 1, 2, 4 or 8 bytes and aligned addresses. The physical
flag selects SBA. Reads concatenate bytes in request order. Fill count is in
items (1 through 65536). One batch must fit the negotiated frame size.

Only `Ok(None)` permits a caller-selected scalar fallback. This means no command
was submitted. Never replay after an error, including a short response, loss
of the transport or an explicit refusal. `MemoryWriteFailed.completed` is the
confirmed prefix in items. A failing SBA run might have modified additional
RAM. Use exact access for MMIO and side-effecting registers.

## Maintenance

The optional control queries are `probe_limits`, `probe_session_nonce` and
`probe_fault_record`. Read faults with clear=false unless explicitly consuming
the record. An empty record returns None. An unsupported operation returns a
firmware error. Instrumented builds can use `probe_paced_trace` with the
hil-diagnostics feature. These requests are never added to normal startup.

DMI reset and DTM hard recovery require bits 3 and 4 respectively. Call
`discover_target()` again after an attempted recovery. Explicit legacy hart
reset requires run control (bit 6) and may be declined by firmware. It is
never an automatic fallback for a bounded transaction.
