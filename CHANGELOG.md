# ProbeX Backend

## Unreleased / 未发布

- Added a native GD32F503 main Flash loader for 256 KiB, 512 KiB and 1 MiB devices. Bank 0 uses 2 KiB erase pages and Bank 1 uses 4 KiB pages.
- 新增 GD32F503 主 Flash 烧录算法，覆盖 256 KiB、512 KiB 和 1 MiB 型号。Bank 0 按 2 KiB 擦除，Bank 1 按 4 KiB 擦除。

- Extended AXI SRAM coverage in the HPM6700 and HPM6E00 target and workspace maps from 768 KiB to 1008 KiB to include the secondary core’s 240 KiB. The 16 KiB shared region and per-hart SBA aliases are unchanged.
- 将 HPM6700 和 HPM6E00 系列目标及工作区内存映射中的 AXI SRAM 从 768 KiB 补全至 1008 KiB，覆盖副核使用的 240 KiB。保留独立的 16 KiB 共享区和各核原有的 SBA 别名。
