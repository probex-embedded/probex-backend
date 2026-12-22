# RV32 断点指令：Host 与 mock hybrid 研究

独立 Rust crate，当前范围是单核、RV32I+C、目标按需支持 M 与 M/S/U Bare 特权模型、并支持标准 RV32 Zba/Zbb/Zbs（B）及 Zbc、采用 2/4 字节等宽断点；运行在 Host，不占目标 loader 的 4 KiB。`Cargo.toml` 用独立 `[workspace]`，无外部依赖，**没有连接主工程、探针或板卡**。Andes V5 DSP 的一小部分默认支持已实现 profile；不声称目标所有扩展已经支持或 RTOS 透明。

会话支持显式选择 `PureHost` 或离线 `MockHybrid`；后者是独立的 progbuf 规划和内存模拟，不执行真实 program buffer，也不改变前者的策略。**断点 patch 整个会话保持，退出仿真／断点会话时才统一恢复原始 Flash 字节。** 不以恢复原址硬件单步或 device trampoline 执行原指令。无法安全完成的指令必须停住并报告，不能推进 PC 或声称成功；退出恢复在内存 mock 中已有流程；真实目标的 Flash 事务、cache/XPI 同步与物理校验尚未实现。

## 等宽 patch、指令长度与接口

Host 负责确认指令起点、完整原始字节、目标 ISA、断点归属、patch 及跨页／扇区规划；target loader 只负责受约束的读写擦，不解码指令。`patch_for` 根据完整原始字节确定长度：16 位返回小端 `02 90`（C.EBREAK），32 位返回 `73 00 10 00`（EBREAK）。不支持不等宽 patch；32 位指令可位于 `P % 4 == 2`。实际写入器必须核对写入内容与宽度，处理跨页／扇区、重叠断点和退出恢复。更长指令、长度不一致或无 C 配置被拒绝。Host 必须对 M 能力提供可信配置；禁用 M 时 M 指令返回 `Unsupported`。

`plan(P, original, regs, capabilities)` 完整解码且**不触碰内存或目标**，返回：

- `Effect::Registers(Step)`：立即得到寄存器差量和下一 PC；只报告值确实改变的非零寄存器，读取 x0 恒为零。
- `Effect::Load(Load)`：可检查地址、宽度和方向；通过 RAM 范围与后端认证后 `resolve` 做一次读取并给出寄存器差量、下一 PC。**load 到 x0 仍执行授权的读取**。
- `Effect::Store(Store)`：可检查地址、宽度、待写小端字节；通过认证后 `commit` 做一次写入并返回下一 PC。plan 本身不写入；每个 Store 值被消费，库不自动重试，但 Host 仍必须防止从同一停机快照重新 plan/重复提交。

`emulate` 保留为仅寄存器效果接口，访存返回 `Unsupported`；要处理访存必须使用 `plan`。地址采用 RV32 回绕；算术、带符号比较、移位和立即数扩展按 RV32 计算。`P+length` 仅用于顺序与链接地址；分支、JAL/JALR 和压缩对应指令根据原语义计算，JALR 使用旧 rs1，清最低位后再写 rd。自循环 `next_pc == P` 合法。C 可用时只检查半字对齐，不保证 PC 是可执行、可访问或期望的真实指令边界。

## 当前支持

| 范围 | 指令 |
|---|---|
| RV32I 寄存器运算 | LUI、AUIPC、ADDI、SLTI、SLTIU、XORI、ORI、ANDI、SLLI、SRLI、SRAI、ADD、SUB、SLL、SLT、SLTU、XOR、SRL、SRA、OR、AND |
| RV32I 控制流 | BEQ、BNE、BLT、BGE、BLTU、BGEU、JAL、JALR |
| RV32M | MUL、MULH、MULHSU、MULHU、DIV、DIVU、REM、REMU；含除零及 `INT_MIN / -1` 的架构结果 |
| RV32I 普通 RAM 访存 | LB、LBU、LH、LHU、LW、SB、SH、SW，通过计划和认证后执行 |
| RV32C | C.ADDI4SPN、C.ADDI／C.NOP、C.LI、C.LUI、C.ADDI16SP、C.SRLI、C.SRAI、C.ANDI、C.SUB、C.XOR、C.OR、C.AND、C.SLLI、C.MV、C.ADD、C.J、C.JAL、C.BEQZ、C.BNEZ、C.JR、C.JALR，以及普通 RAM 上的 C.LW、C.SW、C.LWSP、C.SWSP；支持白名单中的标准 HINT |

`Capabilities` 表达 C、M、`bitmanip`（Zba/Zbb/Zbs）和独立的 `zbc`；默认 profile 全部启用以保留约定目标，但它不是硬件探测。目标缺少、禁用或尚未确认 B/Zbc 时须将对应字段设为 false，纯 Host 和 mock hybrid 均在效果前拒绝。必须实际了解目标的 RV32I、C、M 支持。`Error::Unsupported` 包括未实现、扩展未启用以及某些未认识的保留编码，**不代表指令合法**；已识别的一部分保留编码返回 `IllegalInstruction`。CSR、MRET/SRET、ECALL 和原生 EBREAK 等需要特权快照的指令在普通 `plan` 中返回 `NeedsState`；可再调用 `plan_privileged`。`InvalidInput` 与 `InstructionAddressMisaligned` 也不产生效果。当前代码不注入或吞掉目标异常。

## 访问宽度是实现责任

原指令要求多少字节，Host/backend 就必须保持对应的**地址、宽度和设备可见的访问次数**；不能未经约定扩宽、拆分成有不同语义的访问、预读或重复读取。这里的 `Access.width` 单位是**字节**：LB/LBU/SB 是 1 字节（8 位），LH/LHU/SH 是 2 字节（16 位），LW/SW 和已支持的压缩 word 访存是 4 字节（32 位）。指令本身是 16 位还是 32 位与访问数据的宽度是两回事。当前内部读取暂存数组为 4 字节，但向 backend 只传 `[..width]`，不是先读取 4 字节再截取。

整数访存 Host 路径当前最大 4 字节；mock hybrid 的 FLD/FSD 以一次 **8 字节（64 位）逻辑调用**处理。若真实后端不能证明总线可见语义等价，就必须拒绝，不能暗中扩大、拆分或重试。仅证明仿真层发出一次、长度正确的 backend 调用还不够：真实 debug/backend 可能在更底层扩宽、拆分或重试，必须验证整条路径的目标可见行为。宽度正确是实现责任，不是把访存或 MMIO 一概排除的理由。

## MPU/MMU 范围

本原型不实现 MPU/PMP 保护规则、MMU/Sv32 地址翻译、页表遍历或相关扩展，也不把这些作为本版本后续交付目标。支持的是直接映射/Bare 配置；模拟 S/U 指令前必须有可信 `satp` 快照且处于 Bare，访存前同样检查（包含 MPRV 场景）。非 Bare 返回 `Unsupported`，未知状态返回 `NeedsState`，不修改或关闭目标保护。

M/S/U 指令权限、CSR 可访问性、异常委派和 xRET 仍然保留。Host/backend 必须证明当前访问是合法、可访问的普通 RAM 或明确认证的 mock MMIO，且保留地址、宽度、次数和一致性；如目标配置依赖本原型未建模的地址保护，必须由可信 backend 对该实际访问确认等价权限，否则阻断。`MemoryPolicy` 只是 mock 声明，不能用它绕过目标保护；本实现没有保护规则求值器，也不由 debug 访问的成功推断 CPU 访问合法。

## M/S/U Bare 特权模型与 mock 会话

`plan_privileged` 是新模型；调用方必须显式提供当前应用特权级和 `PrivilegeModes`（目标是否实现 S/U、经确认的 sstatus 可见掩码、可写 status 位的认证），不能从本原型的支持范围推断真实芯片能力。M/S/U 配置要求 S 存在时 U 也存在。基线 trap 行为通过 `baseline_traps` 显式认证：必须适用 RISC-V privileged 1.12 的 xRET/MPRV 规则且不存在须额外处理的扩展、trigger 和厂商侧效应；目标实际版本未知时不得认证。`plan_mmode` 留作旧 M-only 接口与回归测试，mock 会话使用新接口。

| 类别 | 当前行为与约束 |
|---|---|
| CSR | 六种 CSR 操作及读写抑制；校验当前特权级。M 侧 `mscratch` 和 S 侧 `sscratch` 可在 `PlainReadWrite` 认证后写；已列出的其他 CSR 多数仅可读快照。`mstatus`/`sstatus` 可在显式认证的可写掩码内变更；仅限模型化的中断、特权、基本控制位和经认证的 FS；XS/VS 写入仍阻断。SD 是只读派生位，由 FS/XS/VS 任一 Dirty 自动生成，不能直接写入。MPP 保留值 2 及目标未实现的 S/U 值在产生效果前拒绝；实际写值和其余 WARL 仍必须经后端逐次认证。其他 CSR 阻断，不宣称完全覆盖。 |
| status 别名 | `sstatus` 仅从应用 `mstatus` 按认证可见掩码生成，写回只生成 `mstatus` 效果，不接受独立 `sstatus` 副本；隐藏位保留。应用快照和 loader 临时中断屏蔽状态不可混用。 |
| MRET / SRET | MRET 支持返回 M/S/U；SRET 支持返回 S/U，U 执行 xRET 非法，S 执行 MRET 非法，S 执行 SRET 时检查 TSR。按基线更新 IE/PIE/PP；返回低于 M 时清 MPRV。保留其他状态位；保留的 MPP 编码及未实现 mode 不会猜测。 |
| 同步 trap | ECALL 的 M/S/U cause 分别为 11/9/8；原生 EBREAK 的调试路由和 mtval 由 profile 明确认证。低特权异常按 `medeleg` 路由，M 异常不降至 S；更新目标 xepc/xcause/xtval 和状态栈。同步异常在 direct/vectored 两种 tvec 模式下均进入 BASE。真实 patch 与原生 EBREAK 不混淆。 |
| Bare 内存 | 仅对认证的普通 RAM 发起一次精确宽度访问。S 存在时从同一应用 CSR 快照读取 `satp`；Sv32 在访问之前拒绝。应用 `mstatus.MPRV/MPP` 决定有效特权级，mock policy 必须明确认证该有效模式下普通 RAM 的访问权限，未知时拒绝。无需地址翻译不等于绕过权限、cache 或总线语义。 |

模拟 trap/xRET 时，mock 在 CSR 后提交模拟的 privilege，再最后写 DPC；任何 CSR、privilege、DPC 的部分失败或不明结果均 Blocked，不盲重试。真实 `dcsr.prv`、Debug resume、CSR 副作用和目标物理地址映射均未接入或验证；Host 必须验证指令起点及 patch 地址与应用地址之间的映射。MPU/MMU 规则仿真、hypervisor、异步中断、SFENCE、WFI 及真实硬件浮点和原子语义不在本阶段。`satp` 写入当前只支持读取，TVM 在 S-mode 访问 satp 时触发非法候选；不擅自生成其他未模型化异常。

设计依据：[RISC-V privileged 规范](https://docs.riscv.org/reference/isa/_attachments/riscv-privileged.pdf) 的 trap/xRET 和 CSR 规则（其版本说明记录了 1.12 引入的 MPRV 变化），以及 [Supervisor 规范](https://docs.riscv.org/reference/isa/v20260120/priv/supervisor.html)；本地 SDK 中相关 CSR 位定义可作为名称依据，不能证明目标实际规范版本、WARL 或额外扩展。以上只代表纯模型与 mock 测试，不是 RTOS 或硬件验收。

## 兼容的旧 M-mode 特权纯模型（未接硬件）

`plan_mmode(P, original, regs, capabilities, state, profile)` 只生成 `MachineEffect`：GPR 差量、CSR 写入计划、下一 PC、目标特权级及可选 trap 原因；不会读取、写入 CSR 或运行指令。`MachineState` 必须来自**被调试应用的停机快照**，不能使用 tiny loader 临时关闭中断后的 `mstatus`。没有应用特权级、所需 CSR 或目标行为时返回 `NeedsState`，S/U 当前状态和返回 S/U 的 `MRET` 返回 `Unsupported`。

- 支持 `CSRRW/CSRRS/CSRRC` 和三种立即数形式的条件读写规则。仅 `mscratch` 在调用方以 `PlainReadWrite` 证明完整 32 位写入无额外副作用时允许写计划；`mvendorid/marchid/mimpid/mhartid` 必须经 `PlainReadOnly` 确认，写入尝试返回 `IllegalInstruction`；`mstatus/misa/mtvec/mepc/mcause/mtval` 暂为可信只读快照，写尝试返回 `Unsupported`。其他 CSR、计数器、WARL 或副作用未确认的写入不支持。`CSRRW[I] rd=x0` 不需要 CSR 值；`CSRRS/CSRRC` 即使 rd=x0 仍是读，只有 rs1 编号为 x0 或 zimm=0 才抑制写入；非零 rs1 编号即使寄存器值为 0 仍发出写计划。
- 仅模型化返回 M-mode 的 `MRET`：PC 来自应用 `mepc`，MIE←MPIE、MPIE←1；MPP 根据调用方显式提供的**真实最低支持特权级**回填 U 或 M，其他 `mstatus` 位保留。`least_privilege=None` 不猜测。模型未实现返回 S/U；mepc 与当前 C 扩展要求不符时拒绝。
- M-mode `ECALL` 产生 cause=11、`mepc=P`、`mtval=0` 的同步异常入口；原生 `EBREAK/C.EBREAK` 若调用方确认进入异常而非 Debug，cause=3，`mtval` 根据目标确认选 0 或 P。trap 时 MPIE←原 MIE、MIE←0、MPP←M；`mtvec` direct 和 vectored 下的**同步异常都进入 BASE**。原生 EBREAK 若实际进入 Debug，当前不模型化该 Debug entry。未知路由或 `mtval` 行为时拒绝，不可把调试器插入的 patch 和应用原生 EBREAK 混淆。
- `baseline_traps=Some(true)` 是调用方对目标的明确认证：适用下述基础规范，且不存在需要额外模型化的 trap/MRET 扩展、厂商状态、拦截或更高优先级 trigger。未知用 `None`，已知不满足用 `Some(false)`，不可因为本模型只做 M-mode 就默认认证。WFI、DRET、LR/SC 及其 reservation 行为仍不支持。

模型依据 [RISC-V privileged 1.13 的 M-mode trap 与 xRET 规则](https://docs.riscv.org/reference/isa/v20260120/priv/machine.html) 和 [Zicsr 2.0 的 CSR 读写抑制规则](https://docs.riscv.org/reference/isa/v20260120/unpriv/zicsr.html)；其中 EBREAK 的 `mtval` 可为 0 或原地址，必须以目标为准。本地 HPM6880 SDK `soc/HPM6800/HPM6880/hpm_csr_regs.h` 定义了相关 CSR 和 MIE/MPIE/MPP 位，`toolchains/trap.c` 定义了 M-mode ECALL=11、breakpoint=3；头文件并不证明芯片实际特权规范版本或 CSR 的具体 WARL 行为。历史 `HPM6880 HIL 记录`（原 `docs/HIL-2026-11-02-RTOS-DFPU-HPM6800.md`）的 hart 0 曾报告 `misa=0x4094112d`，其中 S/U 位均为 1；这是历史证据而非本次目标探测，**不可默认 M-only**。

`MachineEffect` 只是模型，不保证真实 debug 写 CSR 能重现 trap 硬件侧效应或 WARL，也不保证 `dpc`/`dcsr`、Debug resume 与应用异常入口等价。真实提交器必须先核实 target/profile 和 CSR 写回能力，在 halted 状态保护原有上下文，正确处理 GPR、CSR、特权级和最后的 DPC；部分失败保持 halt 且不得盲目重试。计数器、异步中断、trigger、NMI、LR/SC reservation 和精确异常优先级仍是单独验收条件。当前只有内存 mock CSR backend 和提交流程，没有真实目标 CSR backend，不代表 RTOS 已安全。

## RAM 访问的强制契约

本目录没有真实目标内存后端。`RamRegion::new` 只是调用方作出的**声明**，不会验证目标映射；`RamBackend::permits_exact` 必须是无 I/O 的纯检查：除普通 RAM、CPU 权限和一致性外，还要针对本次地址、方向、字节宽度证明后端能够保持目标可见的精确访问语义，不能预读、扩宽、拆分或自动重试；无法证明就返回 false。`Load::resolve` / `Store::commit` 会在读写前验证整个范围、读写许可、自然对齐和 `permits_exact`；两者都同意后最多调用后端一次。区域外、权限不足、未知及被后端拒绝的区域不会调用 read/write。Host 必须先用经过验证的目标信息证明：

1. `PureHost` 的整个范围必须是普通 RAM 或明确认证的 mock MMIO，**不是未认证外设、Flash 或未知映射**；目标本次有效特权级与实际保护配置下，已由可信 backend 确认对应 CPU 访问权限。不能以 debug 通道可读写代替 CPU 权限判定。
2. 目标保持 halted，寄存器及地址映射仍与计划使用的同一停机快照匹配；DMA、watchdog、其他总线活动及 cache 一致性已按平台隔离，数据字节序为目标当前的小端模式。若 cache 可能与 debug 访问不一致，先完成并验证维护，否则拒绝。真实后端必须逐访问证明目标可见的地址、字节宽度、方向和次数符合原指令；单个 Host API 调用不自动保证底层总线也是一次精确访问。
3. `RamRegion` 和 `permits_exact` 来自可信的、对本次停机有效的认证机制。简单构造 region 或返回 true **不能自动证明** CPU 访问合法，也不能绕开上述要求。

**MMIO mock**：`PureHost` 和 `MockHybrid` 均可显式认证一个内存内 MMIO 范围、方向和字节宽度，并模拟单次清除式读取；普通整数和 Andes GP 访存采用相同的精确访问认证。实际使用 program buffer 时仍另需 Debug 行为等价认证。mock 的认证标志不证明真实设备行为，真实设备需针对每次地址、宽度、次数、顺序、权限及副作用单独验证。未知的 MMIO 在访问前拒绝。

不支持的非对齐访问返回 `AccessError::Misaligned`，这是**阻断候选**，不假定目标一定会触发异常（某些目标支持非对齐）。范围外、权限不明或未认证的 MMIO 返回 `Denied`；读写后端失败返回 `Backend`，结果可能部分完成或不明。特别是 store 失败可能已写入部分字节，必须保持停止、记录不确定状态，不自动重试、不写 DPC。单个 Store 的 `commit` 消费该计划并只发出一次后端写调用；这不是跨进程、断线或后端部分写入的 exactly-once 保证。

## 离线会话原型与真实集成边界

1. 安装断点前确认有效指令起点和完整原码，保存等宽 patch 的恢复资料；处理跨扇区及重叠断点。单核 RTOS 的中断原状态、独立栈、cache/XPI、DMA 和失败恢复仍需遵守相邻 loader 的约束。
2. 命中后先确认属于本调试器和当前停机实例，展示现场；仅在用户请求 step/continue 后使用同一快照 plan。验证它和权限认证在提交前仍有效。unsupported、非法、异常候选或认证失败：保持 halt，报告 blocked，不恢复原址执行，也不改目标状态。
3. 普通 RAM load 获认证并读取后才形成寄存器差量；store 获认证后提交一次。随后由未来提交器写回寄存器，**最后写 DPC**。任何后端或寄存器写入失败、部分完成或结果不明，保持 halt 并记录状态，不能盲目重复。`step` 后保持 halt，`continue` 才恢复；自循环返回原地址仍是正常结果。
4. 不在每次命中时擦写／恢复 Flash。只在退出仿真或断点会话时，按照可靠的单核 Flash 事务统一恢复原始字节，维护 cache/XPI 并物理校验；失败时保持 halt 和恢复资料。该事务与真实写回器均不在本 crate 中。

## Mock 执行闭环

`prototype::Session` 是只接受 `MockTarget` 内存对象的独立原型，无真实探针接口。调用方先验证原指令起点，再用 `install` 保存完整原码、按等宽生成 patch，并保留每个扇区的原始镜像；同扇区多个断点和跨扇区 patch 可离线规划。`hit` 需要断点 cause、匹配 DPC 和 patch，并提供递增的停机事件 ID 防止重复处理同一停机；这里只记录命中，只有 `proceed(Step/Continue)` 才求值和提交。注册表和 CSR 应用快照参与规划，GPR/CSR/内存提交后最后写 DPC；step 保持停机，continue 才发出 mock resume。patch 期间不恢复，`exit` 才恢复并验证所有备份扇区；任何 flash 内容不符或目标操作结果不明都进入 Blocked，保留恢复资料且不自动重试。

Flash 事务的 snapshot、屏蔽中断、cache 前置、备份 RAM、专用栈、写入、cache 后置、校验和恢复现场的事件仅证明 mock 顺序，**没有执行这些目标动作**。原始应用 mstatus 在成功时按原值恢复；发生不确定结果时不继续恢复执行。真实接入必须在恢复运行前确认目标确实 halted、保护完整上下文、按芯片要求实现真实中断和 cache/XPI 维护、处理 DMA/watchdog，并实现可人工检查及恢复的事务；mock 的 `Blocked` 不是硬件已停住的证明。CSR 的 `csr_writable` 仅是测试对指定 CSR 及本次写值的认证声明，真实后端必须按每次写值验证 WARL、读写副作用及 Debug resume；没有默认开启这一许可。

策略由调用方显式选择：`PureHost` 为已有纯 Host 模型；`MockHybrid` 在内存中规划并模拟 program buffer 行为，**不运行真实 progbuf**。PC 相对与控制流、trap/xRET 和未认证 CSR 仍由 Host 模型处理；不将未知 Andes opcode 发给 mock planner。显式终止采用 32 位 EBREAK，压缩指令与 C.EBREAK 同一字打包；可单独规划 implicit-ebreak 布局，但当前 session 使用显式终止。容量不足、busy、cmderr、异常、超时、结果不明或恢复辅助状态失败均不自动重试，模拟状态保持 Blocked。实际 Debug Mode 的特权、异常、访问、结束原因和辅助寄存器保护仍须独立验证。

| 范围 | 目前的离线覆盖 | 边界 |
|---|---|---|
| 整数及访存 | 已解码的非 PC 相对 RV32I/M/C 运算、整型 load/store；认证的 mock RAM/MMIO 精确地址、方向、1/2/4 字节和单次调用；load x0 仍读取。 | 不改变真实总线、不证明其宽度或副作用；mock MMIO 白名单需分别指定宽度、方向、可访问范围和 Debug 行为。 |
| F/D | 符号注入、最小/最大、比较、分类、FMV、整数转换及 S/D 精度转换采用整数位级 Host 语义，不依赖 fixture；处理 NaN-box、舍入、饱和、sticky flags 和 FS。FLW/FSW/FLD/FSD 及压缩形式在 mock 中可用。 | FADD/FSUB/FMUL/FDIV/FSQRT 和四种 fused 算术调用本地 Berkeley SoftFloat 3e，18 个 S/D 助记符支持任意输入；目标状态、权限、内存和 Debug 等价仍须验证。 |
| CSR/FENCE | 已建模白名单 CSR（含统一 FCSR 状态的 `fflags`/`frm`/`fcsr`）的六种形式可在特权、WARL、逐 CSR Debug 等价和容量均认证后进入 mock；其余走已有 Host 模型。FENCE 和 FENCE.I 分别需要认证并记录 mock 事件。 | WFI 和 DRET 不支持；真实缓存/总线顺序及 FENCE.I 的目标取指一致性未验证，WFI 在 Debug Mode 不能冒称正常等待。 |
| 原子 | 模拟 AMOADD/SWAP/XOR/OR/AND/MIN/MAX/MINU/MAXU.W 和 LR.W/SC.W；一次 mock 原子事件，不拆成普通读写；模拟 reservation 干扰与 SC 失败。 | 仅认证 mock RAM；不证明 DMA 之间的真实原子性或 Debug 停机后的 reservation。没有硬件能力证明时禁止声称透明。 |
| Andes DSP P0.5 | 默认支持 249 条 DSP 指令；未知编码在副作用前拒绝。 | QEMU 模型和工具链支持不等于实际 HPM 芯片支持；仍需确认目标能力和 CSR。 |

原生 EBREAK 不可作为自己的 patch。模拟 FP 状态更新不恢复原有 `fcsr` 而丢掉应保留的 flags；辅助状态与指令结果分开。mock 自身不模拟真实总线、CPU 保护或调试器，部分写及校验失败保持 Blocked；当前没有自动或人工恢复 API。

详尽的指令族、规划、oracle、效果与边界分别见 [COVERAGE.md](COVERAGE.md)，每条助记符的实现与测试状态见 [LEDGER.md](LEDGER.md)。

## 尚未实现及透明性边界

| 类别 | 后续可能路线与阻断点 |
|---|---|
| F/D 算术 | 使用官方 SoftFloat 3e 的本地源码子集；结果和 flags 经直接 QEMU 差分，但有限测试不是对所有输入或真实目标的证明。 |
| 其余 CSR／特权、WFI/DRET、S/U | Bare M/S/U 的受限纯模型见上；其余需要 CSR WARL/副作用、trap/debug 和中断语义及可信原子写回。原生 EBREAK/ECALL 不能直接跳过。 |
| FENCE/FENCE.I | FENCE/FENCE.I 仅 mock 事件；真实内存顺序与缓存取指一致性仍需目标后端支持。 |
| AMO、LR/SC | 仅 mock 原子事件与 reservation；真实 CPU/DMA 原子性及 Debug 停机造成的 reservation 丢失未解决。 |
| 其他标准 Z 扩展、浮点压缩访存 | 需先确认目标实际支持的 ISA、编码和语义，再逐项实现；未知、未证明权限的内存和 MMIO 均阻断。 |

纯 Host 功能性仿真不自然递增 `instret`、不重现真实 cycle、硬件 trigger 或异步中断时序，也无法凭 debug 访问自动重现 CPU 取指/访存异常。若产品要求这些效果精确透明，须有额外的目标与后端能力，当前不能承诺。未实现或未认证的 Andes 指令仍然 blocked。

## SoftFloat 3e 构建和状态隔离

官方作者发布的 [SoftFloat 3e 源码](https://www.jhauser.us/arithmetic/SoftFloat-3e.zip) 已在 `vendor/softfloat-3e` 内保留本功能需要的原样源码、许可证、逐文件哈希与 [来源记录](vendor/softfloat-3e/ORIGIN.md)。官方压缩包 SHA-256 为 `21130ce885d35c1fe73fc1e1bf2244178167e05c6747cad5f450cc991714c746`。原始 BSD 三条款的源码、二进制再分发条件与免责声明见 [COPYING.txt](vendor/softfloat-3e/COPYING.txt)。

`build.rs` 通过 `cc` crate 把 C 子集和整数 FFI 桥编译到 Cargo 的输出目录。原型支持原生 x86_64 Linux（本机 C 工具链）和 Windows x64 MSVC（Visual Studio C++ 工具链）。在两种系统上都可以运行 `cargo test -p rv32-breakpoint-step --test exact_fp` 验证浮点结果。浮点桥设置 tininess-after-rounding 和 RISC-V canonical NaN，Rust 互斥锁使 SoftFloat 的全局 rounding/flags 不会在本 crate 并发调用间串扰，每次调用重新设置状态并合并应用原 flags。真实集成时还须确认宿主进程中其他组件不会绕过该锁直接访问相同 SoftFloat 全局符号。

## 离线验证

```sh
cargo test --offline --manifest-path tiny-flashloader/runtime-flashloader/instruction-step/Cargo.toml
cargo clippy --offline --manifest-path tiny-flashloader/runtime-flashloader/instruction-step/Cargo.toml --all-targets -- -D warnings
```

本地 mock 测试验证 M/S/U 特权、异常委派及返回、非 Bare 与未经认证访问的拒绝、六种 CSR 读写形式、MRET、同步 trap、M 乘除边界、普通 RAM 的正负偏移、回绕、宽度、符号扩展、对齐、权限拒绝、load x0 和单次 store；逐项断言 mock backend 收到的原地址、字节长度和调用次数，并验证只有 4 字节精确能力的后端会在访问前拒绝 1/2 字节请求，包括模拟部分写入后失败。另可用已有 GNU RISC-V 工具和本机 QEMU 对整数样例及位级浮点 Host 语义自动差分（目前 10,803 组）；独立浮点参考程序另验证 fixture 样例，不计作 DUT 差分：

```sh
RISCV_PREFIX=/opt/rv32imac_zicsr_zifencei_multilib_b_ext-elf/bin/riscv32-unknown-elf- \
QEMU_RISCV32=/opt/Andestech/AndeSight_STD_v542/QEMU/qemu-system-riscv32 \
cargo test --offline --manifest-path tiny-flashloader/runtime-flashloader/instruction-step/Cargo.toml -- --ignored
```

QEMU 对照使用模拟的 `virt` UART 和退出设备；不是对全部指令、真实调试接口或实体芯片的验证。没有真实内存后端和硬件测试。


### Andes V5 DSP 实验范围

Mock 会话默认采用 `AndesProfile::DspV5P05`；目标已知没有该扩展时设置为 `None`，相关编码将被拒绝。默认解码支持不等于目标能力已验证；接入真实目标仍须确认扩展版本、指令边界及相关 CSR。当前 Host 纯语义实现以下已实现类别，详见 [完整清单与未实现项](ANDES_STATUS.md)：

- 按 8 / 16 位 lane 普通加减：`ADD8 SUB8 ADD16 SUB16`。
- 有符号饱和加减：`KADD8 KSUB8 KADD16 KSUB16`；无符号饱和：`UKADD8 UKSUB8 UKADD16 UKSUB16`。
- 有符号和无符号最值：`SMIN8 SMAX8 UMIN8 UMAX8 SMIN16 SMAX16 UMIN16 UMAX16`。
- 比较：`CMPEQ8 SCMPLT8 SCMPLE8 UCMPLT8 UCMPLE8 CMPEQ16 SCMPLT16 SCMPLE16 UCMPLT16 UCMPLE16`。
- 寄存器和立即数 lane 移位、舍入、饱和移位共 24 条；普通和交叉的有符号／无符号 lane 乘法 8 条；32 位乘法、累加与高位、双寄存器结果 6 条；前导位计数 9 条；减半加减 8 条。

饱和指令要求可信的应用 `ucode`（CSR 0x801）快照及经认证的普通读写策略；饱和置位 OV bit 0，其他位和已有 OV 保持，`rd=x0` 仍可置 OV。会话先校验写许可，再提交寄存器、CSR，最后更新 DPC；失败保持停止且不盲重试。普通算术/比较不改 OV。此处的 CSR 策略是 mock 集成前置条件，不证明真实调试器可安全写该 CSR。

该 profile 只对白名单精确编码采用 Andes P0.5 的 4 字节解释和等宽 EBREAK；绝不将所有 `0x7f` 前缀当成合法 32 位指令。`KMSXDA` 因 QEMU 与手册的饱和结果不一致而暂时拒绝；CoDense（含 EXEC.IT 和 NEXEC.IT）默认不支持。未经认证的缓存及系统控制不能直接透传。`RDOV`/`CLROV` 等通过已建模的 `ucode` CSR 访问支持，仍要求可信快照及后端写许可。

本机匹配工具：`/opt/Andestech/AndeSight_STD_v542/toolchains/nds32le-elf-newlib-v5/bin/riscv32-elf-as`（GNU assembler 2.42，Andes ast-v5_4_0）与 `QEMU/qemu-system-riscv32`（9.2.0，v9.2.0-391-g32902627f2）。本地 UM199 V1.0 和该汇编器是本 profile 的语义/编码依据；HPM6800 手册只指向该 DSP 资料，**尚未确认具体 HPM6880 芯片支持本 profile**。AndeSight 的 `andes-n25f` 模型需启用 `p=true,xandesv5ops=true,xandesv5isa=true` 及配置文件中的 `isa-p` / `isa-dsp`。对 247 条 DSP 指令各比较 128 个边界及固定种子样例，共 31616 次；另比较 96 组 `ucode` CSR 形式，检查寄存器和 OV，包括源目标重叠与已置位 OV。`funct3=1` 组写 x0、双寄存器奇数 rd 因 QEMU 与架构／手册观测有差异而未纳入直接通过统计；详见 [状态表](ANDES_STATUS.md)。独立运行：

```sh
cargo test --offline --test qemu_andes -- --ignored --nocapture
```

此测试在虚拟 QEMU 中运行，未连接实体硬件。它不证明真实芯片的配置、真实 CSR 调试访问或 RTOS 安全性。


XAndesPerf 的 RV32 路径另实现 22 条（包括四种分支、位域、LEA、GP 相对读写和字节搜索）；GP 相对指令的原地址、宽度与次数由现有认证内存后端保证，小端为当前模型前提。QEMU 离线比较 GP 153 组、其余算术／分支 856 组；详见 [Andes 状态表](ANDES_STATUS.md)。

经 backend 明确认证后，独立 mock 还可记录 HPM6880 `MCCTLBEGINADDR` / `MCCTLCOMMAND` 的受限写入和部分维护命令，验证顺序与故障停止；不模拟 cache 内容，也不代表真实调试接口或 cache 一致性已验证，详见状态表。


### 标准 RV32 B 扩展

标准 B 包含 Zba、Zbb、Zbs；以下 29 条采用标准编码并默认由纯 Host 解码。它们与 Andes 私有 opcode 的类似功能分别处理，默认解码支持不代表目标芯片的 ISA 能力已验证。

- Zba：`SH1ADD SH2ADD SH3ADD`。
- Zbb：`ANDN ORN XNOR CLZ CTZ CPOP MAX MAXU MIN MINU ORC.B REV8 ROL ROR RORI SEXT.B SEXT.H ZEXT.H`。
- Zbs：`BCLR BCLRI BEXT BEXTI BINV BINVI BSET BSETI`。

独立的 Zbc 也已支持 `CLMUL CLMULH CLMULR`，不包含在上述 B 的 29 条内。已用 GNU RISC-V 汇编器核对指令编码，用安装的 QEMU `rv32,zba=true,zbb=true,zbc=true,zbs=true` 对 B 与 Zbc 的 32 条各执行 96 个边界及固定种子样例，共 3072 组直接 DUT 对照；也测试 x0、源／目标重叠、保留编码、RV32 移位索引和半字对齐 32 位断点会话。结果仍不是对全部输入或真实硬件的证明。

```sh
RISCV_PREFIX=/opt/rv32imac_zicsr_zifencei_multilib_b_ext-elf/bin/riscv32-unknown-elf- \
QEMU_RISCV32=/opt/Andestech/AndeSight_STD_v542/QEMU/qemu-system-riscv32 \
cargo test --offline --test qemu_b -- --ignored --nocapture
```

编码依据：[RISC-V 官方 bitmanip 指令表](https://github.com/riscv/riscv-bitmanip/blob/main/bitmanip/overview.adoc)。
