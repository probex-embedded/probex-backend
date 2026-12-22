# RV32 断点 mock：覆盖矩阵

范围是单核、等宽 patch、RV32I/M/A/F/D/C 和受限 M/S/U Bare；F/D Host 算术使用本地 SoftFloat 3e；planner 和有限差分并不证明所有硬件行为。Host `PureHost` 和纯内存 `MockHybrid` 显式选择；没有真实目标后端。表中“已实现”均为离线模型或 mock；capability 是调用方认证，不代表硬件已验证。

| 指令族 | 解码/规划 | oracle 和效果 | 限制/边界 |
|---|---|---|---|
| 标准 RV32 B（Zba/Zbb/Zbs） | 29 条标准编码，Host 整数语义；MockHybrid 已解码整数路径 | B 与 Zbc 合计 32×96 = 3072 组 QEMU 直接对照，另有 x0、保留编码和会话测试 | 目标 B 能力未实测；Zbc 单独列示 |
| Zbc | `CLMUL CLMULH CLMULR` 纯 Host 语义 | 每条 96 组 QEMU 对照，另测 32×32 单位位组合及会话 | Zbc 不属于上述 B 的 29 条；硬件能力未验证 |
| RV32I ALU、LUI/AUIPC | 已有 Host 解码；非 PC 相对可 mock program buffer | 整数结果和 x0、回绕测试 | 应用实际 ISA 需确认；计数器和中断时序不透明 |
| RV32I 分支、JAL/JALR | Host 规划，不放进 program buffer | 比较、符号、旧源、link、半字对齐、自循环测试 | 指令起点、执行权限需外部确认 |
| RV32I LB/LBU/LH/LHU/LW/SB/SH/SW | Host 和 mock hybrid；C 对应形式见下 | 精确地址、1/2/4 字节、单次调用；load x0 执行；认证的 mock RAM/MMIO | 用户自定义 MMIO 宽度、方向/副作用须逐项认证；真实总线行为未验证 |
| RV32M MUL/MULH/MULHSU/MULHU/DIV/DIVU/REM/REMU | Host 解码；非 PC 相对可 mock program buffer | 除零、溢出和混合符号测试，QEMU 样例对照 | 需确认 M 能力 |
| RV32A LR.W/SC.W、AMOADD/SWAP/XOR/OR/AND/MIN/MAX/MINU/MAXU.W | 仅 mock hybrid；非法编码拒绝 | 认证 RAM 上单个 mock 原子事件，含 aq/rl 编码、reservation 干扰、SC 失败和故障 | aq/rl 的真实内存顺序、DMA 原子性和 debug 导致 reservation 丢失未验证；不用于真实 MMIO |
| RV32C 整数 | ADDI4SPN、ADDI/NOP、LI、LUI、ADDI16SP、SRLI/SRAI/ANDI、SUB/XOR/OR/AND、SLLI、MV/ADD、J/JAL、BEQZ/BNEZ、JR/JALR、LW/SW/LWSP/SWSP | Host 和必要 mock hybrid，含编码边界 | HINT、保留编码只按现有明确白名单；未知不透传 |
| RV32C 浮点 | C.FLW/FSW/FLD/FSD 和 C.FLWSP/FSWSP/FLDSP/FSDSP | 汇编器生成的非零及最大偏移向量；单次 4/8 字节访问，FLEN=64 的 FLW NaN-box、PC+2 | 依赖 F/D、FS、单次访问和 Debug 等价认证；仅 mock |
| F/D 32 位访存及移动 | FLW/FSW/FLD/FSD mock；FMV.X.W、FMV.W.X 纯 Host | mock 字节宽度、NaN-box、FS dirty；8 字节一次逻辑调用；FMV 有 QEMU DUT 差分 | 不提供 RV64 的 FMV.X.D/FMV.D.X；真实硬件行为未验证 |
| F/D 算术与 fused | FADD/FSUB/FMUL/FDIV/FSQRT、FMADD/FMSUB/FNMSUB/FNMADD S/D，识别 rounding 和三源 | Host 使用 SoftFloat 3e 计算结果和 flags；与 QEMU 对 18 条算术编码进行直接差分，包含多种舍入与特殊值 | 仅有限离线对照；真实 debug 上下文、FPU 状态和总线行为未验收 |
| F/D 其他 | FSGNJ/FSGNJN/FSGNJX、FMIN/FMAX、FEQ/FLT/FLE、FCLASS、FCVT.W/WU↔S/D、FCVT.S.D/D.S | 纯 Host 整数位级语义，含 NaN-box、舍入、边界、sticky flags；QEMU DUT 自动差分 | 无能力或保留编码停止；未实现其他扩展的浮点指令 |
| Zicsr / 特权 | 六种 CSR 形式；受限 M/S/U 权限、alias、ECALL、EBREAK、MRET/SRET、委派；已建模 CSR（含 fflags/frm/fcsr alias）按逐地址 Debug 认证可 mock | CSR 读写抑制、WARL policy、异常和部分写失败测试；其他可 Host 模型 | 非白名单、CSR 副作用或路由未知时阻断；不模拟所有 CSR/异常/debug side effect |
| FENCE / Zifencei | FENCE 和 FENCE.I 可在各自认证后规划 | 各有独立 mock 事件和故障；DPC 最后更新 | 不模拟 cache，目标必须实现并验证内存顺序、指令可见性和 XPI 同步 |
| WFI、DRET、SFENCE 等 | 阻断 | WFI 不伪称成功：Debug Mode 的 NOP 不等于正常等待 | 无正常等待或真实目标执行方案；MPU/MMU、Sv32 按用户范围排除 |
| Andes V5 DSP P0.5（独立于标准分母） | 默认启用：249 条 arithmetic、shift、multiply、count 等，纯 Host 语义；其余阻断 | 31616 组 AndeSight QEMU DUT 直接比较寄存器及 OV | 目标实际扩展和 ucode CSR 能力尚未确认；详细助记符、QEMU 差异及未实现项见 ANDES_STATUS.md。未知 opcode 不透传。 |

`ProgbufPlan` 只包含本地字节规划：16 位原指令与 C.EBREAK 同字，32 位原指令后追加 EBREAK，受容量约束；提供隐式终止布局规划，但会话当前使用显式终止。`MockHybrid` 只通过模拟数据更新 mock；它没有向 probe/target 写 program buffer。处理程序保存和恢复 mock 辅助状态，保留指令应产生的 GPR/FPR/FCSR 效果；DPC 最后写。busy、异常、超时、未知提交或恢复失败均保持 Blocked，不盲目重复。真实状态、CSR WARL、FPR/FS、PC、异常原因及所有物理副作用要由实际后端另行验证。

[qemu_exact_fp.rs](tests/qemu_exact_fp.rs) 将 10,803 个 QEMU 结果逐项与实际位级 Host 模型比较，覆盖 18 条算术、符号/最值/比较/分类/移动、转换及舍入边界；其中 6,235 组是 18 条算术（每条至少 326 组，含每种静态与动态舍入），其余 4,568 组覆盖既有位级语义和转换；独立 qemu_fp_oracle.rs 检查的 fixture 算术参考并未与被测运算差分。均不是全部输入的证明。HPM6880 历史记录报告 hart 0 的 `misa=0x4094112d`（含 A/F/D/C/M），不是本次探测；载入前仍须确认实际目标。
