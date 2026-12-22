# 152 条原基线、29 条标准 B 与 3 条 Zbc 台账

本集合是项目研究基线，不代表目标已探测的完整 ISA；排除伪指令/HINT、RV64 专属、额外 Z 和 vendor。C.NOP 是 C.ADDI 的别名不重复计算。ECALL/EBREAK 另列且仅为条件 trap 模型，原生断点不能被会话当成自己的 patch。

字段：“Host”是通用纯 Host 位级/整数语义（CSR 和 trap 受策略限制）；“mock”是 Hybrid 或屏障事件；F/D 算术由 SoftFloat 3e 执行；其他 mock 事件不代表真实硬件语义。“结果”是至少一个明确结果断言，不代表穷尽；“边界”标记“部分”表示有边界样例、不表示完整覆盖。“QEMU”仅标自动比较 DUT 与 QEMU，独立参考程序不计。FP 的 10803 组对照亦不是全输入证明。

| 族 | 助记符 | 解码/规划 | 语义 | 结果 | 边界 | QEMU 差分 |
|---|---|---|---|---|---|---|
| I核心 | `LUI` | 是 | Host | 是 | 部分 | — |
| I核心 | `AUIPC` | 是 | Host | 是 | 部分 | — |
| I核心 | `JAL` | 是 | Host | 是 | 部分 | 是 |
| I核心 | `JALR` | 是 | Host | 是 | 部分 | — |
| I核心 | `BEQ` | 是 | Host | 是 | 部分 | — |
| I核心 | `BNE` | 是 | Host | 是 | 部分 | — |
| I核心 | `BLT` | 是 | Host | 是 | 部分 | 是 |
| I核心 | `BGE` | 是 | Host | 是 | 部分 | — |
| I核心 | `BLTU` | 是 | Host | 是 | 部分 | — |
| I核心 | `BGEU` | 是 | Host | 是 | 部分 | — |
| I核心 | `LB` | 是 | Host | 是 | 部分 | — |
| I核心 | `LH` | 是 | Host | 是 | 部分 | — |
| I核心 | `LW` | 是 | Host | 是 | 部分 | — |
| I核心 | `LBU` | 是 | Host | 是 | 部分 | — |
| I核心 | `LHU` | 是 | Host | 是 | 部分 | — |
| I核心 | `SB` | 是 | Host | 是 | 部分 | — |
| I核心 | `SH` | 是 | Host | 是 | 部分 | — |
| I核心 | `SW` | 是 | Host | 是 | 部分 | — |
| I核心 | `ADDI` | 是 | Host | 是 | 部分 | 是 |
| I核心 | `SLTI` | 是 | Host | 是 | 部分 | — |
| I核心 | `SLTIU` | 是 | Host | 是 | 部分 | — |
| I核心 | `XORI` | 是 | Host | 是 | 部分 | — |
| I核心 | `ORI` | 是 | Host | 是 | 部分 | — |
| I核心 | `ANDI` | 是 | Host | 是 | 部分 | — |
| I核心 | `SLLI` | 是 | Host | 是 | 部分 | — |
| I核心 | `SRLI` | 是 | Host | 是 | 部分 | — |
| I核心 | `SRAI` | 是 | Host | 是 | 部分 | — |
| I核心 | `ADD` | 是 | Host | 是 | 部分 | — |
| I核心 | `SUB` | 是 | Host | 是 | 部分 | — |
| I核心 | `SLL` | 是 | Host | 是 | 部分 | — |
| I核心 | `SLT` | 是 | Host | 是 | 部分 | — |
| I核心 | `SLTU` | 是 | Host | 是 | 部分 | — |
| I核心 | `XOR` | 是 | Host | 是 | 部分 | — |
| I核心 | `SRL` | 是 | Host | 是 | 部分 | — |
| I核心 | `SRA` | 是 | Host | 是 | 部分 | 是 |
| I核心 | `OR` | 是 | Host | 是 | 部分 | — |
| I核心 | `AND` | 是 | Host | 是 | 部分 | — |
| I系统 | `ECALL` | 是 | Host 条件 trap | 是 | 部分 | — |
| I系统 | `EBREAK` | 是 | Host 条件 trap | 是 | 部分 | — |
| M | `MUL` | 是 | Host | 是 | 部分 | 是 |
| M | `MULH` | 是 | Host | 是 | 部分 | 是 |
| M | `MULHSU` | 是 | Host | 是 | 部分 | 是 |
| M | `MULHU` | 是 | Host | 是 | 部分 | 是 |
| M | `DIV` | 是 | Host | 是 | 部分 | 是 |
| M | `DIVU` | 是 | Host | 是 | 部分 | 是 |
| M | `REM` | 是 | Host | 是 | 部分 | 是 |
| M | `REMU` | 是 | Host | 是 | 部分 | 是 |
| A | `LR.W` | 是 | mock | 是 | 部分 | — |
| A | `SC.W` | 是 | mock | 是 | 部分 | — |
| A | `AMOSWAP.W` | 是 | mock | 是 | 部分 | — |
| A | `AMOADD.W` | 是 | mock | 是 | 部分 | — |
| A | `AMOXOR.W` | 是 | mock | 是 | 部分 | — |
| A | `AMOAND.W` | 是 | mock | 是 | 部分 | — |
| A | `AMOOR.W` | 是 | mock | 是 | 部分 | — |
| A | `AMOMIN.W` | 是 | mock | 是 | 部分 | — |
| A | `AMOMAX.W` | 是 | mock | 是 | 部分 | — |
| A | `AMOMINU.W` | 是 | mock | 是 | 部分 | — |
| A | `AMOMAXU.W` | 是 | mock | 是 | 部分 | — |
| F | `FLW` | 是 | mock | 是 | 部分 | — |
| F | `FSW` | 是 | mock | 是 | 部分 | — |
| F | `FMADD.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FMSUB.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FNMSUB.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FNMADD.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FADD.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FSUB.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FMUL.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FDIV.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FSQRT.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FSGNJ.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FSGNJN.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FSGNJX.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FMIN.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FMAX.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FCVT.W.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FCVT.WU.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FMV.X.W` | 是 | Host | 是 | 部分 | 是 |
| F | `FEQ.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FLT.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FLE.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FCLASS.S` | 是 | Host | 是 | 部分 | 是 |
| F | `FCVT.S.W` | 是 | Host | 是 | 部分 | 是 |
| F | `FCVT.S.WU` | 是 | Host | 是 | 部分 | 是 |
| F | `FMV.W.X` | 是 | Host | 是 | 部分 | 是 |
| D | `FLD` | 是 | mock | 是 | 部分 | — |
| D | `FSD` | 是 | mock | 是 | 部分 | — |
| D | `FMADD.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FMSUB.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FNMSUB.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FNMADD.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FADD.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FSUB.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FMUL.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FDIV.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FSQRT.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FSGNJ.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FSGNJN.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FSGNJX.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FMIN.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FMAX.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FCVT.S.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FCVT.D.S` | 是 | Host | 是 | 部分 | 是 |
| D | `FEQ.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FLT.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FLE.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FCLASS.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FCVT.W.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FCVT.WU.D` | 是 | Host | 是 | 部分 | 是 |
| D | `FCVT.D.W` | 是 | Host | 是 | 部分 | 是 |
| D | `FCVT.D.WU` | 是 | Host | 是 | 部分 | 是 |
| C整数 | `C.ADDI4SPN` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.LW` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.SW` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.ADDI` | 是 | Host | 是 | 部分 | 是 |
| C整数 | `C.JAL` | 是 | Host | 是 | 部分 | 是 |
| C整数 | `C.LI` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.ADDI16SP` | 是 | Host | 是 | 部分 | 是 |
| C整数 | `C.LUI` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.SRLI` | 是 | Host | 是 | 部分 | 是 |
| C整数 | `C.SRAI` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.ANDI` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.SUB` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.XOR` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.OR` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.AND` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.J` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.BEQZ` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.BNEZ` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.SLLI` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.LWSP` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.JR` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.MV` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.EBREAK` | 是 | Host 条件 trap | 是 | 部分 | — |
| C整数 | `C.JALR` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.ADD` | 是 | Host | 是 | 部分 | — |
| C整数 | `C.SWSP` | 是 | Host | 是 | 部分 | — |
| C浮点 | `C.FLW` | 是 | mock | 是 | 部分 | — |
| C浮点 | `C.FSW` | 是 | mock | 是 | 部分 | — |
| C浮点 | `C.FLD` | 是 | mock | 是 | 部分 | — |
| C浮点 | `C.FSD` | 是 | mock | 是 | 部分 | — |
| C浮点 | `C.FLWSP` | 是 | mock | 是 | 部分 | — |
| C浮点 | `C.FSWSP` | 是 | mock | 是 | 部分 | — |
| C浮点 | `C.FLDSP` | 是 | mock | 是 | 部分 | — |
| C浮点 | `C.FSDSP` | 是 | mock | 是 | 部分 | — |
| Zicsr | `CSRRW` | 是 | Host 白名单 | 是 | 部分 | — |
| Zicsr | `CSRRS` | 是 | Host 白名单 | 是 | 部分 | — |
| Zicsr | `CSRRC` | 是 | Host 白名单 | 是 | 部分 | — |
| Zicsr | `CSRRWI` | 是 | Host 白名单 | 是 | 部分 | — |
| Zicsr | `CSRRSI` | 是 | Host 白名单 | 是 | 部分 | — |
| Zicsr | `CSRRCI` | 是 | Host 白名单 | 是 | 部分 | — |
| 屏障 | `FENCE` | 是 | mock 事件 | 是 | 部分 | — |
| 屏障 | `FENCE.I` | 是 | mock 事件 | 是 | 部分 | — |

结果来源：[semantics.rs](tests/semantics.rs)、[memory_and_m.rs](tests/memory_and_m.rs)、[hybrid.rs](tests/hybrid.rs)、[machine.rs](tests/machine.rs)、[privileged.rs](tests/privileged.rs)、[fcsr.rs](tests/fcsr.rs)、[exact_fp.rs](tests/exact_fp.rs)。差分来源：[qemu_oracle.rs](tests/qemu_oracle.rs) 与 [qemu_exact_fp.rs](tests/qemu_exact_fp.rs)。qemu_fp_oracle.rs 只对独立参考值断言，不算 DUT 差分。

CSR 指令形式不等于全部 CSR 地址：仅受控白名单，包括通过单一 canonical fcsr 处理 fflags/frm/fcsr；FS、权限、WARL 和副作用需认证。WFI/DRET/SFENCE、硬件 FENCE/FENCE.I 及 Andes 私有指令不在该分母内。

## Andes V5 DSP P0.5（独立集合）

本机 UM199 V1.0 第 3 章按助记符计 250 项，目前 249 项实现：247 条运算指令有 31616 组 QEMU 对照，两个 CSR 伪指令由 96 组 CSR 对照覆盖；1 项尚未实现。详见 [ANDES_STATUS.md](ANDES_STATUS.md)，其中单独列出 QEMU 对乘法写 x0 与奇数 rd 寄存器对的差异；这些案例不计作差分通过。该集合不证明 HPM6880 具备相应扩展，不并入标准集合。


## 标准 RV32 B（独立于上述 152 项）

以下 29 条均已实现纯 Host 语义，所有助记符均有直接结果断言；每条还有 96 个 AndeSight QEMU 标准 `rv32,zba=true,zbb=true,zbc=true,zbs=true` 的 DUT 结果对照（合计 2784），不是目标硬件验证。

| 扩展 | 助记符 |
|---|---|
| Zba（3） | `SH1ADD SH2ADD SH3ADD` |
| Zbb（18） | `ANDN ORN XNOR CLZ CTZ CPOP MAX MAXU MIN MINU ORC.B REV8 ROL ROR RORI SEXT.B SEXT.H ZEXT.H` |
| Zbs（8） | `BCLR BCLRI BEXT BEXTI BINV BINVI BSET BSETI` |

Zbc 不属于 B 的 29 项；`CLMUL CLMULH CLMULR` 已实现纯 Host 语义，每条有 96 组 QEMU 直接对照（288 组），另有 32×32 单位位组合测试。B 加 Zbc 共 32 条、3072 组 QEMU 对照。原 152 项未重新计数，标准扩展与 Andes 私有 opcode 不混合计算。
