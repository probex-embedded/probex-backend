# Andes 离线实现状态

以本机 AndeSight STD v5.4.2 的 UM199 V1.0 第 3 章为**明确的统计集合**：该章涵盖 RV32/RV64 共用指令，188 个编号小节、250 个不同助记符（含 `.U` 变体，逗号分列；包含本章两个 CSR 伪指令 `RDOV` / `CLROV`；不含第 4 章 RV64-only、其他 Andes 扩展及 HINT）。本集合不是实际 HPM6880 已具备的指令清单，实际 profile 仍未确认。Mock 会话默认启用已实现 profile；若已知目标没有 DSP，则显式配置为 None 并拒绝相关编码。

当前对其中 **249/250 个助记符**实现独立纯 Host 语义，余下 1 个尚未实现；该数字不计入标准 ISA 的 152 项分母。247 条 DSP 指令每条有 128 组 AndeSight QEMU 比较（共 31,616 组），比较通用结果及 OV；另有 96 组 `ucode` CSR 形式的 QEMU 比较，覆盖 RDOV/CLROV。比较覆盖不能推出每个编码、输入或目标硬件均正确。双寄存器编码的 QEMU 差分仅覆盖非零偶数 `rd`；`funct3=1` 组未以 QEMU 验证写 x0。奇数 `rd`、`x0/x1` 及 x30/x31 有单独手册语义单元测试，原因见下方。

已实现：

`ADD8`, `SUB8`, `KADD8`, `KSUB8`, `UKADD8`, `UKSUB8`, `ADD16`, `SUB16`, `KADD16`, `KSUB16`, `UKADD16`, `UKSUB16`, `SMIN8`, `SMAX8`, `UMIN8`, `UMAX8`, `SMIN16`, `SMAX16`, `UMIN16`, `UMAX16`, `CMPEQ8`, `SCMPLT8`, `SCMPLE8`, `UCMPLT8`, `UCMPLE8`, `CMPEQ16`, `SCMPLT16`, `SCMPLE16`, `UCMPLT16`, `UCMPLE16`, `SLL8`, `SLLI8`, `SLL16`, `SLLI16`, `KSLL8`, `KSLLI8`, `KSLL16`, `KSLLI16`, `SRA8`, `SRA8.U`, `SRAI8`, `SRAI8.U`, `SRA16`, `SRA16.U`, `SRAI16`, `SRAI16.U`, `SRL8`, `SRL8.U`, `SRLI8`, `SRLI8.U`, `SRL16`, `SRL16.U`, `SRLI16`, `SRLI16.U`, `MADDR32`, `MSUBR32`, `MULR64`, `MULSR64`, `SMMUL`, `SMMUL.U`, `SMUL8`, `SMULX8`, `SMUL16`, `SMULX16`, `UMUL8`, `UMULX8`, `UMUL16`, `UMULX16`, `CLRS8`, `CLRS16`, `CLRS32`, `CLO8`, `CLO16`, `CLO32`, `CLZ8`, `CLZ16`, `CLZ32`, `RADD8`, `RSUB8`, `URADD8`, `URSUB8`, `RADD16`, `RSUB16`, `URADD16`, `URSUB16`, `CRAS16`, `CRSA16`, `STAS16`, `STSA16`, `KCRAS16`, `KCRSA16`, `KSTAS16`, `KSTSA16`, `UKCRAS16`, `UKCRSA16`, `UKSTAS16`, `UKSTSA16`, `RCRAS16`, `RCRSA16`, `RSTAS16`, `RSTSA16`, `URCRAS16`, `URCRSA16`, `URSTAS16`, `URSTSA16`, `PKBB16`, `PKBT16`, `PKTT16`, `PKTB16`, `SUNPKD810`, `SUNPKD820`, `SUNPKD830`, `SUNPKD831`, `SUNPKD832`, `ZUNPKD810`, `ZUNPKD820`, `ZUNPKD830`, `ZUNPKD831`, `ZUNPKD832`, `KABS8`, `KABS16`, `KABSW`, `KADDW`, `KSUBW`, `UKADDW`, `UKSUBW`, `RADDW`, `RSUBW`, `URADDW`, `URSUBW`, `KADDH`, `KSUBH`, `MAXW`, `MINW`, `AVE`, `BITREV`, `BITREVI`, `KHM8`, `KHMX8`, `KHM16`, `KHMX16`, `ADD64`, `SUB64`, `KADD64`, `KSUB64`, `UKADD64`, `UKSUB64`, `RADD64`, `RSUB64`, `URADD64`, `URSUB64`, `KSLRA8`, `KSLRA8.U`, `KSLRA16`, `KSLRA16.U`, `KSLRAW`, `KSLRAW.U`, `RDOV`, `CLROV`, `SCLIP8`, `SCLIP16`, `SCLIP32`, `UCLIP8`, `UCLIP16`, `UCLIP32`, `SWAP8`, `SWAP16`, `UKADDH`, `UKSUBH`, `SRA.U`, `SRAI.U`, `KSLLW`, `KSLLIW`, `SMBB16`, `SMBT16`, `SMTT16`, `SMDS`, `SMDRS`, `SMXDS`, `KMABB`, `KMABT`, `KMATT`, `KMDA`, `KMXDA`, `KMADA`, `KMAXDA`, `KMADS`, `KMADRS`, `KMAXDS`, `KMSDA`, `BPICK`, `INSB`, `PBSAD`, `PBSADA`, `SMAQA`, `SMAQA.SU`, `UMAQA`, `SMAR64`, `SMSR64`, `UMAR64`, `UMSR64`, `KMAR64`, `KMSR64`, `UKMAR64`, `UKMSR64`, `SMAL`, `SMALBB`, `SMALBT`, `SMALTT`, `SMALDA`, `SMALXDA`, `SMALDS`, `SMALDRS`, `SMALXDS`, `SMSLDA`, `SMSLXDA`, `KDMBB`, `KDMBT`, `KDMTT`, `KDMABB`, `KDMABT`, `KDMATT`, `KHMBB`, `KHMBT`, `KHMTT`, `SMMWB`, `SMMWB.U`, `SMMWT`, `SMMWT.U`, `WEXT`, `WEXTI`, `KMMAC`, `KMMAC.U`, `KMMAWB`, `KMMAWB.U`, `KMMAWB2`, `KMMAWB2.U`, `KMMAWT`, `KMMAWT.U`, `KMMAWT2`, `KMMAWT2.U`, `KMMSB`, `KMMSB.U`, `KMMWB2`, `KMMWB2.U`, `KMMWT2`, `KMMWT2.U`, `KWMMUL`, `KWMMUL.U`

未实现（仍需逐组开发，不宣称不可实现）：

`KMSXDA`

## 模拟器差异与处理

在 `andes-n25f,p=true,xandesv5ops=true,xandesv5isa=true`、`isa-p=on`、`isa-dsp=on` 下，本机 QEMU 9.2.0 `v9.2.0-391-g32902627f2` 的独立最小程序观察到：

- `MADDR32 x0,a1,a2` 后读取 x0 得到非零；标准 RV32 的 x0 固定为零。相关乘法写 x0 不计入 QEMU 通过覆盖，Host 按架构保留零寄存器。
- `KMSXDA`：`rd=rs1=0x80008000`、`rs2=0x80008000`、原 OV=0 时，本机 QEMU 得到 `0x00008000`、OV=0；按本机 UM199 描述的无限精度乘积累减及 Q31 饱和得到 `0x80000000`、OV=1。依据为本机 UM199 V1.0 §3.51.2（文档页 155，操作描述延续至后页）。该编码仍被拒绝，等待匹配 P0.5 的独立参考或芯片厂商勘误；联网检索找到的 [2021 年 QEMU P 扩展补丁](https://lists.nongnu.org/archive/html/qemu-riscv/2021-02/msg00084.html) 不能证明与本机 P0.5／HPM6880 版本一致，未找到可核实的匹配版本独立模型或官方勘误。可运行 `cargo test --offline --test qemu_kmsxda_disagreement -- --ignored --nocapture` 复现；该测试记录差异，不把差异视为验证通过。
- `MULR64` 的奇数 `rd` 观察到结果起始于所编码的奇数寄存器；本机 UM199 V1.0 的 RV32 描述使用包含该寄存器的偶/奇对。Host 依该手册模型，奇数编码不计入 QEMU 通过覆盖。此差异尚未有其他独立模拟器或真实芯片验证，不推断实体芯片行为。

除上列明确排除项外，双寄存器差分包含源/目的重叠；纯模型单元测试还检查奇数 rd、寄存器对上界、x0/x1 和旧源值。任何部分提交失败必须保持停止。

## 其他 Andes 类别盘点

- 本机 UM165 V1.6 描述 XAndesPerf，包括位测试分支、立即数分支、位域/地址计算、GP 相对访存和字节匹配。RV32 `ADDIGP LBGP LBUGP LHGP LHUGP LWGP SBGP SHGP SWGP` 已用纯 Host 模型实现，经 Andes 汇编器编码、QEMU 153 组对照，以及最大正负偏移／回绕单元测试；GP 访存走已有精确宽度、权限和单次访问契约，不能默认将 Debug 访存等同 CPU 访问。另已纯 Host 实现 `BBC BBS BEQC BNEC BFOS BFOZ LEA.H LEA.W LEA.D FFB FFZMISM FFMISM FLMISM`；QEMU 对分支、位域、地址计算和字节搜索共 856 组，负分支偏移与自循环另有汇编器编码单元测试。按 UM165 V1.6 第 3.1 节并排除明确 RV64-only 形式，目前该节 RV32 22 条均已实现；字节搜索采用现有模型的小端前提。此统计不是目标硬件支持声明。
- UM165 将 `EXEC.IT` 列为 XAndesCoDense，将 `NEXEC.IT` 列为 XAndesNewCoDense。遵照当前范围，两者默认不支持；纯 Host 和 MockHybrid 均在安装断点前返回 Unsupported，无 Flash 写入，同时普通 C 与 DSP 指令不受影响。两者均需要指令表状态，当前不实现。
- HPM6880 SDK 将 `MCCTLBEGINADDR` 定义为 0x7cb、`MCCTLCOMMAND` 定义为 0x7cc。独立 mock 会话支持经显式后端认证的 M 态 `CSRRW[I] x0` 写地址、抑制写入的地址读取，以及命令 0–4、6–8、11–12、16–24、27–30（失效、回写、锁定／解锁及 tag/data 读写等 SDK 所列操作）。mock 要求调用者提供经认证的命令后 `MCCTLBEGINADDR` 精确值，因为 SDK 可在命令后读取其变化；缺值时在执行前拒绝。记录命令和地址并验证先地址后命令、命令后地址更新、DPC 最后、失败不重试。该 mock 不模拟 cache 内容，不等于真实 cache 或 Debug CSR 可安全执行。`MCCTLDATA` 的抑制写入读取／无读取写入和 tag/data 命令已作 mock：读取命令还要求提供经认证的命令后数据，写入命令要求可信数据快照。命令寄存器读取、其他 CSR 写法、未认证命令与其他系统控制仍拒绝。SDK 证据见 `hpm_sdk/soc/HPM6800/HPM6880/hpm_csr_regs.h` 与 `arch/riscv/l1c/hpm_l1c_drv.h`。
- 其他系统控制与特权扩展的具体硬件状态、副作用及调试访问尚未建模，也没有 QEMU 资格验证；未知编码保持拒绝，不送入 progbuf。
- 本机工具可启用 QEMU 的 `xandesv5ops`、`xandesv5isa`、`xandescodenseops` 配置，但 CPU 能接受选项并不证明各指令或实际 HPM 芯片可用。除 DSP 表列集合外，不给未经核实的 Andes 扩展设置总覆盖率。
