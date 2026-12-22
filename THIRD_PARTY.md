# Third-party components / 第三方组件

The [project license](LICENSE) covers original ProbeX code. Preserve upstream notices when redistributing source or binaries. Check the terms for the components included in your build, including device-specific restrictions.

[项目许可证](LICENSE)适用于 ProbeX 原创代码。再分发源码或二进制文件时，请保留上游声明，并核对实际打包组件的条款及适用芯片范围。

[Bundled Flash algorithm licenses and target restrictions / 内置 Flash 算法许可与适用芯片](docs/dfp-flash-NOTICE.txt)

| Component / 组件 | Source and terms / 来源与条款 |
| --- | --- |
| Berkeley SoftFloat 3e | [Origin and hashes](crates/rv32-breakpoint-step/vendor/softfloat-3e/ORIGIN.md) · [BSD terms](crates/rv32-breakpoint-step/vendor/softfloat-3e/COPYING.txt) |
| Flash algorithms and device data / 烧录算法及器件数据 | [Asset directory](desktop/assets/) · [pyOCD](desktop/assets/pyocd-catalog-NOTICE.txt) · [Nordic](desktop/assets/nordic-dfp-LICENSE.txt) · [NXP](desktop/assets/nxp-expanded-NOTICE.txt) · [ST](desktop/assets/stm32-expanded-NOTICE.txt) · [Renesas](desktop/assets/renesas-ra8-NOTICE.txt) · [WCH](desktop/assets/wch-f1-NOTICE.txt) |
| SPI NOR and FPGA | [SPI NOR](desktop/assets/spi-nor-NOTICE.txt) · [openFPGALoader and bridges](desktop/assets/fpga/NOTICE.txt) |
| Integration patches / 集成补丁 | [Patch sets](patches/) for [OpenOCD](https://github.com/openocd-org/openocd), [probe-rs](https://github.com/probe-rs/probe-rs) and [openFPGALoader](https://github.com/trabucayre/openFPGALoader). Check the license of each upstream tree before distributing a patched build. |
| Rust dependencies / Rust 依赖 | [Host lockfile](Cargo.lock) · [Desktop lockfile](desktop/Cargo.lock) |

Run `cargo metadata --locked --format-version 1` in each workspace to identify dependency versions and declared licenses. For bundled data, consult the accompanying NOTICE and LICENSE files in [assets](desktop/assets/) and [tools](desktop/tools/).

在两个工作区分别执行 `cargo metadata --locked --format-version 1` 可查询依赖版本和声明的许可证。内置数据的声明和许可文件见 [assets](desktop/assets/) 和 [tools](desktop/tools/)。
