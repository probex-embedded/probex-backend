# SPDX-License-Identifier: BSD-3-Clause
"""Exercise the shipped RV32 image offline with Python and unicorn==2.1.4."""
import struct
import unittest
from pathlib import Path

import unicorn as u
from unicorn import riscv_const as rv

RAM, BUF, SP = 0x20000000, 0x20001000, 0x20002400
FLASH, PAGE, MIB = 0x08000000, 4096, 1 << 20
INIT, ERASE, PROGRAM, READ, INFO, DEINIT, BREAK = range(RAM, RAM + 28, 4)
KEY, STAT, CTL, ADDR, OBSTAT = 0x04, 0x0C, 0x10, 0x14, 0x1C
OBR, WRP0, WRP1, OFRG, OFVR, USERCTL = 0x40, 0x48, 0x4C, 0x80, 0x84, 0x814
PG, PER, START, LK = 1, 2, 0x40, 0x80
BUSY, WPERR, ENDF = 1, 0x10, 0x20
INVALID, TIMEOUT, PROTECTED, INCOMPLETE, NOT_ERASED, WATCHDOG = 1, 2, 3, 5, 6, 7


class Target:
    def __init__(self, size=2 * MIB, control=LK | 0x1400):
        self.flash = bytearray(b'\x5a') * size
        self.reg = {STAT: 0, CTL: control, OBSTAT: 0, OBR: 0x2AA,
                    WRP0: 0x3FF, WRP1: 0x3FF, OFRG: 0x1FFF, OFVR: 0, USERCTL: 0}
        self.saved_ctl = control
        self.keys = self.busy = self.commands = 0
        self.completion = ENDF
        self.stalled = False
        self.cpu = u.Uc(u.UC_ARCH_RISCV, u.UC_MODE_RISCV32)
        image = Path(__file__).with_name('code_flash.bin').read_bytes()
        assert len(image) <= PAGE and image[24:28] == b'\x73\x00\x10\x00'
        self.cpu.mem_map(RAM, 3 * PAGE)
        self.cpu.mem_write(RAM, b'\xa5' * (3 * PAGE))
        self.cpu.mem_write(RAM, image)
        for base, length in ((FLASH, size), (0x40022000, PAGE)):
            self.cpu.mmio_map(base, length, self.read, base, self.write, base)

    def read(self, cpu, off, width, base):
        if base == FLASH:
            assert not self.busy
            return int.from_bytes(self.flash[off:off + width], 'little')
        assert width == 4
        if off == STAT and self.busy:
            if self.stalled:
                # Skip to the last iteration of the compiled wait loop. Keep
                # BUSY asserted across returns, without patching the image.
                counter, = [reg for reg in range(rv.UC_RISCV_REG_X1, rv.UC_RISCV_REG_X31 + 1)
                            if cpu.reg_read(reg) == 40_000_000]
                cpu.reg_write(counter, 1)
                return BUSY
            self.busy -= 1
            return BUSY
        return self.reg[off]

    def write(self, cpu, off, width, value, base):
        assert not self.busy and width == 4 and off % 4 == 0
        r = self.reg
        if base == FLASH:
            assert r[CTL] == PG and self.flash[off:off + 4] == b'\xff' * 4
            data = struct.pack('<I', value)
        elif off == KEY:
            assert r[CTL] & LK and value == (0x45670123, 0xCDEF89AB)[self.keys % 2]
            self.keys += 1
            if self.keys % 2 == 0:
                r[CTL] &= ~LK
            return
        elif off == STAT:
            assert value & ~(ENDF | WPERR) == 0
            r[STAT] &= ~value
            return
        elif off == ADDR:
            assert r[CTL] == PER and value % PAGE == 0
            r[ADDR] = value
            return
        else:
            assert off == CTL and not r[CTL] & LK
            if value != PER | START:
                assert value in (0, PG, PER, self.saved_ctl)
                if value & 0x1400 and self.commands:
                    assert not r[STAT], 'restoring interrupts with stale FMC flags'
                r[CTL] = value
                return
            assert r[CTL] == PER
            off = r.pop(ADDR) - FLASH
            data = b'\xff' * PAGE
        assert 0 <= off <= len(self.flash) - len(data)
        self.commands += 1
        self.busy = 2
        r[STAT] |= self.completion
        if self.completion == ENDF:
            self.flash[off:off + len(data)] = data

    def call(self, entry, *args):
        cpu = self.cpu
        cpu.reg_write(rv.UC_RISCV_REG_RA, BREAK)
        cpu.reg_write(rv.UC_RISCV_REG_SP, SP)
        for i, arg in enumerate(args):
            cpu.reg_write(rv.UC_RISCV_REG_A0 + i, arg)
        try:
            cpu.emu_start(entry, 0, count=200000)
        except u.UcError as error:
            # Unicorn 2.1.4 reports RISC-V EBREAK as an invalid instruction.
            if error.errno != u.UC_ERR_INSN_INVALID:
                raise
        assert cpu.reg_read(rv.UC_RISCV_REG_PC) == BREAK
        result = cpu.reg_read(rv.UC_RISCV_REG_A0)
        assert cpu.reg_read(rv.UC_RISCV_REG_SP) == SP
        assert not self.busy or result == TIMEOUT
        return result


class LoaderTest(unittest.TestCase):
    def test_round_trip(self):
        for size, control in ((2 * MIB, LK | 0x1400), (4 * MIB, 0x1400)):
            t = Target(size, control)
            t.busy = 2
            self.assertEqual(t.call(INIT, FLASH, size), 0)
            self.assertEqual(t.call(INFO, FLASH, BUF), 0)
            self.assertEqual(struct.unpack('<4I', t.cpu.mem_read(BUF, 16)), (size, PAGE, PAGE, PAGE))
            t.reg[STAT] = WPERR | ENDF
            self.assertEqual(t.call(ERASE, FLASH, size - 2 * PAGE, 2 * PAGE), 0)
            self.assertEqual(t.flash[-2 * PAGE - 1:], b'\x5a' + b'\xff' * (2 * PAGE))
            self.assertEqual(t.reg[CTL], control)
            data = b'\xff' * 4 + (bytes(range(256)) * 16)[4:]
            t.cpu.mem_write(BUF, data)
            self.assertEqual(t.call(PROGRAM, FLASH, size - PAGE, BUF, PAGE), 0)
            t.cpu.mem_write(BUF, bytes(PAGE))
            self.assertEqual(t.call(READ, FLASH, BUF, size - PAGE, PAGE), 0)
            self.assertEqual(t.cpu.mem_read(BUF, PAGE), data)
            # A later nonblank word must reject the whole request before word 0.
            t.cpu.mem_write(BUF, bytes(4))
            self.assertEqual(t.call(PROGRAM, FLASH, size - PAGE, BUF, PAGE), NOT_ERASED)
            self.assertEqual(t.flash[-PAGE:], data)
            self.assertEqual(t.commands, 2 + PAGE // 4 - 1)
            self.assertEqual(t.keys, 4 if control & LK else 0)
            self.assertEqual(t.call(DEINIT), 0)
            self.assertEqual(t.reg[CTL], control)
            self.assertNotEqual(t.call(INFO, FLASH, BUF), 0)

    def test_invalid_ranges(self):
        t = Target()
        size = len(t.flash)
        self.assertNotEqual(t.call(INIT, FLASH, 3 * MIB), 0)
        self.assertEqual(t.call(INIT, FLASH, size), 0)
        for args in ((ERASE, FLASH, 1, PAGE), (ERASE, FLASH, 0, 0),
                     (ERASE, FLASH, size - PAGE, 2 * PAGE),
                     (PROGRAM, FLASH, 0xFFFFFFFC, BUF, 8), (PROGRAM, FLASH, 2, BUF, 4),
                     (PROGRAM, FLASH, 0, BUF + 1, 4), (PROGRAM, FLASH, 0, BUF, 3),
                     (PROGRAM, FLASH, 0, BUF, PAGE + 4), (READ, FLASH, BUF, 0, PAGE + 1),
                     (READ, FLASH, BUF, size - 1, 2), (READ, FLASH + 4, BUF, 0, 4)):
            self.assertEqual(t.call(*args), INVALID, args)
        self.assertEqual((t.keys, t.commands), (0, 0))

    def test_protection(self):
        for regs in ({OBSTAT: 2}, {USERCTL: 1 << 5}, {OFRG: 8 << 16, OFVR: 1}, {CTL: PG}):
            t = Target()
            t.reg.update(regs)
            self.assertNotEqual(t.call(INIT, FLASH, len(t.flash)), 0, regs)
            self.assertEqual((t.keys, t.commands), (0, 0))
        for reg, value, page in ((OBSTAT, 4, 7), (WRP0, 0x70007, 7), (WRP1, 0x03FF03FF, 1023)):
            t = Target(4 * MIB)
            t.reg[reg] = value
            self.assertEqual(t.call(INIT, FLASH, len(t.flash)), 0)
            self.assertEqual(t.call(ERASE, FLASH, (page - 1) * PAGE, 2 * PAGE), PROTECTED)
            self.assertEqual(t.call(PROGRAM, FLASH, page * PAGE, BUF, 4), PROTECTED)
            self.assertEqual((t.keys, t.commands), (0, 0))
            self.assertEqual(t.call(ERASE, FLASH, 8 * PAGE, PAGE), 0)

    def test_hardware_error(self):
        for flags, expected in ((WPERR, PROTECTED), (WPERR | ENDF, PROTECTED), (0, INCOMPLETE)):
            t = Target()
            self.assertEqual(t.call(INIT, FLASH, len(t.flash)), 0)
            t.completion = flags
            self.assertEqual(t.call(ERASE, FLASH, 0, 2 * PAGE), expected)
            self.assertEqual((t.commands, t.reg[STAT], t.reg[CTL]), (1, 0, LK | 0x1400))
            t.flash[:8] = b'\xff' * 8
            self.assertEqual(t.call(PROGRAM, FLASH, 0, BUF, 8), expected)
            self.assertEqual((t.commands, t.reg[STAT], t.reg[CTL]), (2, 0, LK | 0x1400))
            self.assertEqual(t.call(DEINIT), 0)

    def test_timeout_cleanup(self):
        for args, flags, mode in (((ERASE, FLASH, 0, PAGE), ENDF, PER),
                                  ((PROGRAM, FLASH, 0, BUF, 4), WPERR, PG)):
            with self.subTest(entry=hex(args[0])):
                t = Target()
                self.assertEqual(t.call(INIT, FLASH, len(t.flash)), 0)
                t.flash[:4] = b'\xff' * 4
                t.stalled, t.completion = True, flags
                self.assertEqual(t.call(*args), TIMEOUT)
                self.assertEqual(t.call(DEINIT), TIMEOUT)
                self.assertEqual(t.reg[CTL], mode)
                t.stalled = False
                self.assertEqual(t.call(DEINIT), 0)
                self.assertEqual((t.reg[STAT], t.reg[CTL], t.commands), (0, t.saved_ctl, 1))

    def test_idle_cleanup_preserves_application_flags(self):
        t = Target()
        t.reg[STAT] = ENDF
        self.assertEqual(t.call(INIT, FLASH, len(t.flash)), 0)
        self.assertEqual(t.call(DEINIT), 0)
        self.assertEqual(t.reg[STAT], ENDF)

    def test_hardware_watchdog_rejected_before_unlock(self):
        t = Target()
        t.reg[OBR] &= ~(1 << 9)
        self.assertEqual(t.call(INIT, FLASH, len(t.flash)), WATCHDOG)
        self.assertEqual(t.call(INFO, FLASH, BUF), INVALID)
        self.assertEqual(t.call(DEINIT), 0)
        self.assertEqual((t.keys, t.commands, t.reg[CTL]), (0, 0, t.saved_ctl))


if __name__ == '__main__':
    unittest.main()
