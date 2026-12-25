// SPDX-License-Identifier: BSD-3-Clause
// CMSIS algorithm for the 4 MiB Raspberry Pi Pico 2, secure Arm core 0.
// RP2350 Boot ROM ABI: pico-sdk bootrom_constants.h and pico/bootrom.h.
#include <stdint.h>
#include <stddef.h>

#define REG(addr) (*(volatile uint32_t *)(uintptr_t)(addr))
#define BASE 0x10000000u
#define CAPACITY 0x400000u
#define SECTOR 4096u
#ifndef BLOCK
#define BLOCK SECTOR
#endif
_Static_assert(BLOCK == 256 || BLOCK == SECTOR, "invalid program unit");

const struct {
    uint16_t version;
    char name[128];
    uint16_t type;
    uint32_t start, size, page, reserved;
    uint8_t erased, pad[3];
    uint32_t program_ms, erase_ms, sectors[4];
} FlashDevice __attribute__((section(".descriptor"))) = {
    0x101, "RP2350 Pico 2 Boot ROM", 5, BASE, CAPACITY, BLOCK, 0,
    0xff, {0}, 2000, 5000, {SECTOR, 0, UINT32_MAX, UINT32_MAX}
};

typedef uintptr_t (*lookup_fn)(uint32_t, uint32_t);
typedef int (*flash_fn)(uint32_t, uint32_t, uint32_t, const void *);

static uint32_t rom_word(uintptr_t addr) {
    uint32_t word;
    __asm volatile ("ldr %0, [%1]" : "=r"(word) : "r"(addr) : "memory");
    return word;
}

static flash_fn resolve(void) {
    // Only the RP2350 ROM v2 table layout, secure Thumb entry points.
    if ((REG(0x40000000) & 0x0fffffffu) != 0x4927 ||
        (rom_word(0x10) & 0xffffff) != 0x02754d || REG(0xd0000000) != 0)
        return NULL;
    uintptr_t lookup = rom_word(0x14) >> 16;
    if (!(lookup & 1) || lookup >= 0x8000)
        return NULL;
    uintptr_t entry = ((lookup_fn)lookup)('F' | ('O' << 8), 4);
    return (entry & 1) && entry < 0x8000 ? (flash_fn)entry : NULL;
}

static int ready(void) {
    if (!(REG(0x40008000) & 2)) return 2; // PROC1_HALTED
    for (unsigned i = 0; i < 16; ++i)
        if (REG(0x5000000c + 64*i) & (1u << 26)) return 3; // DMA BUSY
    // Do not erase physical sectors behind remapped XIP addresses.
    if (REG(0x400d0034) != 0x04000000) return 4;
    return 0;
}

int Init(uint32_t address, uint32_t clock, uint32_t mode) {
    (void)clock;
    (void)mode;
    if (address != BASE || !resolve()) return 1;
    return ready();
}

int UnInit(uint32_t mode) {
    (void)mode;
    return 0;
}

static int run(uint32_t addr, uint32_t size, const void *src) {
    flash_fn op = resolve();
    if (!op || addr < BASE || addr - BASE > CAPACITY - size) return 1;
    int rc = ready();
    if (rc) return rc;
    // BOOTLOCK1 guards FLASH_OP. Never steal a lock held by the application.
    if (!REG(0x400e0810)) return 5;
    __asm volatile ("dmb" ::: "memory");
    // Storage address, secure caller, checked erase (0) or program (1).
    rc = op(0x100u | (src ? 1u << 16 : 0), addr, size, src);
    // Invalidate by address, even after a partial ROM failure. The debugger
    // verifies through the cached XIP window. Preserve unrelated cache lines.
    for (uint32_t i = 0; i < size; i += 8)
        *(volatile uint8_t *)(uintptr_t)(0x18000002u + (addr - BASE) + i) = 0;
    __asm volatile ("dsb\n isb" ::: "memory");
    REG(0x400e0810) = 0;
    return rc;
}

int EraseSector(uint32_t addr) {
    if (addr % SECTOR) return 1;
    return run(addr, SECTOR, NULL);
}

int ProgramPage(uint32_t addr, uint32_t size, const void *src) {
    uintptr_t data = (uintptr_t)src;
    if (size != BLOCK || addr % BLOCK || data < 0x20070000 || data > 0x20072000 - BLOCK)
        return 1;
    return run(addr, size, src);
}
