#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Opt-in Pico 2 flash benchmark. Both cores must already be halted."""
import argparse
import csv
import hashlib
from pathlib import Path
import subprocess
import time

BASE = 0x10200000
SIZE = 16 * 1024
SECTOR = 4096
HERE = Path(__file__).resolve().parent


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", required=True)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--erase-blank-10200000", action="store_true", required=True)
    args = parser.parse_args()
    before, after = args.baseline.resolve(), args.candidate.resolve()
    args.output.mkdir(exist_ok=False, parents=True)
    root = args.output.resolve()

    def command(cli, ap=0):
        return [cli, "--probe", args.probe, "--daemon", "off", "--non-interactive",
                "--transport", "swd", "--clock-hz", "20000000", "--ap", str(ap)]

    def read(address, length):
        result = subprocess.check_output(
            command(after) + ["read", hex(address), str(length)], text=True)
        data = bytearray()
        for line in result.splitlines():
            addr, rest = line.split(maxsplit=1)
            require(int(addr, 16) == address + len(data), "Unexpected dump address")
            data.extend(bytes.fromhex(rest.split("|")[0]))
        require(len(data) == length, "Short memory dump")
        return bytes(data)

    def registers(ap):
        return subprocess.check_output(command(after, ap) + ["regs"])

    def halted():
        require(read(0x40008000, 4)[0] & 3 == 3, "Halt both cores first")

    def flash(cli, block, path, address=BASE, dry=False):
        cmd = command(cli) + ["--device", "Pico2-RP2350"]
        if block is not None:
            cmd += ["--dfp", root / str(block) / "ProbeX.Pico2.pdsc"]
        cmd += ["flash", path, "--base", hex(address)]
        if dry:
            subprocess.run(cmd + ["--dry-run"], check=True)
            return
        halted()
        times = {}
        start = time.monotonic_ns()
        with subprocess.Popen(cmd, stderr=subprocess.STDOUT, stdout=subprocess.PIPE,
                              text=True) as process:
            for line in process.stdout:
                now = time.monotonic_ns()
                label = line.strip()
                times[label] = now
                print(path.name, cli.name, block, now - start, label, flush=True)
            require(process.wait() == 0, "Flash operation failed; inspect halted target")
        end = time.monotonic_ns()
        require("Flash programmed and verified" in times, "Missing verification")
        if path.stat().st_size == SIZE:
            ticks = [times[name] for name in
                     ("Erase 0/4", "Program 0/4", "Verify 0/4", "Verify 4/4")]
            return [(b - a) / 1e6 for a, b in zip(ticks, ticks[1:])] + [(end - start) / 1e6]

    for block in (256, 4096):
        subprocess.run([HERE / "build.sh", root / str(block), str(block)], check=True)
    require(int.from_bytes(read(0x40000000, 4), "little") & 0xfffffff == 0x4927,
            "Unexpected chip")
    halted()
    original = read(BASE - SECTOR, SIZE + 2 * SECTOR)
    require(original == read(BASE - SECTOR + 0x04000000, len(original)), "Stale XIP")
    require(original[SECTOR:-SECTOR] == b"\xff" * SIZE, "Test area is not blank")
    (root / "backup.bin").write_bytes(original)
    restore = root / "restore.bin"
    restore.write_bytes(original[SECTOR:-SECTOR])
    ram = read(0x20070000, 8192)
    regs = [registers(i) for i in range(2)]

    def verify(image):
        expected = original[:SECTOR] + image + original[-SECTOR:]
        for alias in (0, 0x04000000):
            require(read(BASE - SECTOR + alias, len(original)) == expected,
                    "Independent flash or neighbor check failed")
        require(ram == read(0x20070000, 8192), "Scratch RAM changed")
        require(regs == [registers(i) for i in range(2)], "Core registers changed")

    variants = [("page", before, 256), ("sector", before, 4096), ("stream", after, None)]
    for _, cli, block in variants:
        flash(cli, block, restore, dry=True)
    with (root / "times.csv").open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["round", "mode", "erase_ms", "program_ms", "verify_ms", "total_ms"])
        for i in range(6):
            image = hashlib.shake_256(f"Pico2 trial {i}".encode()).digest(SIZE)
            path = root / f"image{i}.bin"
            path.write_bytes(image)
            for name, cli, block in variants[i % 3:] + variants[:i % 3]:
                times = flash(cli, block, path)
                verify(image)
                writer.writerow([i, name, *times])
                f.flush()
    patch = root / "patch.bin"
    patch.write_bytes(b"partial page")
    flash(after, None, patch, BASE + 511)
    verify(image[:511] + patch.read_bytes() + image[511 + patch.stat().st_size:])
    flash(after, None, restore)
    verify(restore.read_bytes())
    print("Verified and restored. Both cores remain halted.")


if __name__ == "__main__":
    main()
