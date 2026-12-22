#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Generate the offline catalogs from pyOCD 0.46.1, Nordic DFP 8.32.1 and SFUD."""

import argparse
import ast
from math import prod
import json
from pathlib import Path
import re
import struct
import xml.etree.ElementTree as ET
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ASSETS = Path(__file__).resolve().parents[1] / "assets"

# Core and series for single-core targets with a plain pyOCD main Flash
# algorithm. Part variants and Flash geometry come from the actual MemoryMap.
PYOCD = [
    ("STM32F0", "M0", "STM32F051T8"),
    ("STM32F1", "M3", "STM32F103RC"),
    ("STM32F4", "M4", "STM32F412xx STM32F429xx STM32F439xx"),
    ("STM32F7", "M7", "STM32F767xx"),
    ("STM32L0", "M0+", "STM32L031x6"),
    ("STM32L4", "M4", "STM32L432xx STM32L475xx"),
    ("LPC11xx", "M0", "LPC1114FN28_102 LPC11U24FBD64_401"),
    ("LPC17xx", "M3", "LPC1768"),
    ("LPC8xx", "M0+", "LPC824M201JHI33 LPC845"),
    ("LPC54xxx", "M4", "LPC54608J512ET180"),
    ("Kinetis K", "M4", "MK20DX128xxx5 MK22FN512xxx12 MK22FN1M0Axxx12 MK28FN2M0xxx15 MK64FN1M0xxx12 MK66FN2M0xxx18 MK82FN256xxx15"),
    ("Kinetis KL", "M0+", "MKL02Z32xxx4 MKL05Z32xxx4 MKL25Z128xxx4 MKL26Z256xxx4 MKL27Z256xxx4 MKL28Z512xxx7 MKL43Z256xxx4 MKL46Z256xxx4 MKL82Z128xxx7"),
    ("Kinetis KE", "M0+", "MKE15Z256xxx7 MKE17Z256xxx7"),
    ("Kinetis KE", "M4", "MKE18F256xxx16"),
    ("Kinetis KV", "M0+", "MKV10Z128xxx7 MKV11Z128xxx7"),
    ("Kinetis KW", "M0+", "MKW01Z128xxx4 MKW24D512xxx5 MKW36Z512xxx4 MKW40Z160xxx4 MKW41Z512xxx4"),
    ("K32 L", "M0+", "K32L2B"),
    ("S32K3", "M7", "S32K344"),
    ("Air32F103", "M3", "Air32F103xx"),
    ("HC32F448", "M4", "HC32F448"),
    ("HC32F334", "M4", "HC32F334"),
    ("HC32F460", "M4", "HC32F460"),
    ("HC32F472", "M4", "HC32F472"),
    ("HC32F4A0", "M4", "HC32F4A0"),
    ("MAX326xx", "M4", "MAX32600 MAX32620 MAX32625 MAX32630 MAX32660"),
    ("NuMicro M460", "M4", "M460"),
]

def constants(statements, env):
    for stmt in statements:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    env[target.id] = stmt.value
    return env


def value(node, env):
    if isinstance(node, ast.Name):
        return value(env[node.id], env)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub)):
        a, b = value(node.left, env), value(node.right, env)
        return a + b if isinstance(node.op, ast.Add) else a - b
    if isinstance(node, ast.Dict):
        return {value(k, env): value(v, env) for k, v in zip(node.keys, node.values)}
    if isinstance(node, (ast.List, ast.Tuple)):
        return [value(v, env) for v in node.elts]
    return ast.literal_eval(node)


def memory_regions(memory, env, name, keys):
    for node in memory.args:
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == name:
            yield {k.arg: value(k.value, env) for k in node.keywords if k.arg in keys}


def reviewed_memory(devices):
    # The upstream KL26 and KL27 default maps describe smaller packages.
    # Keep the 64 KiB board map independent from the 256 KiB chip.
    for model, old_kib in [("MKL26Z256xxx4", 128), ("MKL27Z256xxx4", 64)]:
        entry = devices.get(model)
        if not entry:
            continue
        if (entry["start"], entry["size"], entry["regions"]) != (0, old_kib*1024, [[0, 1024]]):
            raise ValueError(f"Review upstream geometry for {model}")
        if old_kib == 64:
            devices["MKL27Z64VLH4"] = dict(entry, model="MKL27Z64VLH4")
        entry.update(size=256*1024, ram_start=0x1fffe000, ram_size=32768)


def pyocd(root):
    code = bytearray()
    devices = {}
    notices = []
    for series, core, files in PYOCD:
        for stem in files.split():
            path = root / f"target_{stem}.py"
            source = path.read_text(encoding="utf-8")
            assert "SPDX-License-Identifier: Apache-2.0" in source, path
            tree = ast.parse(source)
            module = constants(tree.body, {})
            found = False
            for target in tree.body:
                if not isinstance(target, ast.ClassDef):
                    continue
                env = constants(target.body, module.copy())
                memory = env.get("MEMORY_MAP")
                if not isinstance(memory, ast.Call):
                    continue
                # Ignore OTP, aliases, configuration words, and external Flash declared
                # outside the boot region. Only standard CMSIS-style algorithms are used.
                try:
                    flashes = list(memory_regions(memory, env, "FlashRegion", {
                        "start", "length", "end", "blocksize", "sector_size", "page_size", "algo",
                        "is_boot_memory", "erased_byte_value",
                    }))
                    primary = [f for f in flashes if f.get("is_boot_memory")]
                    if not primary and len(flashes) == 1:
                        primary = flashes
                    if len(primary) != 1 or not primary[0].get("algo"):
                        continue
                    flash = primary[0]
                    algo = flash["algo"]
                    ram = list(memory_regions(memory, env, "RamRegion", {"start", "length", "end"}))
                    if "VENDOR" in env:
                        vendor = value(env["VENDOR"], env)
                    elif series.startswith("Kinetis") or series == "K32 L":
                        vendor = "NXP"
                    else:
                        continue
                    for region in [flash, *ram]:
                        if "length" not in region:
                            region["length"] = region["end"] - region["start"] + 1
                except (KeyError, ValueError):
                    continue
                base = algo["load_address"]
                data = struct.pack(f"<{len(algo['instructions'])}I", *algo["instructions"])
                start, size = flash["start"], flash["length"]
                page = algo.get("page_size") or flash.get("page_size")
                erase = flash.get("sector_size") or flash.get("blocksize")
                page = page or erase
                regions = algo.get("sector_sizes") or [[0, erase]]
                if not page or page % 4 or any(not s or s % page for _, s in regions):
                    continue
                regions = [(offset, length) for offset, length in regions if offset < size]
                if not regions or regions[0][0] != 0 or any(
                    (end - offset) % length
                    for (offset, length), end in zip(regions, [r[0] for r in regions[1:]] + [size])
                ):
                    continue
                stack = algo["begin_stack"]
                buffers = algo.get("page_buffers") or [algo.get("begin_data")]
                buffer = buffers[0]
                if buffer is None:
                    continue
                offset = lambda k: (algo[k] & ~1) - base - 4
                entries = [offset(k) for k in ("pc_init", "pc_erase_sector", "pc_program_page")]
                if any(not 0 <= e < len(data) - 4 for e in entries):
                    continue
                lower = max(base + len(data), algo["static_base"] + 4)
                if buffer < stack:
                    lower = max(lower, buffer + page)
                stack_size = (stack - lower) & ~7
                end = max(stack, buffer + page, lower)
                bound = next((r for r in ram if r["start"] <= base and end <= r["start"] + r["length"]), None)
                if bound is None or stack_size < 64 or buffer < max(base + len(data), algo["static_base"] + 4):
                    continue
                model = target.name if stem.startswith("HC32") or stem in ("Air32F103xx", "M460") else stem
                if model in devices:
                    continue
                devices[model] = dict(
                    vendor={"Maxim": "Analog Devices (Maxim)"}.get(vendor, vendor),
                    family=series, model=model, core=f"Cortex-{core}", source=path.name,
                    start=start, size=size, page=page, erased=flash.get("erased_byte_value", 255),
                    regions=regions, offset=len(code), length=len(data),
                    static_offset=algo["static_base"] - base - 4,
                    init=entries[0], erase_sector=entries[1], program_page=entries[2],
                    uninit=offset("pc_unInit") if algo.get("pc_unInit", 0) > base else None,
                    base=base, stack=stack, stack_size=stack_size, buffer=buffer,
                    ram_start=bound["start"], ram_size=bound["length"],
                )
                code.extend(data)
                found = True
            if found:
                notices.append(path.name + "\n" + "\n".join(
                    line.removeprefix("# ").strip()
                    for line in source.splitlines() if "Copyright" in line
                ))
            else:
                print("No compatible primary algorithm:", path.name)
    assert devices
    reviewed_memory(devices)
    (ASSETS / "pyocd-devices.json").write_text(json.dumps(list(devices.values()), indent=2) + "\n")
    (ASSETS / "pyocd-flash.dat").write_bytes(code)
    (ASSETS / "pyocd-catalog-NOTICE.txt").write_text(
        "pyOCD 0.46.1 · Apache-2.0\n"
        "Adapted target metadata and unchanged Flash instruction words.\n\n"
        + "\n\n".join(notices) + "\n"
    )
    print("pyOCD:", len(devices), "models")


def nordic(path, staging):
    keep_families = {"nRF51 Series", "nRF52 Series", "nRF53 Series", "nRF91 Series"}
    keep_algos = {"Flash/nrf51xxx.flm", "Flash/nrf52xxx.flm", "Flash/nrf53xx_application.flm",
                  "Flash/nrf53xx_network.flm", "Flash/nrf91xx.flm"}
    with ZipFile(path) as upstream:
        entry = "NordicSemiconductor.nRF_DeviceFamilyPack.pdsc"
        doc = ET.fromstring(upstream.read(entry))
        devices = doc.find("devices")
        for family in list(devices):
            if family.get("Dfamily") not in keep_families:
                devices.remove(family)
                continue
            for group in (n for n in family.iter() if n.tag in {"family", "subFamily", "device", "variant"}):
                for item in list(group):
                    if item.tag not in {"processor", "subFamily", "device", "variant", "memory", "algorithm",
                                       "sequences", "debugvars", "debug", "debugconfig", "debugport",
                                       "accessportV1", "accessportV2"}:
                        group.remove(item)
                    elif item.tag == "algorithm" and item.get("name") not in keep_algos:
                        group.remove(item)
        for item in list(doc):
            if item.tag not in {"vendor", "name", "url", "license", "devices"}:
                doc.remove(item)
        with ZipFile(staging / "nordic-nrf51-nrf52.pack", "w") as archive:
            def add(name, data):
                archive.writestr(ZipInfo(name), data, compress_type=ZIP_DEFLATED)
            ET.indent(doc)
            add(entry, ET.tostring(doc, encoding="utf-8", xml_declaration=True))
            for name in sorted(keep_algos | {"License/license.txt"}):
                add(name, upstream.read(name))
        (ASSETS / "nordic-dfp-LICENSE.txt").write_bytes(upstream.read("License/license.txt"))
    print("Nordic DFP:", len(list(devices.iter("device"))), "models")


def stm32f3(path, staging):
    descriptor = "Keil.STM32F3xx_DFP.pdsc"
    revision = "8a16d1ee520d23eb90fb492d966985c4070b6263"
    with ZipFile(path) as upstream:
        prefix = next(name.removesuffix(descriptor) for name in upstream.namelist()
                      if name.endswith("/" + descriptor))
        def read(name):
            return upstream.read(prefix + name)
        doc = ET.fromstring(read(descriptor))
        assert doc.findtext("license") == "LICENSE"
        assert doc.find(".//license[@spdx='Apache-2.0']") is not None
        devices = doc.find("devices")
        for family in devices.findall("family"):
            family.set("probeScriptSource", f"https://github.com/Open-CMSIS-Pack/STM32F3xx_DFP/tree/{revision}")
            family.set("probeScriptLicense", "Apache-2.0")
        algorithms = set()
        for group in (n for n in devices.iter() if n.tag in {"devices", "family", "subFamily", "device", "variant"}):
            for child in list(group):
                if child.tag == "algorithm" and child.get("default") == "1":
                    algorithms.add(child.get("name"))
                elif child.tag not in {"family", "subFamily", "device", "variant", "processor", "memory",
                                       "sequences", "debugvars", "debug", "debugconfig", "debugport",
                                       "accessportV1", "accessportV2", "flashinfo"}:
                    group.remove(child)
        for child in list(doc):
            if child.tag not in {"vendor", "name", "url", "license", "devices"}:
                doc.remove(child)
        notice = (
            "STM32F3xx_DFP: Apache-2.0 for CMSIS add-ons; the ARM flash algorithm\n"
            "sources carry the following permissive notice. Original FLM bytes are unchanged.\n\n"
        )
        for name in ("FlashDev.c", "FlashPrg.c"):
            source = read("CMSIS/Flash/STM32F3xx/" + name).decode("utf-8")
            notice += name + "\n" + source.split("*/", 1)[0] + "*/\n\n"
        notice = notice.encode()
        with ZipFile(staging / "stm32f3.pack", "w") as archive:
            def add(name, data):
                archive.writestr(ZipInfo(name), data, compress_type=ZIP_DEFLATED)
            ET.indent(doc)
            add(descriptor, ET.tostring(doc, encoding="utf-8", xml_declaration=True))
            add("LICENSE", read("LICENSE"))
            add("FLASH-NOTICE.txt", notice)
            for name in sorted(algorithms):
                add(name, read(name))
        (ASSETS / "stm32f3-dfp-NOTICE.txt").write_bytes(notice)
    print("STM32F3 DFP:", len(list(devices.iter("variant"))), "variants")


def sfud(path, write=True):
    source = path.read_text()
    vendors = dict(re.findall(r'\{"([^"]+)",\s*SFUD_MF_ID_(\w+)\}', source))
    ids = dict(re.findall(r"#define SFUD_MF_ID_(\w+)\s+(0x\w+)", source))
    rows = re.findall(r'\{"([^"]+)",\s*SFUD_MF_ID_(\w+),\s*(0x\w+),\s*(0x\w+),\s*([\dL*]+),\s*SFUD_WM_PAGE_256B,\s*([\dL*]+),\s*(0x\w+)\}', source)
    voltages = json.loads((ASSETS / "spi-nor-voltages.json").read_text())
    result = []
    manufacturer = {code: vendor for vendor, code in vendors.items()}
    for model, vendor, kind, capacity_id, capacity, sector, erase in rows:
        size = prod(int(factor.rstrip("L")) for factor in capacity.split("*"))
        jedec = [int(v, 16) for v in (ids[vendor], kind, capacity_id)]
        # Guard against erroneous size expressions and parts needing a different algorithm.
        if not 0x10 <= jedec[2] <= 0x1f or size != 1 << jedec[2]:
            continue
        four_byte = model == "W25Q256FV"
        if size > 0x1000000 and not four_byte:
            continue
        model_voltage = voltages.get(model, {})
        row = dict(vendor=manufacturer[vendor], model=model, id=jedec, capacity=size,
                   sector=prod(int(factor.rstrip("L")) for factor in sector.split("*")),
                   erase=int(erase, 16), four_byte=four_byte,
                   voltage=model_voltage.get("mv"), source=model_voltage.get("source"))
        result.append(row)
    # Supplemental models are named in SFUD's extended table. The Macronix
    # part's 4 KiB opcode and 256-byte page are documented in its data sheet.
    for alias, base in {"W25Q128JV": "W25Q128BV", "W25Q64JV": "W25Q64CV"}.items():
        assert re.search(r"/\* " + alias + r" \*/", source)
        original = next(row for row in result if row["model"] == base)
        result.append(dict(original, model=alias, voltage=voltages[alias]["mv"],
                           source=voltages[alias]["source"]))
    assert "MX25L3206E and KH25L3206E" in source
    result.append(dict(vendor="Macronix", model="MX25L3206E", id=[0xc2, 0x20, 0x16],
                       capacity=4*1024*1024, sector=4096, erase=0x20, four_byte=False,
                       voltage=voltages["MX25L3206E"]["mv"],
                       source=voltages["MX25L3206E"]["source"]))
    assert result and len({r["model"] for r in result}) == len(result)
    # Equal IDs must agree on erase geometry before sharing the auto-detected path.
    for row in result:
        same = [r for r in result if r["id"] == row["id"]]
        if len({(r["capacity"], r["sector"], r["erase"], r["four_byte"]) for r in same}) != 1:
            raise ValueError(f"Different geometries for {row['id']}")
    if write:
        catalog = ASSETS / "spi-nor-devices.json"
        previous = json.loads(catalog.read_text()) if catalog.exists() else []
        # The manufacturer inventory and model provenance are rebuilt by the
        # dedicated SPI NOR generator. Preserve them on a Programmer rebuild.
        if not any(row.get("catalog_source") for row in previous):
            catalog.write_text(json.dumps(sorted(result, key=lambda row: (row["vendor"], row["model"])), indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pyocd-builtin", type=Path, required=True)
    parser.add_argument("--nordic-dfp", type=Path, required=True)
    parser.add_argument("--stm32f3-source", type=Path, required=True)
    parser.add_argument("--sfud-header", type=Path, required=True)
    parser.add_argument("--staging", type=Path, required=True)
    args = parser.parse_args()
    args.staging.mkdir(parents=True, exist_ok=True)
    pyocd(args.pyocd_builtin)
    nordic(args.nordic_dfp, args.staging)
    stm32f3(args.stm32f3_source, args.staging)
    sfud(args.sfud_header)
