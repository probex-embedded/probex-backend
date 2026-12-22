# SPDX-License-Identifier: BSD-3-Clause
"""Build position-independent debug FLMs and their bindings from reviewed profiles."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory

from build_vendor_dfp_catalog import build_native_loader

TOOLS = Path(__file__).resolve().parent
CRATE = TOOLS.parents[1] / "crates/probex-cortex"
MANIFEST = CRATE / "debug-capabilities.json"
ASSETS = TOOLS.parent / "assets/stm32-sector-debug"
CPU = {"M3": 0x410fc230, "M4": 0x410fc240, "M7": 0x410fc270}
# The register layout, physical protection map and DFP origin form a single
# reviewed contract. Profiles select a layout, never arbitrary MMIO addresses.
LAYOUTS = {
    ("M4", "f4Dual", 16): (0x1fff7a20, 0x1fff7a10, 12, r"4[23][79]|4[67]9", "STM32F4xx_DFP/STM32F4xx_"),
    ("M7", "f7Selectable", 32): (0x1ff0f440, 0x1ff0f420, 12, r"76[5789]|77[789]", "STM32F7xx_DFP/STM32F7x_"),
    ("M3", "f4", 16): (0x1fff7a20, 0x1fff7a10, 12, r"2[0-9]{2}", "STM32F2xx_DFP/STM32F2xx_"),
    ("M4", "f4", 16): (0x1fff7a20, 0x1fff7a10, 12, r"4(?![23][79]|[67]9)[0-9]{2}", "STM32F4xx_DFP/STM32F4xx_"),
    ("M7", "f7", 32): (0x1ff0f440, 0x1ff0f420, 8, r"7[45][0-9]", "STM32F7xx_DFP/STM32F7x_"),
    ("M7", "f7", 16): (0x1ff07a20, 0x1ff07a10, 8, r"7[23][0-9]", "STM32F7xx_DFP/STM32F7x2_"),
}
WORKSPACE = [1024, 3072, 1024]  # offset, budget, stack (page buffer follows stack)


def read_json(path):
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError(f"Duplicate key in {path}")
        return obj
    return json.loads(path.read_text(), object_pairs_hook=unique)


def validate(profiles, reserved):
    if not isinstance(profiles, list) or not profiles:
        raise ValueError("Expected a nonempty sector profile list")
    parts = set(reserved)
    selectors = set()
    names = set()
    for p in profiles:
        if not isinstance(p, dict) or set(p) != {"name", "core", "variant", "unitKiB", "loader", "devices"}:
            raise ValueError("Missing or unknown sector profile fields")
        name, core, variant, unit = (p[k] for k in ("name", "core", "variant", "unitKiB"))
        if (not all(isinstance(s, str) for s in (name, core, variant))
                or not re.fullmatch(r"f[0-9]+", name) or name in names
                or type(unit) is not int or (core, variant, unit) not in LAYOUTS):
            raise ValueError(f"Invalid or duplicate driver {name}")
        names.add(name)
        _, _, slots, model_pattern, loader = LAYOUTS[core, variant, unit]
        if p["loader"] != loader or not isinstance(p["devices"], dict) or not p["devices"]:
            raise ValueError(f"Wrong loader or missing devices for {name}")
        for part, models in p["devices"].items():
            if (not re.fullmatch(r"0x[1-9a-f][0-9a-f]{0,2}", part) or int(part, 16) in parts
                    or not isinstance(models, dict) or not models):
                raise ValueError(f"Invalid or conflicting part {part}")
            parts.add(int(part, 16))
            for model, sizes in models.items():
                if not re.fullmatch(model_pattern, model) or not isinstance(sizes, list) or not sizes:
                    raise ValueError(f"Invalid model or capacities {model}")
                previous = 0
                for kib in sizes:
                    if (type(kib) is not int or kib <= previous or kib < 4 * unit
                            or kib > (slots - 4) * 8 * unit * (2 if variant == "f4Dual" else 1)
                            or (variant == "f4Dual" and kib not in (512, 1024, 2048))
                            or (variant == "f7Selectable" and kib not in (1024, 2048))
                            or (kib != 4 * unit and kib % (8 * unit))
                            or (model, kib) in selectors):
                        raise ValueError(f"Invalid or ambiguous capacity {model} {kib}")
                    previous = kib
                    selectors.add((model, kib))


def fingerprint(data, page=1024):
    # Match debug_target::fingerprint for the single PrgCode section.
    with TemporaryDirectory() as work:
        elf = Path(work) / "loader.elf"
        elf.write_bytes(data)
        binary = Path(work) / "code"
        subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", "-j", "PrgCode", elf, binary], check=True)
        code = binary.read_bytes()
        symbols = subprocess.check_output(["arm-none-eabi-nm", elf], text=True)
        entries = {name: int(addr, 16) for addr, kind, name in
                   (line.split() for line in symbols.splitlines()) if kind == "T"}
        abi = ["Init", "UnInit", "EraseSector", "ProgramPage", "ProbeXCheckRange"]
        if set(entries) != set(abi):
            raise ValueError("Unexpected FLM entry points")
        fields = struct.pack("<7I", *(entries[name] for name in abi), len(code), page)
        return hashlib.sha256(code + bytes(-len(code) % 4) + fields).hexdigest()


def generate(profiles):
    manifest = read_json(MANIFEST)
    # Only the sector driver entries belong to this tool.
    old = {a["controller"] for a in manifest["algorithms"]
           if a.get("substitute") in ("sector", "f4", "f7") and a["name"] == a["controller"] + "-sector"}
    if any(a["controller"] in old and a["name"] != a["controller"] + "-sector"
           for a in manifest["algorithms"]):
        raise ValueError("Shared controller cannot be replaced automatically")
    algorithms = {a["name"] for a in manifest["algorithms"] if a["controller"] in old}
    if any(d["identity"] in old and d["algorithm"] not in algorithms for d in manifest["devices"]):
        raise ValueError("Shared identity cannot be replaced automatically")
    if any(c["driver"] != "sector" and c["name"] in old for c in manifest["controllers"]):
        raise ValueError("Non-sector controller conflicts with generated assets")
    for section, key, owned in [("devices", "algorithm", algorithms), ("algorithms", "controller", old),
                                ("controllers", "name", old), ("identities", "name", old)]:
        manifest[section] = [item for item in manifest[section] if item[key] not in owned]
    validate(profiles, (int(d["part"], 16) for d in manifest["devices"]))
    assets = {}
    bindings = ['// SPDX-License-Identifier: BSD-3-Clause', 'fn sector_asset(name: &str) -> Option<&\'static [u8]> {',
                '    Some(match name {']
    for profile in profiles:
        name, core, variant = (profile[k] for k in ("name", "core", "variant"))
        unit = profile["unitKiB"]
        density, uid, slots, _, loader = LAYOUTS[core, variant, unit]
        ram = 0x20020000 if variant == "f7Selectable" else 0x20010000 if core == "M7" else 0x20000000
        label = "ProbeX-STM32" + name.upper()
        if (label in assets or any(c["name"] == name for c in manifest["controllers"])
                or any(i["name"] == name for i in manifest["identities"])
                or any(a["name"] == name+"-sector" for a in manifest["algorithms"])):
            raise ValueError("Duplicate sector profile")
        # Generate comparisons, never an absolute pointer table in relocatable code.
        clauses = []
        for part, devices in profile["devices"].items():
            groups = {}
            for model, sizes in devices.items():
                groups.setdefault(tuple(sizes), []).append("STM32F" + model)
            variants = [dict(prefixes=prefixes, kib=[[n, 0] for n in sizes]) for sizes, prefixes in groups.items()]
            manifest["devices"].append(dict(part=part, algorithm=name+"-sector", code=part, mask="0xfff",
                requireRevision=True, variants=variants, identity=name, source="stm32Expanded"))
            valid = " || ".join(f"kib == {n}" for n in sorted(set().union(*groups)))
            clauses.append(f"(id == {part} && ({valid}))")
        defines = dict(DUAL=int(variant == "f4Dual"), SELECTABLE=int(variant == "f7Selectable"),
                       F7=int(core == "M7"), CPU_ID=hex(CPU[core]), SMALL_BYTES=unit*1024,
                       DENSITY=hex(density), SLOTS=slots, FLASH_NAME=f'"{label}"',
                       BUFFER=hex(ram + WORKSPACE[0] + WORKSPACE[2]),
                       KNOWN_ID="(" + " || ".join(f"id == {part}" for part in profile["devices"]) + ")",
                       ACCEPTED="(" + " || ".join(clauses) + ")")
        data = build_native_loader("arm-none-eabi-gcc", "cortex-"+core.lower(), "stm32-sector-debug",
            defines, ["-mfloat-abi=soft", "-fno-jump-tables", "-fno-tree-switch-conversion",
                      "-Wall", "-Wextra", "-Werror"])
        assets[label] = data
        bindings.extend([f'        "{name}-sector" => {{',
                         f'            include_bytes!("../../../desktop/assets/stm32-sector-debug/{label}.FLM")',
                         '        }'])
        manifest["controllers"].append(dict(name=name, driver="sector", variant=variant, unitKiB=unit))
        manifest["identities"].append(dict(name=name, vendor="STMicroelectronics", codeAddress="0xe0042000",
            densityAddress=hex(density), uidAddress=hex(uid), density="upper", excludeRevisions=[]))
        u = unit * 1024
        regions = [[0,u],[4*u,4*u],[8*u,8*u]]
        if variant == "f4Dual":
            regions += [[offset + 0x100000, size] for offset, size in regions]
        manifest["algorithms"].append(dict(name=name+"-sector", loaderPrefix=loader, controller=name,
            core=core, regions=regions, fingerprint=fingerprint(data), substitute="sector",
            workspace=WORKSPACE, ramBase=hex(ram)))
    bindings.extend(["        _ => return None,", "    })", "}", ""])
    result = {ASSETS / (label+".FLM"): data for label, data in assets.items()}
    result[CRATE/"src/debug_sector_assets.rs"] = "\n".join(bindings).encode()
    result[MANIFEST] = encode_manifest(manifest)
    return result


def encode_manifest(manifest):
    def encode(value):
        if isinstance(value, list):
            return "[\n" + ",\n".join("    " + json.dumps(row) for row in value) + "\n  ]"
        return json.dumps(value)
    return ("{\n" + ",\n".join(f'  "{k}": {encode(v)}' for k,v in manifest.items()) + "\n}\n").encode()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    for path, data in generate(read_json(TOOLS/"stm32-sector-debug/profiles.json")).items():
        if args.check:
            if not path.exists() or data != path.read_bytes():
                raise SystemExit(f"Stale sector artifact {path}")
        else:
            path.write_bytes(data)
