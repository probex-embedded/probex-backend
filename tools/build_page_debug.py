# SPDX-License-Identifier: BSD-3-Clause
"""Compile reviewed page profiles, without depending on the package inventory."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

from build_stm32_sector_debug import (CRATE, MANIFEST, TOOLS, build_native_loader,
                                      encode_manifest, fingerprint, read_json)

ASSETS = TOOLS.parent / "assets"
PROFILES = TOOLS / "page-debug-profiles.json"
IDS = TOOLS / "page-debug-ids.tsv"


def extract(text, family):
    rows = []
    for hi, lo, name, size in re.findall(
            r"0x([\da-fA-F]{4})_?([\da-fA-F]{4})\s+(AT32F[\w-]+)\s+(\d+)\s*KB", text):
        if not name.startswith(family):
            raise ValueError(name)
        rows.append((name, int(hi + lo, 16), int(size)))
    if not rows:
        raise ValueError(f"Missing PID table for {family}")
    return rows


def manual_rows(profiles, directory):
    if not directory:
        return IDS.read_bytes()
    lines = ["device\tpid\tkib"]
    for family, p in profiles.items():
        if "classes" not in p:
            continue
        pdf = directory / (family + ".pdf")
        if hashlib.sha256(pdf.read_bytes()).hexdigest() != p["sha256"]:
            raise ValueError(f"Unreviewed revision of {pdf}")
        text = subprocess.check_output(["pdftotext", "-layout", pdf, "-"], text=True)
        if not re.search(r"UID\[95:88\].*?0x%02x\b" % p["uidSeries"], text, re.I):
            raise ValueError(f"Review UID series for {family}")
        lines.extend(f"{n}\t{pid:#010x}\t{k}" for n, pid, k in extract(text, family))
    return ("\n".join(lines) + "\n").encode()


KINETIS = read_json(TOOLS / "kinetis-banks.json")


CLASS_MASK = 0xfffff000


def layouts(profiles):
    """One hardware identity per controller class and erase layout, independent of packages."""
    for family, p in profiles.items():
        if "sdid" in p:
            sdid = int(p["sdid"], 16)
            code = sdid if "loader" in p else sdid << 16
            if code & ~int(p.get("mask", "0xffff0070"), 16):
                raise ValueError(f"Unmasked SDID for {family}")
            prefix = family if "loader" in p else f"M{family}Z"
            yield family, prefix, code, [p["kib"]], 1024, int(p.get("tag", p["sdid"]), 16)
            continue
        groups = {}
        for size, signature in p["classes"].items():
            code = int(signature, 16)
            if code & ~CLASS_MASK:
                raise ValueError(f"Unmasked class for {family}")
            unit, = [int(u) for u, sizes in p["sectors"].items() if int(size) in sizes]
            groups.setdefault((code, unit), []).append(int(size))
        if sorted(sum(p["sectors"].values(), [])) != sorted(map(int, p["classes"])):
            raise ValueError(f"Uncovered sector geometry for {family}")
        for (code, unit), sizes in groups.items():
            # Keep class tags separate from legacy per-package identifiers.
            tag = int(p["tag"], 16) | 0xe00 | min(sizes).bit_length()
            yield family, family, code, sorted(sizes), unit, tag


def verify_samples(profiles, ids):
    seen = set()
    for row in ids.decode().splitlines()[1:]:
        name, pid, size = row.split()
        code = int(pid, 16)
        if name in seen or code in seen:
            raise ValueError(f"Duplicate PID or device {row}")
        seen.update([name, code])
        family, = [f for f in profiles if name.startswith(f)]
        if hex(code & CLASS_MASK) != profiles[family]["classes"].get(size):
            raise ValueError(row)


def verify_table(profiles, ids):
    # Keep the regression sample set reproducible across PDF extractor versions.
    for family, p in profiles.items():
        if "classes" in p:
            table = b"".join(row for row in ids.splitlines(True) if row.startswith(family.encode()))
            digest = hashlib.sha256(table).hexdigest()
            if not table or digest != p.get("pidSha256"):
                raise ValueError(f"Review PID table for {family} before updating pidSha256: {digest}")


def generate(profiles):
    profiles = {**profiles, **{k:v for k,v in KINETIS.items() if "sdid" in v}}
    manifest = read_json(MANIFEST)
    result = {}
    rows, algorithms, bindings, guards, series = [], {}, [], [], []
    for family, prefix, code, capacities, unit, tag in layouts(profiles):
        kib = capacities[0]
        p = profiles[family]
        offset = p.get("ramOffset", 0)
        if offset:
            alg, label, ctrl = family.lower(), f"{family}-{kib}", "ftfa"
            params = dict(SIM_ID=code, SIM_MASK=int(p.get("mask", "0xffff0070"), 16), SIM_DENSITY={64: 5, 128: 7, 256: 9}[kib] << 24)
        else:
            sizes = p["sectors"][str(unit)]
            if (unit not in (1024, 2048) or not p["classes"]
                    or not set(sizes) <= {16, 32, 64, 128, 256}
                    or sizes != [1 << i for i in range(min(sizes).bit_length()-1, max(sizes).bit_length())]):
                raise ValueError(f"Invalid sector geometry {family}")
            alg = f"at{family[5:]}-{unit // 1024}"
            label = f"{family}-{unit // 1024}K"
            ctrl = "slib-lpm" if p["lpm"] else "slib-page"
            # Guard the RAM driver independently of the host registry.
            pairs = [f"((pid & {CLASS_MASK:#x}u) == {p['classes'][str(size)]}u && kib == {size}u)"
                     for size in sizes]
            params = dict(AT32_PAGE="(" + " || ".join(pairs) + ")", SECTOR=unit,
                          UID_SERIES=p["uidSeries"], PRESERVE=131072 if p["lpm"] else 0)
        if alg not in algorithms:
            path = ASSETS / "page-debug" / f"ProbeX-{label}.FLM"
            data = build_native_loader("arm-none-eabi-gcc", "cortex-m0plus" if offset else "cortex-m4",
                                       "ftfa-debug" if offset else "stm32f0-debug", {
                "FLASH_NAME": f'"ProbeX-{label}"', "FLASH_SIZE": (kib if offset else max(sizes))*1024,
                **params}, ["-Wall", "-Wextra", "-Werror"])
            result[path] = data
            if not offset:
                series.append(f'        "{alg}" => Some({p["uidSeries"]}),')
            bindings.append(f'        "{alg}" => include_bytes!("../../../desktop/assets/page-debug/{path.name}"),')
            algorithms[alg] = dict(name=alg, controller=ctrl, core="M0Plus" if offset else "M4",
                regions=[[0, unit]], substitute="Ftfa" if offset else "SlibPage",
                loaderPrefix=("mcux-devices-kinetis/" if family in KINETIS else
                              f"target_{prefix}" if offset else "dfp/"),
                **({"ramBase": hex(0x20000000-offset)} if offset else {}),
                workspace=[offset, 4096, 1024], fingerprint=fingerprint(data, 256))
        mask = int(p.get("mask", "0xffff0070"), 16) if offset else CLASS_MASK
        for size in capacities:
            guards.append(f'("{alg}", "{ctrl}", ("{prefix}", {tag:#x}, {code:#x}, {mask:#x}), {size}, {unit}, {str(p.get("lpm", False)).lower()})')
        rows.append(dict(part=hex(tag), algorithm=alg, code=hex(code), mask=hex(mask),
                         variants=[dict(prefixes=[prefix], kib=[[size, 0] for size in capacities])],
                         identity="sim-kl" if offset else "at-main",
                         source="nxp" if family in KINETIS else "pyocd" if offset else "inventory"))
    existing = {int(d["part"], 16) for d in manifest["devices"]
                if d["source"] not in ("inventory", "pyocd", "nxp")}
    tags = {int(r["part"], 16) for r in rows}
    if len(tags) != len(rows) or not tags or tags & existing or min(tags) <= 0 or max(tags) > 65535:
        raise ValueError("Missing or ambiguous page identities")
    referenced = {r["algorithm"] for r in rows}
    if len(referenced) != sum(len(p.get("sectors", [1])) for p in profiles.values()):
        raise ValueError("Conflicting controller layouts")
    header = "// SPDX-License-Identifier: BSD-3-Clause\n"
    result[CRATE/"src/debug_page_assets.rs"] = (header +
        "fn page_asset(name: &str) -> Option<&'static [u8]> {\n    Some(match name {\n" +
        "\n".join(bindings) + "\n        _ => return None,\n    })\n}\n").encode()
    result[CRATE/"src/debug_page_ids.rs"] = (header +
        "fn uid_series(name: &str) -> Option<u32> {\n    match name {\n" +
        "\n".join(series) + "\n        _ => None,\n    }\n}\n" +
        "fn page_identity(name: &str, controller: &str, device: (&str, u16, u32, u32), kib: u16, unit: u32, lpm: bool) -> bool {\n" +
        "    matches!((name, controller, device, kib, unit, lpm),\n" + "\n        | ".join(g.strip() for g in guards) +
        "\n    )\n}\n").encode()
    for path, data in result.items():
        if path.suffix == ".rs":
            result[path] = subprocess.run(["rustfmt", "--emit", "stdout"], input=data,
                                          stdout=subprocess.PIPE, check=True).stdout
    owned = {a["name"] for a in manifest["algorithms"] if a["controller"] in ("ftfa","slib-page","slib-lpm")}
    for key, field, new in [("algorithms","name",list(algorithms.values())), ("devices","algorithm",rows)]:
        old = manifest[key]
        index = next(i for i, a in enumerate(old) if a[field] in owned)
        manifest[key] = old[:index] + new + [a for a in old[index:] if a[field] not in owned]
    result[MANIFEST] = encode_manifest(manifest)
    print("Controller layouts:", len(rows), "drivers:", len(algorithms))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--manual-dir", type=Path)
    args = parser.parse_args()
    profiles = read_json(PROFILES)
    artifacts = generate(profiles)
    if args.manual_dir:
        ids = manual_rows(profiles, args.manual_dir)
        verify_table(profiles, ids)
        verify_samples(profiles, ids)
        artifacts[IDS] = ids
    for path, data in artifacts.items():
        if args.check:
            if not path.exists() or path.read_bytes() != data:
                raise ValueError(f"Stale {path}")
        else:
            path.write_bytes(data)
