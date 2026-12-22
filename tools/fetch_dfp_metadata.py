#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Fetch public CMSIS device descriptors from pack indexes already on disk."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from pathlib import Path
import re
import subprocess
from urllib.parse import urlparse
import xml.etree.ElementTree as ET
from zipfile import ZipFile

# These publishers use the part/series name instead of a DFP suffix.
DEVICE_NAMES = {"HDSC", "Cmsemicon", "NordicSemiconductor", "ArteryTek", "WCH", "Nations", "Nationstech"}
SUPPLEMENTS = {
    "artery.zip": "https://www.arterychip.com/download/PACK/Keil5_AT32MCU_AddOn_V2.5.6.zip",
    "wch.pack": "https://raw.githubusercontent.com/openwch/ch32f20x/d54bae0574c23504c31c40f036718d4320962950/EVT/PUB/Keil.WCH32F2xx_DFP.1.0.3.pack",
    "nsing.zip": "https://nsing.com.sg/api/dowfilebefore?did=4915",
}


def add_supplement(path, url, output):
    def extract(pack):
        for descriptor in pack.namelist():
            if not descriptor.lower().endswith(".pdsc"):
                continue
            data = pack.read(descriptor)
            root = ET.fromstring(data)
            if root.find("devices") is None:
                continue
            name = Path(descriptor).name
            version = root.find("releases/release").get("version")
            (output / name).write_bytes(data)
            yield Path(name).stem, version, url

    with ZipFile(path) as archive:
        yield from extract(archive)
        for name in archive.namelist():
            if name.lower().endswith(".pack"):
                with ZipFile(BytesIO(archive.read(name))) as inner:
                    yield from extract(inner)


def descriptor_kind(file):
    try:
        descriptor = ET.parse(file).getroot()
    except (OSError, ET.ParseError):
        return "unavailable"
    if descriptor.tag != "package":
        return "unavailable"
    return "device" if descriptor.find("devices") is not None else "component"


def fetch(entry, directory):
    vendor, name, version, base = entry
    pack = f"{vendor}.{name}"
    file = directory / f"{pack}.pdsc"
    temporary = file.with_suffix(".tmp")
    candidates = [f"{base}/{pack}.pdsc", f"https://www.keil.com/pack/{pack}.pdsc",
                  f"https://pack-asset-service.keil.arm.com/{vendor}/{name}/{version}/{pack}.pdsc"]
    kind = descriptor_kind(file)
    if kind != "unavailable":
        return pack, version, base, kind
    for url in dict.fromkeys(candidates):
        result = subprocess.run(["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                                 "--connect-timeout", "4", "--max-time", "12", "-o", str(temporary), url],
                                capture_output=True, check=False)
        if result.returncode:
            continue
        kind = descriptor_kind(temporary)
        if kind != "unavailable":
            temporary.replace(file)
            return pack, version, base, kind
    temporary.unlink(missing_ok=True)
    return pack, version, base, "unavailable"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", type=Path, nargs="+")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--exclude-vendor", action="append", default=[])
    parser.add_argument("--supplements", action="store_true", help="include device packs from the ArteryTek, NSING and WCH official sites")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    entries = {}
    for index in args.index:
        for node in ET.parse(index).getroot().iter("pdsc"):
            vendor, name, version, base = (node.get(k, "") for k in ("vendor", "name", "version", "url"))
            if not ("dfp" in name.lower() or vendor in DEVICE_NAMES):
                continue
            if not all(re.fullmatch(r"[\w.+-]+", part, re.ASCII) for part in (vendor, name, version)):
                continue
            base = base.replace("http://", "https://", 1).rstrip("/")
            origin = urlparse(base)
            if origin.scheme != "https" or not origin.netloc or origin.username or origin.password:
                continue
            if vendor in args.exclude_vendor:
                continue
            entries[(vendor, name)] = vendor, name, version, base
    counts = Counter()
    with (ThreadPoolExecutor(max_workers=16) as pool,
          (args.output / "index.tsv").open("w") as index,
          (args.output / "components.tsv").open("w") as components,
          (args.output / "unavailable.tsv").open("w") as unavailable):
        outputs = {"device": index, "component": components, "unavailable": unavailable}
        for pack, version, base, kind in pool.map(lambda e: fetch(e, args.output), sorted(entries.values())):
            counts[kind] += 1
            outputs[kind].write(f"{pack}\t{version}\t{base}\n")
            if sum(counts.values()) % 100 == 0:
                print(sum(counts.values()), "checked", dict(counts), flush=True)
    print(len(entries), "checked", dict(counts))
    if args.supplements:
        with (args.output / "index.tsv").open("a") as index:
            for name, url in SUPPLEMENTS.items():
                target = args.output / name
                if not target.exists():
                    subprocess.run(["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--max-time", "150",
                                    "--max-filesize", "100000000", "-o", str(target), url], check=True)
                for pack, version, source in add_supplement(target, url, args.output):
                    index.write(f"{pack}\t{version}\t{source}\n")


if __name__ == "__main__":
    main()
