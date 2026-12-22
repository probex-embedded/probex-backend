#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Merge public SPI NOR part facts from the source snapshots listed in the desktop README."""

import argparse
from collections import defaultdict
import html
import json
from pathlib import Path
import re
from urllib.parse import quote, urljoin


ASSETS = Path(__file__).resolve().parents[1] / "assets"
OPENFPGA = "https://github.com/trabucayre/openFPGALoader/blob/ea44bb1beab9057da40815ef34df3e5b05938e76/src/spiFlashdb.hpp"
ZEPHYR = "https://github.com/zephyrproject-rtos/zephyr/blob/9f0253dcc66c/"
WINBOND = "https://winbond.com/export/sites/winbond/product-selection-guide/file/2026-Product-Selection-Guide-Winbond-Code-Storage-Flash-Memory.pdf"
MACRONIX = "https://www.macronix.com/CachePages/zh-tw-Product-NORFlash-SerialFlash.aspx"
ISSI = "https://www.issi.com/WW/pdf/PSG.pdf#page=9"
NATIONALCHIP = "https://document.nationalchip.com/en/hardware/外部器件兼容性列表/外部器件兼容性列表/"


def density(text):
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([kmg])(?:\s*b(?:it)?)?", text.strip(), re.I)
    if m:
        return int(float(m[1]) * 1024 ** ("KMG".index(m[2].upper()) + 1) / 8)
    return None


def voltage(text):
    m = re.search(r"(\d+\.\d+|\d+)\s*[Vv]?\s*[-~～–—]\s*(\d+\.\d+|\d+)\s*[Vv]?", text)
    if m:
        lo, hi = (round(float(x) * 1000) for x in m.groups())
        if 900 <= lo <= hi <= 5500:
            return [lo, hi]
    return None


def row(vendor, model, capacity, source, vcc=None, nominal=None, vio=None):
    assert capacity and re.fullmatch(r"[A-Z0-9][A-Z0-9_.+-]+", model, re.I), (model, capacity)
    return dict(vendor=vendor, model=model.upper(), id=None, capacity=capacity,
                sector=0, erase=0, four_byte=False, requires_sfdp=True,
                voltage=vcc, nominal_voltage_mv=nominal, nominal_io_mv=vio,
                source=source if vcc or nominal else None, catalog_source=source)


def web_rows(path):
    # lxml is used only to generate the offline asset.
    from lxml import html as lxml_html
    for tr in lxml_html.parse(path).xpath("//tr[td]"):
        cells = [" ".join(n.text_content().split()) for n in tr.xpath("./td")]
        yield cells, tr.xpath("./td//a[@href]/@href")


def manufacturers(root):
    for kind in ("industrial", "auto"):
        address = "https://en.giantec-semi.com/NOR-Flash/" + ("Industrial-NOR-Flash" if kind == "industrial" else "Automotive-NOR-Flash")
        for cells, links in web_rows(root / f"giantec-{kind}.html"):
            if len(cells) >= 6 and cells[0].startswith("GT25") and "Q-SPI" in cells[5]:
                sheet = next((u for u in links if u.lower().endswith(".pdf")), None)
                source = urljoin(address, quote(sheet, safe="/%()")) if sheet else address
                yield row("Giantec", cells[0], density(cells[1]), source, voltage(cells[2]))

    for cells, links in web_rows(root / "gigadevice.html"):
        if len(cells) < 6 or not re.fullmatch(r"GD(?:25|55)[A-Z0-9]+", cells[0]):
            continue
        if not re.search(r"x4\b", cells[5], re.I):
            continue
        supplies = [round(float(v) * 1000) for v in re.findall(r"(\d+(?:\.\d+)?)\s*V", cells[2])]
        source = urljoin("https://www.gigadevice.com", links[0])
        supply_range = voltage(cells[2])
        yield row("GigaDevice", cells[0], density(cells[3]), source, supply_range,
                  supplies[0] if supplies and not supply_range else None,
                  supplies[1] if len(supplies) > 1 and "VIO" in cells[2] else None)

    for cells, links in web_rows(root / "macronix-all.html"):
        if len(cells) < 5 or not re.fullmatch(r"MX(?:25|66|77)[A-Z0-9]+", cells[0]):
            continue
        if "x4" not in cells[4] and "QPI" not in cells[3]:
            continue
        sheet = next((u for u in links if u.lower().endswith(".pdf")), None)
        # The cached selector groups by density. Its PDF filename also carries the size.
        size = re.search(r"\b(\d+[KMG]b)\b", sheet or "", re.I)
        if not size:
            # Product naming separates density from the two-digit capability code.
            size = re.match(r"MX\d+[A-Z]+(\dG|\d{1,4})(?:\d{2})[A-Z]", cells[0])
            if not size:
                continue
            text = size[1] if size[1].endswith("G") else size[1] + "M"
            capacity = density(text)
        else:
            capacity = density(size[1])
        source = urljoin(MACRONIX, quote(sheet, safe="/%(),")) if sheet else MACRONIX
        yield row("Macronix", cells[0], capacity, source, voltage(cells[2]))

    puya = re.compile(r'''PartNo:\s*'<a href="([^"]+)">([^<]+)</a>',\s*"Density":\s*'([^']+)',.*?"Vcc":\s*'([^']+)',.*?"IOBus":\s*'([^']+)' '''.rstrip())
    for path in sorted(root.glob("puya-*.html")):
        for url, model, size, vcc, bus in puya.findall(path.read_text()):
            if "quad" in bus.lower() and density(size):
                yield row("Puya", model.strip(), density(size), urljoin("https://www.puyasemi.com", html.unescape(url)), voltage(vcc))

    for path in sorted(root.glob("xmc-[0-9]*.json")):
        for part in json.loads(path.read_text())["result"]["list"]:
            fields = part["form_data"]
            if not density(part["keyword"]) or not re.search(r"x4\b|QPI|Quad", fields.get("Speed", ""), re.I):
                continue
            link = f"https://www.xmcwh.com/en/site/product_con/{part['id']}"
            supply = voltage(part["content_keywords"])
            exact = re.search(r"voltage\s*:\s*([^<]+)", fields.get("content", ""), re.I)
            if exact:
                listed = voltage(exact[1].lower().replace(" to ", "–"))
                if supply and listed:
                    supply = [max(supply[0], listed[0]), min(supply[1], listed[1])]
                    if supply[0] > supply[1]:
                        supply = None
            model = re.sub(r"<sup>.*?</sup>", "", part["title"]).strip()
            yield row("XMC", model, density(part["keyword"]), link, supply)

    for part in json.loads((root / "xtx-get-en.json").read_text(encoding="utf-8-sig"))["data"]:
        specs = json.loads(part["SpecJson"])
        size = density(specs.get("spec_61_10511", ""))
        description = part.get("Description") or ""
        if not size or not re.search(r"quad|四[Ii]/[Oo]|四线|四路|x4|4[Ii]/[Oo]|[四4]通道", description, re.I):
            continue
        model = part["ProductModel"]
        source = "https://www.xtxtech.com/en/Products/info.aspx?productModel=" + quote(model)
        yield row("XTX", model, size, source, voltage(specs.get("spec_61_10512", "")))

    winbond = re.compile(r"^\s*(W25[QHMU][A-Z0-9]+)\s+(\d+\s*[KMG]b)\s+(\d\.\d+\s*[-–~]\s*\d\.\d+)([^\n]*)", re.M)
    for m in winbond.finditer((root / "winbond.txt").read_text()):
        if "Quad" in m[4] or m[1].startswith("W25Q"):
            yield row("Winbond", m[1], density(m[2]), WINBOND, voltage(m[3]))

    # Individual ordering stems from the ISSI QSPI product brief and selector.
    groups = [
        ("LP", {"512E":"512K", "010E":"1M", "020E":"2M", "040E":"4M", "080D":"8M", "016D":"16M", "032D":"32M", "064D":"64M", "128F":"128M", "256D":"256M", "512MG":"512M", "512MJ":"512M", "01GG":"1G", "01GJ":"1G", "02GG":"2G", "02GJ":"2G"}, [2300, 3600]),
        ("WP", {"020E":"2M", "040E":"4M", "080D":"8M", "016D":"16M", "032D":"32M", "064D":"64M", "128F":"128M", "256D":"256M", "512MG":"512M", "512MJ":"512M", "01GG":"1G", "01GJ":"1G", "02GG":"2G", "02GJ":"2G"}, [1650, 1950]),
        ("WJ", {"032F":"32M", "064F":"64M", "128F":"128M"}, [1650, 1950]),
    ]
    for family, parts, supply in groups:
        for suffix, size in parts.items():
            lo = 1600 if family == "WP" and suffix in {"02GG", "02GJ"} else supply[0]
            yield row("ISSI", "IS25" + family + suffix, density(size), ISSI, [lo, supply[1]])


def identities(root):
    vendors = {0x01: "Spansion", 0x0b: "XTX", 0x1f: "Adesto", 0x20: "XMC", 0x62: "Sanyo", 0x85: "Puya", 0x9d: "ISSI", 0xa1: "Fudan", 0xbf: "SST", 0xc2: "Macronix", 0xc4: "Giantec", 0xc8: "GigaDevice", 0xef: "Winbond", 0x5e: "Zbit"}
    normalized = {"puya": "Puya", "gigadevice": "GigaDevice", "spansion": "Spansion", "issi": "ISSI",
                  "micron": "Micron", "microchip": "Microchip", "mxicy": "Macronix", "atmel": "Atmel"}
    for jid, body in re.findall(r"\{0x([\da-fA-F]{6}),\s*\{(.*?)\}\},", (root / "spiFlashdb-current.hpp").read_text(), re.S):
        vendor = re.search(r'\.manufacturer = "([^"]+)"', body)[1]
        if vendor.lower() == "everspin":  # MRAM, not NOR.
            continue
        vendor = normalized.get(vendor.lower(), vendor)
        model = re.search(r'\.model = "([^"]+)"', body)[1]
        sector_count = re.search(r"\.nr_sector\s*=\s*(\d+)", body)
        if not re.fullmatch(r"[\w.+-]+", model) or not sector_count or model == "W25Q25PW":
            continue
        capacity = int(sector_count[1]) * 65536
        part = row(vendor, model, capacity, OPENFPGA)
        part["id"] = list(bytes.fromhex(jid))
        part["sector"] = 4096 if ".subsector_erase = true" in body else 65536
        yield part

    bundle = json.loads((root / "spiflash-records.json").read_text())
    for p in bundle["records"]:
        if p["source"] != "zephyr" or p["type"] != "nor" or not p["size"]:
            continue
        jid = p["id"] or ""
        model = p["name"] or ""
        if not re.fullmatch(r"[0-9a-fA-F]{6}", jid) or not re.fullmatch(r"[A-Z][A-Z0-9_.+-]+", model, re.I):
            continue
        ident = list(bytes.fromhex(jid))
        vendor = p["vendor"] or vendors.get(ident[0])
        if not vendor:
            continue
        vendor = normalized.get(vendor.lower(), vendor)
        # Zephyr is a board inventory. Omit capacity typos in conventional-density IDs.
        if 0x10 <= ident[2] <= 0x1f and p["size"] != 1 << ident[2]:
            continue
        reference = f"{ZEPHYR}{p['file']}#L{p['line']}"
        part = row(vendor, model, p["size"], reference)
        part["id"] = ident
        yield part

    for vendor, model, ident, mbit in (
        ("Giantec", "GT25Q80A", "c46014", 8), ("Giantec", "GT25Q32A", "c46016", 32),
        ("XMC", "XM25QH32B", "204016", 32), ("XMC", "XM25QH16C", "204015", 16),
        ("Puya", "P25Q16SH", "856015", 16), ("Puya", "P25Q32SH", "856016", 32),
        ("Puya", "PY25Q128HA", "852018", 128),
        ("XTX", "XT25F04B", "0b4013", 4), ("XTX", "XT25F08B", "0b4014", 8),
        ("XTX", "XT25F16B", "0b4015", 16), ("XTX", "XT25F32B", "0b4016", 32),
        ("XTX", "XT25F64B", "0b4017", 64),
    ):
        part = row(vendor, model, mbit << 17, NATIONALCHIP)
        part["id"] = list(bytes.fromhex(ident))
        yield part


def build(root, base, output):
    inventory = {}
    for part in manufacturers(root):
        key = part["vendor"], part["model"]
        previous = inventory.get(key)
        if previous and previous["capacity"] != part["capacity"]:
            raise ValueError(f"Conflicting manufacturer capacities for {key}")
        if previous and previous["voltage"] and part["voltage"]:
            # Shared ordering stems use the range common to both grade listings.
            lo = max(previous["voltage"][0], part["voltage"][0])
            hi = min(previous["voltage"][1], part["voltage"][1])
            if lo <= hi:
                part["voltage"] = [lo, hi]
        if not previous or part["voltage"] or not previous["voltage"]:
            inventory[key] = part

    grouped = defaultdict(dict)
    verified = list(identities(root))
    datasheet_ids = root / "datasheet-ids.json"
    if not datasheet_ids.exists():
        datasheet_ids = ASSETS / "spi-nor-datasheet-ids.json"
    if datasheet_ids.exists():
        for item in json.loads(datasheet_ids.read_text()):
            vendor, model = item["vendor"], item["model"]
            if (vendor, model) in inventory:
                part = dict(inventory[vendor, model], id=item["id"], jedec_source=item["source"])
                verified.append(part)
    for part in [*verified, *base]:
        key = part["vendor"], part["model"].upper()
        official = inventory.get(key)
        if official and part["capacity"] != official["capacity"]:
            continue
        enriched = dict(part)
        if official:
            enriched.update({name: official[name] for name in ("voltage", "source", "catalog_source", "nominal_voltage_mv", "nominal_io_mv") if official[name] is not None})
            enriched["jedec_source"] = part.get("jedec_source") or part.get("catalog_source")
        grouped[key][tuple(part["id"])] = enriched

    result = [part for variants in grouped.values() for part in variants.values()]
    result.extend(part for key, part in inventory.items() if key not in grouped)
    result.sort(key=lambda p: (p["vendor"].lower(), p["model"], p["id"] or []))
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n")
    print(f"{len(result)} entries across {len(set(p['vendor'] for p in result))} vendors, {sum(p['id'] is not None for p in result)} with JEDEC IDs")


if __name__ == "__main__":
    from build_programmer_catalogs import sfud
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sources", type=Path)
    parser.add_argument("--output", type=Path, default=ASSETS / "spi-nor-devices.json")
    args = parser.parse_args()
    build(args.sources, sfud(args.sources / "sfud_flash_def.h", write=False), args.output)
