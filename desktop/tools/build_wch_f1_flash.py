#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Import the pinned probe-rs CH32F103 user Flash algorithm (requires PyYAML)."""

import argparse
import base64
import hashlib
import json
from pathlib import Path

import yaml

ASSETS = Path(__file__).resolve().parents[1] / "assets"


class TargetLoader(yaml.SafeLoader):
    pass


def target_value(loader, _tag, node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    return loader.construct_scalar(node)


TargetLoader.add_multi_constructor("!", target_value)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    data = parser.parse_args().target.read_bytes()
    # probe-rs/probe-rs@4f4831cf74c9f6592d1bf8c062cda9198d8f4e1b, probe-rs/targets/CH32F1_Series.yaml
    assert hashlib.sha256(data).hexdigest() == "6bf59199b403be944cd20481b8d04ceeb127de97dce5d3787acb72910270e045"
    target = yaml.load(data, Loader=TargetLoader)
    algorithm = next(a for a in target["flash_algorithms"] if a["name"] == "ch32-v1-usr")
    properties = algorithm["flash_properties"]
    code = base64.b64decode(algorithm["instructions"], validate=True)
    # The image is linked at load_address. Put the return breakpoint immediately before it.
    address = algorithm["load_address"]
    image = bytes.fromhex("00 be fd e7") + code
    buffer = (address + len(code) + 15) & ~15
    stack_size = 1024
    stack = buffer + properties["page_size"] + stack_size
    devices = []
    for variant in target["variants"]:
        if variant["name"] not in {"CH32F103C6T6", "CH32F103C8T6", "CH32F103R8T6"}:
            continue
        flash = next(r["range"] for r in variant["memory_map"] if r.get("name") == "USR")
        ram = next(r["range"] for r in variant["memory_map"] if r.get("name") == "RAM")
        assert properties["address_range"]["start"] == flash["start"]
        assert flash["end"] <= properties["address_range"]["end"] and stack <= ram["end"]
        assert variant["cores"][0]["type"] == "armv7m"
        devices.append(dict(
            vendor="WCH", family="CH32F103", model=variant["name"], core="Cortex-M3",
            source="CH32F103 Code Flash", start=flash["start"], size=flash["end"] - flash["start"],
            page=properties["page_size"], erased=properties["erased_byte_value"],
            regions=[[r["address"], r["size"]] for r in properties["sectors"]],
            offset=0, length=len(image), static_offset=algorithm["data_section_offset"],
            init=algorithm["pc_init"] & ~1, uninit=algorithm["pc_uninit"] & ~1,
            erase_sector=algorithm["pc_erase_sector"] & ~1, program_page=algorithm["pc_program_page"] & ~1,
            base=address - 4, buffer=buffer, stack=stack, stack_size=stack_size,
            ram_start=ram["start"], ram_size=ram["end"] - ram["start"],
        ))
    # WCH lists C8U6 as the QFN48 option of C8T6 with the same RAM and Flash sizes.
    if not any(d["model"] == "CH32F103C8U6" for d in devices):
        c8 = next(d for d in devices if d["model"] == "CH32F103C8T6")
        devices.append(dict(c8, model="CH32F103C8U6"))
    (ASSETS / "wch-f1-flash.dat").write_bytes(image)
    (ASSETS / "wch-f1-devices.json").write_text(json.dumps(devices, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
