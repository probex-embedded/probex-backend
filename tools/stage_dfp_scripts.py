#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Stage the pinned DFP descriptors approved for offline script redistribution."""

import argparse
import csv
import hashlib
from pathlib import Path
import xml.etree.ElementTree as ET
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

MANIFEST = Path(__file__).with_name("dfp-script-sources.tsv")
APACHE_2 = Path(__file__).resolve().parents[1] / "assets" / "pyocd-LICENSE.txt"
DEVICE_TAGS = {"family", "subFamily", "device", "variant"}
SCRIPT_TAGS = {
    "processor", "memory", "debug", "debugconfig", "debugvars",
    "debugport", "accessportV1", "accessportV2", "sequences", "flashinfo",
}


def stage(archives, output):
    package = ET.Element("package")
    devices = ET.SubElement(package, "devices")
    licenses = {}
    with MANIFEST.open(encoding="utf-8", newline="") as manifest:
        rows = list(csv.DictReader(manifest, delimiter="\t"))
    for row in rows:
        path = archives / row["archive"]
        with path.open("rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        if digest != row["sha256"]:
            raise ValueError(f"{path}: SHA-256 does not match the reviewed release")
        with ZipFile(path) as archive:
            doc = ET.fromstring(archive.read(f"{row['id']}.pdsc"))
            refs = [ref.get("name").removeprefix("./") for ref in doc.findall("./licenseSets/licenseSet/license")]
            declared = doc.findtext("license")
            evidence = row.get("license_evidence")
            selected_licenses = {name: archive.read(name) for name in row["licenses"].split(",") if name}
            if not selected_licenses:
                external_license = row.get("external_license")
                if not evidence or (not external_license and row["spdx"] != "Apache-2.0"):
                    raise ValueError(f"{path}: missing archive license or reviewed vendor declaration")
                text = MANIFEST.with_name(external_license) if external_license else APACHE_2
                selected_licenses[f"LICENSE-{row['spdx']}.txt"] = text.read_bytes()
                licenses[f"licenses/{row['id']}/PROVENANCE.txt"] = (
                    f"Source archive: {row['url']}\nSHA-256: {digest}\n"
                    f"License evidence for the device debug sequences: {evidence}\n"
                    "ProbeX adapts only the device debug sequences and associated metadata.\n"
                ).encode()
            for name, license_text in selected_licenses.items():
                if not any(term in license_text for term in (
                    b"Apache License", b"Redistribution and use in source and binary forms",
                )):
                    raise ValueError(f"{path}: unexpected contents of {name}")
                licenses[f"licenses/{row['id']}/{name}"] = license_text
            for name in ("NOTICE", "NOTICE.txt", "COPYRIGHT", "COPYRIGHT.txt"):
                if name in archive.namelist():
                    licenses[f"licenses/{row['id']}/{name}"] = archive.read(name)
            for family in doc.findall("./devices/family"):
                family.set("probeScriptSource", row["url"])
                family.set("probeScriptLicense", row["spdx"])
                for node in (node for node in family.iter() if node.tag in DEVICE_TAGS):
                    if node.tag in {"device", "variant"}:
                        node.set("probePack", row["url"])
                    for child in list(node):
                        if child.tag not in DEVICE_TAGS | SCRIPT_TAGS:
                            node.remove(child)
                devices.append(family)
            print(f"{path.name}: {declared or ', '.join(refs) or evidence}")

    output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(output, "w") as archive:
        archive.writestr(ZipInfo("ProbeX.pdsc"), ET.tostring(package, encoding="utf-8"), ZIP_DEFLATED)
        for name, data in sorted(licenses.items()):
            archive.writestr(ZipInfo(name), data, ZIP_DEFLATED)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", type=Path)
    parser.add_argument("--staging", type=Path, required=True)
    args = parser.parse_args()
    stage(args.archives, args.staging / "reviewed-scripts.pack")
