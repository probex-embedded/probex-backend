#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Build the expanded offline STM32 and NXP DFP catalogs from pinned inputs."""

import argparse
import csv
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ASSETS = Path(__file__).resolve().parents[1] / "assets"
STM32 = {
    "STM32F0xx": ("d00904f8500e60ff1b60df09d013fa62cdbd0ce5", ("STM32F0xx",)),
    "STM32F4xx": ("1fe3d3a914c37ea66b535d92537c10542a19c713", ("STM32F4xx",)),
    "STM32F7xx": ("c5bcd5c8a5007c3ef0a3f69dcea0dc6f5a22c9a2", ("STM32F7xx",)),
    "STM32G0xx": ("3334b4fa92aa4eb09dbdc9902f2c9dada23c8944", ("STM32G0xx",)),
    "STM32G4xx": ("697d2262d1986b449fbe9329882bf206171d88f9", ("STM32G4xx_Flash",)),
    "STM32L4xx": ("c95bed1673824afa695036dce2db3e7eed1c9823", ("STM32L4xx", "STM32L4Rx", "STM32L4Px")),
}
STM32_ADDITIONS = {
    "STM32C0xx": ("a2434d9d624a6591cadf8e1c0c2f926d8a4d1beb", ("STM32C0x",)),
    "STM32F2xx": ("02311aec4d8e251d959bf6e5dd95b400ada4e1f7", ("STM32F2xx",)),
    "STM32H5xx": ("f954be2f9afd93c90a2c47d6c339a67a7569ed77", ("STM32H5xx",)),
    "STM32H7xx": ("058af2e871a1ee2f203459f8780c02741079ba5a", ("STM32H7xx",)),
    "STM32L0xx": ("d9f2db0b2ddb712a434b301ac1e8ce39a2d6df5e", ("STM32L0xx",)),
    "STM32L1xx": ("638a8df9b217efa4883438c403b9c3ebc41b5170", ("STM32L1xx",)),
    "STM32L5xx": ("5aee9c972a046a604f40b138f67e396fa14fd8eb", ("STM32L5xx",)),
    "STM32U0xx": ("452a2da433b586dee8c616cc904e59252c15760c", ("STM32U0xx",)),
    "STM32U3xx": ("b67fb5d299c581cd6daa7c1dc3e890403ef6c79e", ("STM32U3xx",)),
    "STM32U5xx": ("dced5faff40a332628e82c173a9730090b888008", ("STM32U5xx",)),
    "STM32WBAxx": ("949afc59632dc6f1362ef93b2dd19cdb00cc0982", ("STM32WBAxx",)),
    "STM32WBxx": ("692e842ec6c206da05f96825fc8cf671780d671e", ("STM32WB1x", "STM32WB3x", "STM32WB5x")),
    "STM32WLxx": ("a3ee63f26ee67d5929a0a1a415851d879797f442", ("Die 497_ Bee",)),
}
NXP = {
    "mcux-devices-imx": "55088d0cc88e2dd0c71bb7208aaf8439915560f5",
    "mcux-devices-kinetis": "711c6a17812d63f4f112236d5e4b4aaca0340e87",
    "mcux-devices-wireless": "2ed137880edb5c89e0612e2e99f7669c1c363cc1",
    "mcux-devices-lpc": "d84baf6dc00aedeb3c575757d036038f494db9e7",
    "mcux-devices-mcx": "82f9b7f2602cbba71eeca8b9ac45dc868a990ca2",
    "mcux-devices-rt": "85cc37edc7b9d00a69f41b1072e8cb19ae6e5311",
}
# These DFP algorithms are byte-identical to blobs in the pinned BSD-3-Clause SDK.
NXP_SHARED_FLM = {
    ("NXP.LPC812_DFP", "13.0.0", "lpc8xx_16.flm"): (
        "mcux-devices-lpc", "53004b078aaf9c856301f099538c407a7c6c3ad8", "LPC8xx_16.FLM"
    ),
    ("NXP.MKV31F51212_DFP", "16.0.0", "mk_p512.flm"): (
        "mcux-devices-kinetis", "eadbd76130368cdc377b6aaa4eace72eb72b40b1", "MK_P512.FLM"
    ),
}
# ROM IAP implementations built from tools/lpc541xx rather than vendor binaries.
LPC541_LOADERS = {
    ("NXP.LPC54102_DFP", "lpc5410x_256.flm"): (
        "LPC54102J256", 0x88454102, 0x400003F8, 256, 0x40000080, 0x40000100, 1,
    ),
    ("NXP.LPC54102_DFP", "lpc5410x_512.flm"): (
        "LPC54102J512", 0x88854102, 0x400003F8, 512, 0x40000080, 0x40000100, 1,
    ),
    ("NXP.LPC54114_DFP", "lpc5411x_256.flm"): (
        "LPC54114J256", 0x36454114, 0x40000FF8, 256, 0x40000280, 0x40000380, 0,
    ),
}
# The two FRDM boards supply the 8 MHz crystal required by this internal Flash algorithm.
FRDM_KE0X_LOADERS = {
    ("NXP.MKE04Z4_DFP", "14.0.0", "MKE04Z8VFK4", "mke04zxxx_p8kb.flm"): (
        "FRDM-KE04Z", 8, 0x04030000, 0x4004801C,
    ),
    ("NXP.MKE06Z4_DFP", "14.0.0", "MKE06Z128VLK4", "mke06zxxx_p128kb.flm"): (
        "FRDM-KE06Z", 128, 0x06080000, 0x40048024,
    ),
}
KV58_LOADERS = {
    "mkv_p512_8kb_sec.flm": (512, 0xB),
    "mkv_p1024_8kb_sec.flm": (1024, 0xD),
}
# Exact board Flash combinations declared by NXP. No automatic selection.
RT_BOARDS = {
    "MIMXRT5XX_EVK_FLEXSPI.FLM": "RT595-EVK · FlexSPI0 Octal NOR",
    "MIMXRT6XX_EVK_FLEXSPI.FLM": "RT685-EVK · FlexSPI0 Port B Octal NOR",
    "MIMXRT700_EVK_XSPI0.FLM": "RT700-EVK · XSPI0 Octal NOR",
    "MIMXRT700_EVK_XSPI1.FLM": "RT700-EVK · XSPI1 Octal NOR",
    "MIMXRT700_FRDM_XSPI0.FLM": "FRDM-IMXRT700 · XSPI0 NOR",
}
NXP_FAMILIES = {
    "LPC5500": "LPC55",
    "MCXA": "MCX A",
    "MCXB": "MCX B",
    "MCXC": "MCX C",
    "MCXE": "MCX E",
    "MCXL": "MCX L",
    "MCXW": "MCX W",
    "MCXN": "MCX N",
    "RT500": "i.MX RT500",
    "RT600": "i.MX RT600",
    "RT700": "i.MX RT700",
}
MCXW71_DRIVER = "https://github.com/nxp-mcuxpresso/mcuxsdk-core/tree/19b4cd9c4151edd6165306c82e750b06a9a4c54b/drivers/flash_k4"


def new_package():
    package = ET.Element("package")
    return package, ET.SubElement(package, "devices")


def save(staging, name, package, members, notices):
    ET.indent(package)
    with ZipFile(staging / f"{name}.pack", "w") as archive:
        entries = {
            "ProbeX.pdsc": ET.tostring(package, encoding="utf-8", xml_declaration=True),
            **members,
        }
        for path, data in sorted(entries.items()):
            archive.writestr(ZipInfo(path), data, compress_type=ZIP_DEFLATED)
    (ASSETS / f"{name}-NOTICE.txt").write_text("\n\n".join(notices) + "\n", encoding="utf-8")


def stm32(inputs, staging):
    package, devices = new_package()
    members = {}
    notices = []
    for group, (revision, projects) in (STM32 | STM32_ADDITIONS).items():
        repo = f"{group}_DFP"
        with ZipFile(inputs / "input" / "stm" / f"{repo}.zip") as archive:
            assert archive.comment.decode("ascii") == revision, repo
            prefix = archive.namelist()[0]
            assert prefix in {f"{repo}-main/", f"{repo}-{revision}/"}, repo
            def read(name):
                return archive.read(prefix + name)
            doc = ET.fromstring(read(f"Keil.{repo}.pdsc"))
            licenses = doc.findall(".//licenseSet/license")
            assert licenses and all(x.get("spdx") in {"Apache-2.0", "BSD-3-Clause"} for x in licenses)
            upstream = f"https://github.com/Open-CMSIS-Pack/{repo}/tree/{revision}"
            notices.append(f"{repo}\n{upstream}")
            for license_ref in licenses:
                name = license_ref.get("name")
                members[f"licenses/{repo}/{name}"] = read(name)
            flm_outputs = set()
            for project in projects:
                for file in ("FlashDev.c", "FlashPrg.c"):
                    source = read(f"CMSIS/Flash/{project}/{file}").decode("utf-8")
                    notice = source.split("*/", 1)[0]
                    assert "commercial applications" in notice and "redistribute" in notice
                    notices.append(f"{project}/{file}\n{notice}*/")
                if group in STM32_ADDITIONS:
                    files = (n for n in archive.namelist()
                             if n.startswith(f"{prefix}CMSIS/Flash/{project}/") and n.endswith((".uvproj", ".uvprojx")))
                    for file in files:
                        flm_outputs.update(node.text for node in ET.fromstring(archive.read(file)).iter("OutputName"))
            assert group not in STM32_ADDITIONS or flm_outputs, repo
            for family in doc.findall("./devices/family"):
                if next(family.iter("sequence"), None) is not None:
                    assert any(license.get("spdx") == "Apache-2.0" for license in licenses), repo
                    family.set("probeScriptSource", upstream)
                    family.set("probeScriptLicense", "Apache-2.0")
                for node in (n for n in family.iter() if n.tag in {"family", "subFamily", "device", "variant"}):
                    for child in list(node):
                        if child.tag == "algorithm":
                            if child.get("default") != "1" or int(child.get("start"), 0) != 0x08000000:
                                node.remove(child)
                                continue
                            path = child.get("name")
                            assert path.startswith("CMSIS/Flash/") and path.upper().endswith(".FLM")
                            if flm_outputs and Path(path).stem not in flm_outputs:
                                node.remove(child)
                                continue
                            name = f"{repo}/{Path(path).name}"
                            members[name] = read(path)
                            child.set("name", name)
                        elif child.tag not in {"subFamily", "device", "variant", "processor", "memory",
                                              "sequences", "debugvars", "debug", "debugconfig", "debugport",
                                              "accessportV1", "accessportV2", "flashinfo"}:
                            node.remove(child)
                devices.append(family)
    save(staging, "stm32-expanded", package, members, notices)


def gd32e23x(inputs, compiler, staging):
    descriptor = inputs / "GigaDevice.GD32E23x_DFP.pdsc"
    data = descriptor.read_bytes()
    assert hashlib.sha256(data).hexdigest() == "9f05864577668ee5c48c9fe1c3d906294f2ece1265694cf1c9ec14a112004411"
    desc = ET.fromstring(data)
    family = desc.find("devices/family")
    package, devices = new_package()
    devices.append(family)
    for node in family.iter():
        for child in list(node):
            if child.tag == "algorithm":
                assert child.get("name") == "Flash/GD32E23x.FLM"
                child.set("name", "ProbeX-GD32E23x.FLM")
            elif child.tag not in {"subFamily", "device", "variant", "processor", "memory"}:
                node.remove(child)
    assert len(list(family.iter("device"))) == 15
    source = Path(__file__).with_name("gd32e23x")
    with TemporaryDirectory() as work:
        output = Path(work) / "loader.elf"
        subprocess.run([compiler, "-mcpu=cortex-m23", "-mthumb", "-Os", "-ffreestanding",
                        "-fno-builtin", "-fno-pic", "-nostdlib", "-g", "-ffunction-sections",
                        "-Wl,--build-id=none,--gc-sections,-e,Init", f"-ffile-prefix-map={source}=tools/gd32e23x",
                        "-T", str(source / "linker.ld"), str(source / "flash.c"), "-o", str(output)], check=True)
        loader = output.read_bytes()
    save(staging, "gd32e23x", package, {"ProbeX-GD32E23x.FLM": loader}, [
        "ProbeX GD32E23x Main Flash algorithm: BSD-3-Clause, source in tools/gd32e23x/.",
        "Main Flash geometry and FMC register behavior: GD32E23x User Manual, sections 1.6 and 2.\n"
        "https://www.gd32mcu.com/data/documents/userManual/GD32E23x_User_Manual_Rev1.5.pdf",
        "Device names, capacity and RAM geometry from GigaDevice.GD32E23x_DFP 1.0.2.\n"
        "https://www.gd32mcu.com/en/download?kw=GD32E23x",
    ])


def nxp_series(group):
    if group.startswith("RT") and group[2:].isdigit():
        return f"i.MX {group}"
    return NXP_FAMILIES.get(group, group)


def direct_pack(url):
    return url.endswith((".pack", ".zip")) or "?" in url


def build_native_loader(compiler, cpu, source, defines, compiler_flags=()):
    tools = Path(__file__).resolve().parent
    with TemporaryDirectory() as work:
        output = Path(work) / "loader.elf"
        subprocess.run([
            compiler, f"-mcpu={cpu}", "-mthumb", "-Os", "-ffreestanding", "-fno-builtin",
            "-fno-pic", "-fno-pie", "-nostdlib", "-ffunction-sections", "-fno-unwind-tables",
            "-Wl,--build-id=none,--gc-sections,-e,Init",
            *compiler_flags,
            *(f"-D{key}={value}" for key, value in defines.items()),
            "-T", str(tools / "gd32e23x" / "linker.ld"), str(tools / source / "flash.c"),
            "-o", str(output),
        ], check=True)
        return output.read_bytes()


def build_lpc541_loader(compiler, profile):
    part, part_id, part_register, kib, select, divider, divide_by_one = profile
    return build_native_loader(compiler, "cortex-m4", "lpc541xx", {
        "PART_LABEL": f'"{part}"', "PART_ID": hex(part_id), "PART_REGISTER": hex(part_register),
        "FLASH_SIZE": kib * 1024, "CLOCK_SELECT_A": hex(select), "CLOCK_DIVIDER": hex(divider),
        "CLOCK_DIVIDE_BY_ONE": divide_by_one,
    })


def build_ke0x_loader(compiler, profile):
    board, kib, part_id, divider = profile
    return build_native_loader(compiler, "cortex-m0plus", "ke0x", {
        "BOARD_LABEL": f'"{board}"', "FLASH_SIZE": kib * 1024, "PART_ID": hex(part_id),
        "SIM_CLKDIV": hex(divider),
    })


def build_kv58_loader(compiler, kib, size_code):
    return build_native_loader(compiler, "cortex-m7", "kv58", {
        "FLASH_LABEL": f'"{kib} KiB"', "FLASH_SIZE": kib * 1024, "FLASH_SIZE_CODE": hex(size_code),
    })


def add_mcxc35x_profiles(inputs, family, known_names, raw_files, members):
    # The device headers and SDK FLMs supersede the family overview and the
    # shared linker template. In particular, MCXC352 has 64 KiB of PFlash.
    for chip, flash_size in (("MCXC352", 0x10000), ("MCXC353", 0x20000)):
        repo, oid, filename = raw_files[(chip, f"flash_{flash_size >> 10}.flm")]
        algorithm = f"{repo}/{oid}/{filename}"
        data = (inputs / "blobs" / oid).read_bytes()
        assert hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest() == oid, filename
        members[algorithm] = data
        url = f"https://github.com/nxp-mcuxpresso/{repo}/tree/{NXP[repo]}/MCXC/{chip}"
        for name in (chip, f"{chip}GAMFM", f"{chip}GAMFT", f"{chip}MLF"):
            if name in known_names:
                continue
            known_names.add(name)
            target = ET.SubElement(family, "device", {"Dname": name, "probeSource": url})
            ET.SubElement(target, "processor", {"Dcore": "Cortex-M23", "Dclock": "96000000"})
            ET.SubElement(target, "debug", {"__ap": "0"})
            ET.SubElement(target, "memory", {"id": "IROM1", "start": "0", "size": hex(flash_size)})
            ET.SubElement(target, "memory", {"id": "IRAM1", "start": "0x20000000", "size": "0x4000"})
            ET.SubElement(target, "algorithm", {
                "name": algorithm, "start": "0", "size": hex(flash_size),
                "RAMstart": "0x20000000", "RAMsize": "0x4000", "default": "1",
            })


def add_mcxw71_profiles(family, known_names, compiler, members):
    algorithm = "probex-mcxw71/ProbeX-MCXW71.FLM"
    license_path = Path(__file__).with_name("mcxw71") / "LICENSE"
    members[algorithm] = build_native_loader(compiler, "cortex-m33", "mcxw71", {})
    members["licenses/probex-mcxw71/LICENSE"] = license_path.read_bytes()
    revision = NXP["mcux-devices-mcx"]
    for chip in ("MCXW716A", "MCXW716C"):
        source = f"https://github.com/nxp-mcuxpresso/mcux-devices-mcx/tree/{revision}/MCXW/{chip}"
        for name in (chip, f"{chip}MFPA", f"{chip}MFTA"):
            if name in known_names:
                continue
            known_names.add(name)
            target = ET.SubElement(family, "device", {"Dname": name, "probeSource": source})
            ET.SubElement(target, "processor", {"Dcore": "Cortex-M33", "Dclock": "96000000"})
            ET.SubElement(target, "debugconfig", {"default": "swd", "swj": "0"})
            ET.SubElement(target, "debug", {"__ap": "0"})
            ET.SubElement(target, "memory", {"id": "IROM1", "start": "0x0", "size": "0x100000"})
            ET.SubElement(target, "memory", {"id": "IRAM1", "start": "0x20000000", "size": "0x1c000"})
            ET.SubElement(target, "algorithm", {
                "name": algorithm, "start": "0x0", "size": "0x100000",
                "RAMstart": "0x20004000", "RAMsize": "0x18000", "default": "1",
            })


def add_wireless_application_profiles(devices, families, compiler, members):
    wireless = f"https://github.com/nxp-mcuxpresso/mcux-devices-wireless/tree/{NXP['mcux-devices-wireless']}"
    mcx = f"https://github.com/nxp-mcuxpresso/mcux-devices-mcx/tree/{NXP['mcux-devices-mcx']}"
    for series, part, source, radio in (
        ("KW45", "KW45B41Z83AFTA", f"{wireless}/KW/KW45B41Z83", False),
        ("K32W1", "K32W1480VFTA", "https://www.nxp.com/docs/en/data-sheet/K32W1480.pdf", False),
        ("KW47", "KW47B42ZB7AFTA", f"{wireless}/KW/KW47B42ZB7", True),
        ("MCX W", "MCXW727CMFTA", f"{mcx}/MCXW/MCXW727C", True),
    ):
        if ("NXP", series) not in families:
            families["NXP", series] = ET.SubElement(devices, "family", {"Dvendor": "NXP", "Dfamily": series})
        target = ET.SubElement(families["NXP", series], "device", {"Dname": part, "probeSource": source})
        size, ram, label = (0x200000, 0x38000, "KW47-MCXW72") if radio else (0x100000, 0x1c000, "KW45-K32W148")
        algorithm = f"probex-wireless/ProbeX-{label}-App.FLM"
        if algorithm not in members:
            members[algorithm] = build_native_loader(compiler, "cortex-m33", "mcxw71", {
                "APPLICATION_FLASH_BYTES": hex(size), "FLASH_LABEL": f'"{label}"',
                "SID_MASK": "0x000fe000u" if radio else "0xf00fe000u",
                "SID_VALUE": "0x000fe000u" if radio else "0x000de000u",
                "FLASH_DESCRIPTOR": "0x0c008000u" if radio else "0x0b008000u",
                "DESCRIPTOR_COUNT": 7 if radio else 6,
            })
        app = {"Pname": "CPU0"} if radio else {}
        ET.SubElement(target, "processor", {**app, "Dcore": "Cortex-M33", "Dclock": "96000000"})
        ET.SubElement(target, "debugconfig", {"default": "swd", "swj": "0"})
        ET.SubElement(target, "debug", {**app, "__ap": "0"})
        ET.SubElement(target, "memory", {**app, "id": "IROM1", "start": "0", "size": hex(size)})
        ET.SubElement(target, "algorithm", {**app, "name": algorithm, "start": "0", "size": hex(size),
                                           "RAMstart": "0x20000000", "RAMsize": hex(ram), "default": "1"})
        if radio:
            ET.SubElement(target, "processor", {"Pname": "Radio", "Dcore": "Cortex-M33"})
            ET.SubElement(target, "debug", {"Pname": "Radio", "__ap": "1"})
            ET.SubElement(target, "memory", {"Pname": "Radio", "id": "IROM1", "start": "0", "size": "0x80000"})

    algorithm = "probex-wireless/ProbeX-KW43-MCXW70-FLW.FLM"
    members[algorithm] = build_native_loader(compiler, "cortex-m33", "mcxw71", {"WIRELESS_FLW": 1})
    for series, part, source in (
        ("KW43", "KW43B43ZC7MFT", f"{wireless}/KW/KW43B43ZC7"),
        ("MCX W", "MCXW70ACMFT", f"{mcx}/MCXW/MCXW70AC"),
    ):
        if ("NXP", series) not in families:
            families["NXP", series] = ET.SubElement(devices, "family", {"Dvendor": "NXP", "Dfamily": series})
        target = ET.SubElement(families["NXP", series], "device", {"Dname": part, "probeSource": source})
        ET.SubElement(target, "processor", {"Dcore": "Cortex-M33", "Dclock": "96000000"})
        ET.SubElement(target, "debugconfig", {"default": "swd", "swj": "0"})
        ET.SubElement(target, "debug", {"__ap": "0"})
        ET.SubElement(target, "memory", {"id": "IROM1", "start": "0x00800000", "size": "0x138000"})
        ET.SubElement(target, "algorithm", {"name": algorithm, "start": "0x00800000", "size": "0x138000",
                                           "RAMstart": "0x20000000", "RAMsize": "0x20000", "default": "1"})


def device_catalog(inputs, staging, *, nxp_sdk, compiler):
    package, devices = new_package()
    members, notices, raw_files, families, sdk_devices = {}, [], {}, {}, {}
    repositories = NXP if nxp_sdk else {}
    for repo, revision in repositories.items():
        tree = json.loads((inputs / "trees" / f"{repo}.json").read_text())
        assert tree["sha"] == revision and not tree.get("truncated"), repo
        license_file = (inputs / "trees" / f"{repo}-LICENSE.txt").read_bytes()
        assert b"Redistribution and use in source and binary forms" in license_file
        members[f"licenses/{repo}/LICENSE"] = license_file
        notices.append(f"{repo}\nhttps://github.com/nxp-mcuxpresso/{repo}/tree/{revision}")
        for item in tree["tree"]:
            if item["type"] != "blob":
                continue
            fields = item["path"].split("/")
            if len(fields) == 3 and fields[2] in {fields[1] + ".h", "system_" + fields[1] + ".h"}:
                group, part, _ = fields
                sdk_devices[part.upper()] = (part, group, repo)
            if len(fields) != 4 or fields[2] != "arm" or not fields[3].lower().endswith(".flm"):
                continue
            group, part, _, basename = fields
            sdk_devices[part.upper()] = (part, group, repo)
            raw_files[(part.upper(), basename.lower())] = (repo, item["sha"], basename)

    descriptors = {name: (version, url) for name, version, url in
                   (line.split("\t") for line in (inputs / "index.tsv").read_text().splitlines())}
    known = set()
    for pack_id, (version, url) in sorted(descriptors.items(), key=lambda pair: (not pair[0].startswith("NXP."), not direct_pack(pair[1][1]), pair[0])):
        descriptor = inputs / f"{pack_id}.pdsc"
        doc = ET.parse(descriptor).getroot()
        root = doc.find("devices")
        parents = {child: parent for parent in root.iter() for child in parent}
        pack_url = url if direct_pack(url) else f"{url}/{pack_id}.{version}.pack"
        sdk_part = pack_id.split(".", 1)[-1].removesuffix("_DFP")
        for source in root.iter():
            if source.tag not in {"device", "variant"}:
                continue
            name = source.get("Dvariant") or source.get("Dname")
            if not name:
                continue
            levels = [source]
            while parents.get(levels[-1]) is not None and parents[levels[-1]] is not root:
                levels.append(parents[levels[-1]])
            part = next((node.get("Dname") for node in levels if node.get("Dname")), name)
            vendor = next((n.get("Dvendor").split(":")[0] for n in levels if n.get("Dvendor")), doc.findtext("vendor", "").strip())
            if vendor in {"Freescale", "NXP Semiconductors"}:
                vendor = "NXP"
            if vendor in {"Nations", "Nationstech", "Nations Technologies", "Nsing", "Nsingtech"}:
                vendor = "NSING"
            if nxp_sdk:
                vendor = "NXP"
            elif vendor == "NXP" or not vendor:
                continue
            sdk = sdk_devices.get(part.upper()) or sdk_devices.get(sdk_part.upper())
            group = sdk[1] if sdk else next((n.get("DsubFamily") or n.get("Dfamily") for n in levels
                                            if n.get("DsubFamily") or n.get("Dfamily")), pack_id)
            if any(label.upper().startswith("STM32MP") for label in (name, part, group)):
                continue
            series = nxp_series(group)
            if series == part and part.startswith("RT"):
                series = f"i.MX {part}"
            effective = {}
            for level in reversed(levels):
                for cpu in level.findall("processor"):
                    effective.setdefault(cpu.get("Pname"), {}).update(cpu.attrib)
            cores = [dict(effective.get(None, {}), **attrs) for key, attrs in effective.items()
                     if key is not None] or [effective.get(None, {})]
            if vendor == "NXP" and (
                any(label.upper().startswith(("MC56F", "DSP56F", "56F8")) for label in (name, part, group))
                or group.upper() == "DSC"
                or any("56800" in cpu.get("Dcore", "") for cpu in cores)
            ):
                continue
            core_set = {(vendor, name, cpu.get("Dcore", "")) for cpu in cores}
            if core_set <= known:
                continue
            known.update(core_set)
            family = families.get((vendor, series))
            if family is None:
                family = families[vendor, series] = ET.SubElement(devices, "family", {"Dfamily": series, "Dvendor": vendor})
            target = ET.SubElement(family, "device", {"Dname": name, "probePack": pack_url})
            for cpu in cores:
                ET.SubElement(target, "processor", {k: cpu[k] for k in ("Pname", "Dcore", "Dclock") if k in cpu})
            preferred = next((cpu.get("Pname") for cpu in cores
                              if cpu.get("Pname", "").endswith("core0")), None)
            if vendor == "NXP" and part == "K32L3A60xxx":
                # The default boot core is CM4. Both unqualified FLMs use its DTCM,
                # and the NXP SDK downloads the secondary image via the primary core.
                preferred = "cm4"
            if vendor == "NXP" and part == "LPC54114J256":
                # The ROM IAP is executed by the Cortex-M4 boot core.
                preferred = "cm4"
            for index, cpu in enumerate(cores):
                core = cpu.get("Dcore", "")
                if not core.startswith("Cortex-M"):
                    continue
                processor = cpu.get("Pname")
                for level in levels:
                    debug = next((n for n in level.findall("debug")
                                  if n.get("Pname") in {None, processor} and n.get("__ap") is not None), None)
                    if debug is not None:
                        ET.SubElement(target, "debug", {"__ap": debug.get("__ap"), **({"Pname": processor} if processor else {})})
                        break
                # A processor-qualified algorithm stays on that processor. Use unqualified
                # algorithms on the primary Cortex-M selected by the DFP's processor order.
                primary = processor == preferred if preferred is not None else index == next(
                    i for i, attrs in enumerate(cores) if attrs.get("Dcore", "").startswith("Cortex-M"))
                memory = [m for level in levels for m in level.findall("memory") if m.get("Pname") in {None, processor}]
                algorithms = {(a.get("name"), a.get("start")): a for level in reversed(levels)
                              for a in level.findall("algorithm") if a.get("Pname") == processor
                              or (a.get("Pname") is None and primary)}
                for entry in algorithms.values():
                    basename = entry.get("name", "").replace("\\", "/").rsplit("/", 1)[-1]
                    native = LPC541_LOADERS.get((pack_id, basename.lower())) if nxp_sdk else None
                    ke0x = FRDM_KE0X_LOADERS.get((pack_id, version, name, basename.lower())) if nxp_sdk else None
                    kv58 = KV58_LOADERS.get(basename.lower()) if nxp_sdk and pack_id == "NXP.MKV58F24_DFP" else None
                    algorithm = raw_files.get((part.upper(), basename.lower()))
                    if algorithm is None and sdk:
                        algorithm = raw_files.get((sdk[0].upper(), basename.lower()))
                    if algorithm is None and nxp_sdk:
                        algorithm = NXP_SHARED_FLM.get((pack_id, version, basename.lower()))
                    if not (algorithm or native or ke0x or kv58) or not entry.get("start") or not entry.get("size"):
                        continue
                    # Region configuration and security/OTP algorithms need an explicit
                    # programming profile. The ordinary image workflow uses Flash banks.
                    if any(token in basename.upper() for token in ("_FAC.", "OTP", "FUSE", "IFR", "PFR", "_EE", "_S.", "_S_")):
                        continue
                    attrs = {k: entry.get(k) for k in ("start", "size", "RAMstart", "RAMsize", "default")
                             if entry.get(k) is not None}
                    if native:
                        assert part == native[0] and processor == "cm4"
                        assert int(attrs["size"], 0) == native[3] * 1024
                        filename = f"ProbeX-{part}.FLM"
                        attrs["name"] = f"probex-lpc541xx/{filename}"
                        if attrs["name"] not in members:
                            members[attrs["name"]] = build_lpc541_loader(compiler, native)
                    elif ke0x:
                        board, kib, _, _ = ke0x
                        assert processor is None and int(attrs["size"], 0) == kib * 1024
                        filename = f"ProbeX-{board}.FLM"
                        attrs.update(name=f"probex-ke0x/{filename}", probeBoard=board,
                                     probeInternalFlash="1", default="0")
                        if attrs["name"] not in members:
                            members[attrs["name"]] = build_ke0x_loader(compiler, ke0x)
                    elif kv58:
                        kib, size_code = kv58
                        assert part == {512: "MKV58F512xxx24", 1024: "MKV58F1M0xxx24"}[kib]
                        assert int(attrs["start"], 0) == 0x10000000
                        filename = f"ProbeX-KV58-{kib}K.FLM"
                        # DFP 12.2.0 sets the 1 MiB part's algorithm length to only 512 KiB.
                        attrs.update(name=f"probex-kv58/{filename}", size=hex(kib * 1024))
                        if attrs["name"] not in members:
                            members[attrs["name"]] = build_kv58_loader(compiler, kib, size_code)
                    else:
                        repo, oid, filename = algorithm
                        attrs["name"] = f"{repo}/{oid}/{filename}"
                    if processor:
                        attrs["Pname"] = processor
                    if not {"RAMstart", "RAMsize"} <= attrs.keys():
                        # Continue if the pack gives a usable inherited RAM region.
                        ram = next((m for m in memory if m.get("id", "").startswith("IRAM") and m.get("size") and m.get("start")), None)
                        if ram is not None:
                            attrs.setdefault("RAMstart", ram.get("start"))
                            attrs.setdefault("RAMsize", ram.get("size"))
                    if group in {"MCXC", "K32L"} and "RAMstart" in attrs and "RAMsize" in attrs:
                        ram = next((m for m in memory if m.get("name") == "SRAM" and m.get("size")), None)
                        if ram is not None:
                            start = int(ram.get("start"), 0)
                            workspace = int(attrs["RAMstart"], 0)
                            available = start + int(ram.get("size"), 0) - workspace
                            if start <= workspace and available >= int(attrs["RAMsize"], 0):
                                attrs["RAMsize"] = hex(available)
                    board = RT_BOARDS.get(filename)
                    if board or any(token in filename.upper() for token in ("FLEXSPI", "QSPI", "QUADSPI", "HYPERFLASH", "XSPI", "MT25", "MX25", "W25Q")):
                        attrs["probeBoard"] = board or Path(filename).stem
                    if attrs["name"] not in members:
                        data = (inputs / "blobs" / oid).read_bytes()
                        assert hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest() == oid, filename
                        members[attrs["name"]] = data
                    ET.SubElement(target, "algorithm", attrs)
            # Keep the official RAM map for devices whose algorithm uses inherited RAM.
            ram_seen = set()
            for level in levels:
                for memory in level.findall("memory"):
                    attrs = {k: memory.get(k) for k in ("name", "id", "access", "start", "size", "default", "Pname")
                             if memory.get(k) is not None}
                    key = (attrs.get("name", attrs.get("id", attrs.get("start"))), attrs.get("Pname"))
                    if key not in ram_seen and "start" in attrs and "size" in attrs:
                        ET.SubElement(target, "memory", attrs)
                        ram_seen.add(key)

    known_names = {name.upper() for _, name, _ in known}
    if nxp_sdk:
        key = ("NXP", "MCX C")
        if key not in families:
            families[key] = ET.SubElement(devices, "family", {"Dfamily": "MCX C", "Dvendor": "NXP"})
        add_mcxc35x_profiles(inputs, families[key], known_names, raw_files, members)
        key = ("NXP", "MCX W")
        if key not in families:
            families[key] = ET.SubElement(devices, "family", {"Dfamily": "MCX W", "Dvendor": "NXP"})
        add_mcxw71_profiles(families[key], known_names, compiler, members)
        add_wireless_application_profiles(devices, families, compiler, members)
    if not nxp_sdk:
        supplement = Path(__file__).with_name("vendor-part-supplements.tsv")
        with supplement.open(encoding="utf-8", newline="") as data:
            for row in csv.DictReader(data, delimiter="\t"):
                vendor, series, name, core, start, size, source, pack = (
                    row[key] for key in ("vendor", "series", "part", "core", "flash_start",
                                         "flash_size", "source", "pack"))
                if name.upper() in known_names:
                    continue
                known_names.add(name.upper())
                if (vendor, series) not in families:
                    families[vendor, series] = ET.SubElement(
                        devices, "family", {"Dfamily": series, "Dvendor": vendor})
                attrs = {"Dname": name, "probeSource": source}
                if pack:
                    attrs["probePack"] = pack
                target = ET.SubElement(families[vendor, series], "device", attrs)
                ET.SubElement(target, "processor", {"Dcore": core})
                if start and size:
                    ET.SubElement(target, "memory", {"id": "IROM1", "start": start, "size": size})
        notices.append("WCH and GigaDevice supplements use public manufacturer ordering tables, "
                       "datasheets and the target metadata sources listed in vendor-part-supplements.tsv.")

    for part, group, repo in sorted(sdk_devices.values()):
        if part.upper() in known_names:
            continue
        family_name = nxp_series(group)
        family = families.get(("NXP", family_name))
        if family is None:
            family = families["NXP", family_name] = ET.SubElement(devices, "family", {"Dfamily": family_name, "Dvendor": "NXP:11"})
        target = ET.SubElement(family, "device", {"Dname": part,
            "probeSource": f"https://github.com/nxp-mcuxpresso/{repo}/tree/{NXP[repo]}/{group}/{part}"})
    notices.append(f"Inventory from {len(descriptors)} public CMSIS-Pack descriptors supplied in index.tsv.")
    notices.append("Only normalized part names, memory geometry, and connection metadata are copied from the DFPs.")
    if nxp_sdk:
        notices.append("NXP Flashloader binaries are shipped under the source SDK repositories' license.")
        notices.append("NXP.LPC812_DFP 13.0.0 assigns LPC8xx_16.FLM to the 16 KiB Program Flash.\n"
                       "The SDK's LPC800/LPC822/arm/LPC8xx_16.FLM is byte-identical\n"
                       "(SHA-256 f78be5182bdad08ec8f7eb48645718efd7caff4f8260fe7a75859096ee137e59).")
        notices.append("ProbeX LPC541xx Flashloaders use the on-chip ROM IAP documented in NXP UM10850 and "
                       "UM10914, chapter 4. BSD-3-Clause source in tools/lpc541xx/.")
        notices.append("ProbeX FRDM-KE04Z and FRDM-KE06Z Flashloaders use the FTMRE controller described in "
                       "NXP MKE04P24M48SF0RM and MKE06P80M48SF0RM. BSD-3-Clause source in tools/ke0x/.")
        notices.append("ProbeX KV58 Flashloaders use the FTFE controller described in NXP KV5XP144M220RM. "
                       "BSD-3-Clause source in tools/kv58/.\n"
                       "https://www.nxp.com/docs/en/reference-manual/KV5XP144M220RM.pdf")
        notices.append("MCXC352/353 Program Flash uses the BSD-3-Clause SDK FLASH_64.FLM and FLASH_128.FLM. "
                       "The exact ordering suffixes come from the SDK device headers. "
                       "SYSCON DEVICE_ID0 definitions are in MCXC/periph4/PERI_SYSCON.h.")
        notices.append("ProbeX MCX W71 uses only the application FMU. BSD-3-Clause source in tools/mcxw71/.\n"
                       + MCXW71_DRIVER)
        notices.append("ProbeX KW45, K32W148, KW47 and MCX W72 use the application FMU with the same BSD-3-Clause source.\n"
                       + MCXW71_DRIVER)
        notices.append("The KW43 and MCX W70 application Flashloader validates the live TRDC Flash Logical Window "
                       "before translating each application range to its flash array address.\n" + MCXW71_DRIVER)
        notices.append(members["licenses/mcux-devices-lpc/LICENSE"].decode("utf-8"))
    output = "nxp-expanded" if nxp_sdk else "dfp-inventory"
    save(staging, output, package, members, notices)
    print(output, len(families), "families", len(list(devices.iter("device"))), "device descriptions")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("--vendor", choices=("stm32", "nxp", "inventory", "gd32e23x"), required=True)
    parser.add_argument("--arm-compiler", default="arm-none-eabi-gcc")
    parser.add_argument("--staging", type=Path, required=True)
    args = parser.parse_args()
    args.staging.mkdir(parents=True, exist_ok=True)
    if args.vendor == "stm32":
        stm32(args.inputs, args.staging)
    elif args.vendor == "gd32e23x":
        gd32e23x(args.inputs, args.arm_compiler, args.staging)
    else:
        device_catalog(args.inputs, args.staging, nxp_sdk=args.vendor == "nxp", compiler=args.arm_compiler)
