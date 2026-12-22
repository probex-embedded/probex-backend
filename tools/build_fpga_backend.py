#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Build the bundled XVC client from the pinned openFPGALoader source archive."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile


SOURCE_SHA256 = "be6b4cb8bdefbb40d590d513805197fad353e7168fef74482ca975e2ebefecf8"
ZLIB_SHA256 = "02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584"
BRIDGES = {
    "spiOverJtag_xc7a35tcsg324.bit.gz": "7fa2a5bb9445990939fbf4d84421f5c30f9e6e8f79737206cde309bd3efa0040",
    "spiOverJtag_xc7a50tcsg324.bit.gz": "64ea62a2fbb63084963893d51680dcde1aa976c7a7c800a4b60fa1ac4008b51f",
    "spiOverJtag_xc7a100tcsg324.bit.gz": "383c0d5181dc14e2643442a5192777a1258ae16629b8a148bab2c196c1022c55",
    "spiOverJtag_xc7a200tsbg484.bit.gz": "5875905d2ab59012bd5b820bfdc26b54b7bb3df9e0a6490660653a91d79aa265",
    "spiOverJtag_xcvu9p-flga2104.bit.gz": "3030d948ecfb73281bdd1b2df1e91bdbc31889fec515aa8f41d8589e2b814112",
    "spiOverJtag_xc3s500evq100.bit.gz": "6762077c28645c49d0269d8b220eef283fef759d5b943bb0202ec8c777dfbe1e",
    "spiOverJtag_xc6slx45csg324.bit": "ef00ee958ebeb17340e804230e40334d92482664c87289a77f447805ef08a991",
    "spiOverJtag_efinix_ti60f225.bit.gz": "a891d2d13d603513deae2cdd4d8f28796eec365880d44be182f1b62e4da98f4d",
    "spiOverJtag_efinix_ti180j484.bit.gz": "9cebd7fd3cf49c4794785d3cee85f0ffdf71b253c1964f369920445c30f3c01f",
    "spiOverJtag_efinix_t8f81.bit.gz": "ab47f7d503420e1525f25931049af7a584ce66179b8ca366e9c0d718c89f14da",
    "spiOverJtag_efinix_t120f324.bit.gz": "265b46016361c596bf3d331737c9b88c4ca0628b04785ac60ae39e50ff85b2bc",
    "spiOverJtag_ep4ce2217.rbf": "823efc539831ed8b97b2967a9b18d52292e10ede577dd8c5897d0baa295ec185",
}


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check(path, expected):
    if sha256(path) != expected:
        raise SystemExit(f"SHA-256 mismatch: {path}")


def unpack(archive_path, directory):
    directory.mkdir()
    with tarfile.open(archive_path, "r:gz") as archive:
        archive.extractall(directory, filter="data")
    source, = directory.iterdir()
    return source


def build_zlib(archive, work, cmake_options, jobs):
    source = unpack(archive, work / "zlib-src")
    build = work / "zlib-build"
    install = work / "zlib"
    subprocess.run([
        "cmake", "-S", source, "-B", build, *cmake_options,
        f"-DCMAKE_INSTALL_PREFIX={install}", "-DCMAKE_INSTALL_LIBDIR=lib",
        "-DZLIB_BUILD_TESTING=OFF", "-DZLIB_BUILD_SHARED=OFF",
    ], check=True)
    subprocess.run([
        "cmake", "--build", build, "--config", "Release", "--parallel", str(jobs),
    ], check=True)
    subprocess.run(["cmake", "--install", build, "--config", "Release"], check=True)
    return install / "lib" / "cmake" / "zlib", source / "LICENSE"


def package_release(archive_path, apps, backend_files, license_path):
    files = [(app, app.name) for app in apps]
    files.append((license_path, "LICENSE"))
    files.extend((path, f"fpga/{path.name}") for path in backend_files)
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=archive_path.parent) as work:
        staged = Path(work) / archive_path.name
        if archive_path.suffix == ".zip":
            with zipfile.ZipFile(staged, "w", zipfile.ZIP_DEFLATED) as archive:
                for path, name in files:
                    archive.write(path, f"ProbeX-Desktop/{name}")
        else:
            with tarfile.open(staged, "w:gz") as archive:
                for path, name in files:
                    archive.add(path, f"ProbeX-Desktop/{name}")
        staged.replace(archive_path)


def build_macos_bundle(root, bundle_name, display_name, identifier, binary, version, helper=None, resources=None):
    bundle = root / bundle_name
    contents = bundle / "Contents"
    executable = contents / "MacOS" / binary.name
    executable.parent.mkdir(parents=True)
    shutil.copy2(binary, executable)
    sign_targets = []
    if helper is not None:
        helper_dst = contents / "Helpers" / helper.name
        helper_dst.parent.mkdir(parents=True)
        shutil.copy2(helper, helper_dst)
        app_archs = set(subprocess.check_output(["lipo", "-archs", executable], text=True).split())
        helper_archs = set(subprocess.check_output(["lipo", "-archs", helper_dst], text=True).split())
        if not app_archs or not app_archs <= helper_archs:
            raise SystemExit("The packaged FPGA helper must support every desktop architecture")
        sign_targets.append(helper_dst)
    if resources:
        res_dir = contents / "Resources" / "fpga"
        res_dir.mkdir(parents=True)
        for path in resources:
            shutil.copy2(path, res_dir / path.name)
    icon = Path(__file__).resolve().parents[1] / "assets" / "probex.icns"
    (contents / "Resources").mkdir(exist_ok=True)
    shutil.copy2(icon, contents / "Resources" / icon.name)
    with (contents / "Info.plist").open("wb") as plist:
        plistlib.dump({
            "CFBundleDisplayName": display_name,
            "CFBundleIconFile": icon.name,
            "CFBundleExecutable": executable.name,
            "CFBundleIdentifier": identifier,
            "CFBundleName": display_name,
            "CFBundlePackageType": "APPL",
            "CFBundleShortVersionString": version,
            "CFBundleVersion": version,
            "NSHighResolutionCapable": True,
        }, plist)
    sign_targets.append(bundle)
    for target in sign_targets:
        subprocess.run(["codesign", "--force", "--sign", "-", target], check=True)
    subprocess.run(["codesign", "--verify", "--deep", "--strict", bundle], check=True)
    return executable


def package_macos(archive_path, apps, installed, license_path, version, build_info, developer):
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=archive_path.parent) as work:
        work = Path(work)
        root = work / "ProbeX-Desktop"
        root.mkdir(parents=True)
        shutil.copy2(license_path, root / "LICENSE")
        desktop_exec = None
        fpga_exec = None
        for app in apps:
            if app.name.startswith("probex-fpga-programmer"):
                fpga_exec = build_macos_bundle(
                    root,
                    "ProbeX FPGA Programmer.app",
                    "ProbeX FPGA Programmer",
                    "com.hpmicro.probex.fpga",
                    app,
                    version,
                    helper=installed[0],
                    resources=installed[1:],
                )
            elif app.name.startswith("probex-spi-programmer"):
                build_macos_bundle(
                    root,
                    "ProbeX SPI Programmer.app",
                    "ProbeX SPI Programmer",
                    "com.hpmicro.probex.spi",
                    app,
                    version,
                )
            else:
                desktop_exec = build_macos_bundle(
                    root,
                    "ProbeX Desktop.app",
                    "ProbeX Desktop",
                    "com.hpmicro.probex.desktop",
                    app,
                    version,
                )
        subprocess.run([*developer, "--check-fpga-backend"], cwd=work, check=True, timeout=30)
        build_info = {
            **build_info,
            "desktop_sha256": sha256(desktop_exec) if desktop_exec else "",
            "fpga_programmer_sha256": sha256(fpga_exec) if fpga_exec else "",
            "files": {
                path.relative_to(root).as_posix(): sha256(path)
                for path in sorted(root.rglob("*"))
                if path.is_file()
            },
        }
        (root / "BUILD-INFO.json").write_text(json.dumps(build_info, indent=2) + "\n", encoding="utf-8")
        staged = work / archive_path.name
        if archive_path.suffix == ".zip":
            subprocess.run(["ditto", "-c", "-k", "--keepParent", root, staged], check=True)
        else:
            with tarfile.open(staged, "w:gz") as archive:
                archive.add(root, root.name)
        staged.replace(archive_path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="Pinned upstream source archive")
    parser.add_argument("executable_dir", type=Path, help="Directory containing probex-desktop")
    parser.add_argument("--cli", type=Path, help="probex-cli executable for hidden desktop developer tools")
    parser.add_argument("-j", "--jobs", default=min(os.cpu_count() or 1, 8), type=int)
    parser.add_argument("--package", type=Path, help="Also create a portable release (.tar.gz or .zip)")
    parser.add_argument("--target-windows", action="store_true", help="Build for Windows on a non-Windows host")
    parser.add_argument("--cmake-toolchain", type=Path, help="CMake toolchain file for the FPGA backend")
    parser.add_argument("--zlib-archive", type=Path, help="Pinned zlib 1.4 source archive for Windows")
    parser.add_argument("--runner", help="Run target binaries during release verification with this executable")
    args = parser.parse_args()
    windows = os.name == "nt" or args.target_windows
    macos = sys.platform == "darwin" and not windows
    if args.target_windows and os.name != "nt" and not args.cmake_toolchain:
        parser.error("--target-windows requires --cmake-toolchain")
    if windows and not args.zlib_archive:
        parser.error("Windows builds require --zlib-archive")
    if not windows and args.zlib_archive:
        parser.error("--zlib-archive applies to Windows builds")
    runner = [args.runner] if args.runner else []
    cmake_options = ["-DCMAKE_BUILD_TYPE=Release"]
    if args.cmake_toolchain:
        cmake_options.append(f"-DCMAKE_TOOLCHAIN_FILE={args.cmake_toolchain.resolve(strict=True)}")
    if macos:
        cmake_options.append("-DUSE_PKGCONFIG=OFF")

    desktop = Path(__file__).resolve().parents[1]
    root = desktop.parent
    output = args.executable_dir.resolve() / "fpga"
    assets = desktop / "assets" / "fpga"
    patch_dir = desktop.parent / "patches" / "openfpgaloader"
    patches = [patch for patch in sorted(patch_dir.glob("[0-9][0-9][0-9][0-9]-*.patch"))
               if not patch.name.startswith("0003-")]
    suffix = ".exe" if windows else ""
    app = output.parent / f"probex-desktop{suffix}"
    spi_app = output.parent / f"probex-spi-programmer{suffix}"
    fpga_app = output.parent / f"probex-fpga-programmer{suffix}"
    cli = args.cli or Path(os.environ.get("PROBEX_CLI", output.parent / f"probex-cli{suffix}"))
    if not cli.is_file():
        parser.error(f"probex-cli is required for desktop developer commands ({cli})")
    developer = [str(cli), "dev"]
    apps = [binary for binary in (app, spi_app, fpga_app) if binary.is_file()]
    if args.package:
        if not args.package.name.endswith((".zip", ".tar.gz")):
            parser.error("--package must end in .zip or .tar.gz")
        if not fpga_app.is_file():
            parser.error(f"build probex-fpga-programmer first ({fpga_app})")
    catalog_path = assets.parent / "fpga-catalog.json"
    catalog_bytes = catalog_path.read_bytes()
    catalog = json.loads(catalog_bytes)
    if args.package:
        embedded_catalog = subprocess.check_output([*runner, *developer, "--fpga-catalog"], timeout=30)
        if embedded_catalog != catalog_bytes:
            raise SystemExit("The desktop executable uses a different FPGA catalog. Rebuild it first.")
    required_bridges = {board["bridge"] for board in catalog if board.get("bridge")}
    if missing := required_bridges - BRIDGES.keys():
        raise SystemExit(f"FPGA catalog references unpackaged bridges: {', '.join(sorted(missing))}")
    check(args.archive, SOURCE_SHA256)
    if windows:
        check(args.zlib_archive, ZLIB_SHA256)
    for asset, digest in BRIDGES.items():
        check(assets / asset, digest)
    resource_names = (*BRIDGES, "openfpgaloader-LICENSE.txt", "NOTICE.txt")
    resources = {name: assets / name for name in resource_names}
    with tempfile.TemporaryDirectory(prefix="probex-build-fpga-") as work:
        work = Path(work)
        source = unpack(args.archive, work / "openfpgaloader-src")
        for patch in patches:
            subprocess.run(["git", "apply", "--whitespace=nowarn", patch], cwd=source, check=True)
        if windows:
            zlib_config, zlib_license = build_zlib(args.zlib_archive, work, cmake_options, args.jobs)
            cmake_options += [
                "-DUSE_PKGCONFIG=OFF", f"-DZLIB_DIR={zlib_config}",
                "-DCMAKE_EXE_LINKER_FLAGS=-static",
            ]
            resources["zlib-LICENSE.txt"] = zlib_license
            for name in ("llvm-LICENSE.txt", "mingw-w64-runtime-LICENSE.txt", "winpthreads-LICENSE.txt"):
                resources[name] = assets / "windows" / name
        build = work / "build"
        subprocess.run([
            "cmake", "-S", source, "-B", build, *cmake_options,
            "-DENABLE_CABLE_ALL=OFF", "-DENABLE_PROBEX=OFF", "-DENABLE_UDEV=OFF",
            "-DENABLE_USB_SCAN=OFF", "-DENABLE_SVF_JTAG=ON",
            "-DENABLE_XILINX_VIRTUAL_CABLE_CLIENT=ON",
        ], check=True)
        subprocess.run([
            "cmake", "--build", build, "--config", "Release", "--target", "openFPGALoader",
            "--parallel", str(args.jobs),
        ], check=True)
        executable = f"openFPGALoader{suffix}"
        loader = build / executable
        if not loader.is_file():
            loader = build / "Release" / executable
        output.mkdir(parents=True, exist_ok=True)
        shutil.copy2(loader, output / executable)
        for name, path in resources.items():
            shutil.copy2(path, output / name)
    installed_catalog = output / catalog_path.name
    installed_catalog.write_bytes(catalog_bytes)
    installed = [output / name for name in (executable, *resources)] + [installed_catalog]
    subprocess.run([*runner, installed[0], "--version"], cwd=output, check=True, timeout=30)
    manifest = output / "BUILD-INFO.json"
    build_info = {
        "source_archive_sha256": SOURCE_SHA256,
        "patches": {patch.name: sha256(patch) for patch in patches},
        "files": {path.name: sha256(path) for path in installed},
    }
    if windows:
        build_info["zlib_source_archive_sha256"] = ZLIB_SHA256
    if args.package:
        build_info["fpga_programmer_sha256"] = sha256(fpga_app)
        if app.is_file():
            build_info["desktop_sha256"] = sha256(app)
    manifest.write_text(json.dumps(build_info, indent=2) + "\n", encoding="utf-8")
    if args.package:
        if macos:
            with (desktop / "Cargo.toml").open("rb") as cargo:
                version = tomllib.load(cargo)["package"]["version"]
            package_macos(
                args.package.resolve(), apps, installed, root / "LICENSE", version, build_info, developer
            )
        else:
            package_release(args.package.resolve(), apps, [*installed, manifest], root / "LICENSE")


if __name__ == "__main__":
    main()
