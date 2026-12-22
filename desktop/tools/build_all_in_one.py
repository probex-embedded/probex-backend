#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

"""Build and package an all-in-one ProbeX Desktop bundle.

Builds the full-featured host binaries from `./` (Rust 1.87.0) and
`probex-desktop` from `desktop/` (Rust 1.98.1), optionally builds
and installs the bundled `openFPGALoader` backend via `build_fpga_backend.py`,
writes a SHA-256 `BUILD-INFO.json` manifest, and optionally creates a portable
`.tar.gz` or `.zip` release archive.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
import zipfile


OPENFPGALOADER_COMMIT = "ea44bb1beab9057da40815ef34df3e5b05938e76"
OPENFPGALOADER_URL = (
    f"https://github.com/trabucayre/openFPGALoader/archive/{OPENFPGALOADER_COMMIT}.tar.gz"
)


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(cmd: list[str], cwd: Path | None = None) -> None:
    print(f"+ {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, cwd=cwd, check=True)


def tag_version(tag: str) -> str:
    if not re.fullmatch(r"v[0-9][0-9A-Za-z.+_-]*", tag):
        raise ValueError(f"Invalid release tag: {tag!r}")
    return tag[1:]


def bundle_version(desktop_dir: Path) -> str:
    root = desktop_dir.parent
    ref_type = os.environ.get("GITHUB_REF_TYPE")
    ref_name = os.environ.get("GITHUB_REF_NAME", "")
    if ref_type == "tag":
        return tag_version(ref_name)

    # Actions can check out a detached HEAD. Only query the branch locally.
    if not ref_type and git_revision(root):
        ref_name = subprocess.check_output(
            ["git", "branch", "--show-current"], cwd=root, text=True
        ).strip()
        ref_type = "branch"
    if ref_type == "branch" and ref_name == "main":
        try:
            tag = subprocess.check_output(
                ["git", "describe", "--tags", "--abbrev=0", "--match", "v[0-9]*", "HEAD"],
                cwd=root, text=True, stderr=subprocess.PIPE,
            ).strip()
        except (OSError, subprocess.CalledProcessError) as error:
            raise ValueError("main builds require Git history and a reachable version tag") from error
        base = tag_version(tag)
        revision = git_revision(root)
        if not revision:
            raise ValueError("Cannot determine the main build commit")
        # SemVer permits only one build metadata separator.
        return base + ("." if "+" in base else "+") + revision

    with (desktop_dir / "Cargo.toml").open("rb") as stream:
        return tomllib.load(stream)["package"]["version"]


def git_revision(root: Path) -> str | None:
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=root,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        return out or None
    except (OSError, subprocess.CalledProcessError):
        return None


def cargo_build(
    cwd: Path,
    extra_args: list[str],
    *,
    profile: str,
    target: str | None,
    offline: bool,
    jobs: int | None,
) -> None:
    cmd = ["cargo", "build", "--locked"]
    if profile == "release":
        cmd.append("--release")
    if offline:
        cmd.append("--offline")
    if target:
        cmd.extend(["--target", target])
    if jobs is not None:
        cmd.extend(["-j", str(jobs)])
    cmd.extend(extra_args)
    run(cmd, cwd=cwd)


def cargo_output_dir(workspace: Path, profile: str, target: str | None) -> Path:
    base = workspace / "target"
    if target:
        base = base / target
    return base / profile


def package_directory(stage_dir: Path, archive_path: Path) -> None:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    root_name = stage_dir.name
    with tempfile.TemporaryDirectory(dir=archive_path.parent) as work:
        staged = Path(work) / archive_path.name
        if archive_path.name.endswith(".zip"):
            with zipfile.ZipFile(staged, "w", zipfile.ZIP_DEFLATED) as archive:
                for path in sorted(stage_dir.rglob("*")):
                    if path.is_file():
                        rel = path.relative_to(stage_dir).as_posix()
                        archive.write(path, f"{root_name}/{rel}")
        elif archive_path.name.endswith(".tar.gz"):
            with tarfile.open(staged, "w:gz") as archive:
                for path in sorted(stage_dir.rglob("*")):
                    if path.is_file():
                        rel = path.relative_to(stage_dir).as_posix()
                        archive.add(path, f"{root_name}/{rel}")
        else:
            raise SystemExit(f"Unsupported archive format (use .tar.gz or .zip): {archive_path}")
        staged.replace(archive_path)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("dist/ProbeX-Desktop"),
        help="Staging directory for the all-in-one bundle (default: dist/ProbeX-Desktop)",
    )
    parser.add_argument(
        "--package",
        type=Path,
        help="Output archive path (.tar.gz or .zip). Defaults to dist/ProbeX-Desktop-<version>-<os>-<arch>.tar.gz (or .zip on Windows)",
    )
    parser.add_argument(
        "--no-package",
        action="store_true",
        help="Stage the directory only without creating a .tar.gz/.zip archive",
    )
    parser.add_argument(
        "--skip-fpga",
        action="store_true",
        help="Skip building/bundling the openFPGALoader fpga/ backend",
    )
    parser.add_argument(
        "--profile",
        choices=("release", "debug"),
        default="release",
        help="Cargo build profile (default: release)",
    )
    parser.add_argument(
        "--target",
        help="Optional Rust target triple passed to cargo build",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Pass --offline to cargo build",
    )
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Skip cargo builds and package existing binaries from target/",
    )
    parser.add_argument(
        "--no-embedded-mcp",
        action="store_true",
        help="Build probex-desktop without the optional embedded-mcp-http feature",
    )
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=min(os.cpu_count() or 1, 8),
        help="Parallel build jobs (default: min(cpu_count, 8))",
    )
    parser.add_argument(
        "--fpga-archive",
        type=Path,
        help="Optional pinned openFPGALoader source archive to build and bundle fpga/",
    )
    parser.add_argument(
        "--fpga-dir",
        type=Path,
        help="Optional prebuilt fpga/ directory to copy into the bundle (mutually exclusive with --fpga-archive)",
    )
    parser.add_argument(
        "--target-windows",
        action="store_true",
        help="Build/stage Windows .exe binaries (forwarded to build_fpga_backend.py)",
    )
    parser.add_argument(
        "--cmake-toolchain",
        type=Path,
        help="CMake toolchain file forwarded to build_fpga_backend.py",
    )
    parser.add_argument(
        "--zlib-archive",
        type=Path,
        help="Pinned zlib source archive for Windows builds (forwarded to build_fpga_backend.py)",
    )
    parser.add_argument(
        "--runner",
        help="Optional target binary runner forwarded to build_fpga_backend.py",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.fpga_archive and args.fpga_dir:
        raise SystemExit("Pass at most one of --fpga-archive or --fpga-dir")
    if args.package and not args.package.name.endswith((".tar.gz", ".zip")):
        raise SystemExit("--package must end with .tar.gz or .zip")

    desktop_dir = Path(__file__).resolve().parents[1]
    host_tools_dir = desktop_dir.parent
    repo_root = host_tools_dir

    windows = os.name == "nt" or args.target_windows or (
        args.target is not None and "windows" in args.target
    )
    suffix = ".exe" if windows else ""

    version = bundle_version(desktop_dir)

    if not args.skip_build:
        # Cargo tracks option_env! changes, including when reusing cached builds.
        os.environ["PROBEX_BUNDLE_VERSION"] = version
        # 1. Companion binaries from ./ (pinned Rust 1.87.0)
        packages = ["probex-cli", "probex-gdbserver", "probex-mcp"]
        features = [
            "probex-cli/cortex-m", "probex-gdbserver/cortex-m",
            "probex-mcp/cortex-m-bundled", "probex-mcp/http",
        ]
        if not windows:
            packages.append("probex-runtime")
            features.append("probex-runtime/cortex-flash")
        cargo_build(
            host_tools_dir,
            [*(f"--package={name}" for name in packages), "--bins", "--features", ",".join(features)],
            profile=args.profile,
            target=args.target,
            offline=args.offline,
            jobs=args.jobs,
        )

        # 2. Standalone GUIs from desktop/ (pinned Rust 1.98.1)
        desktop_args = ["--bins"] + (
            [] if args.no_embedded_mcp else ["--features", "embedded-mcp-http"]
        )
        cargo_build(
            desktop_dir,
            desktop_args,
            profile=args.profile,
            target=args.target,
            offline=args.offline,
            jobs=args.jobs,
        )

    host_bin_dir = cargo_output_dir(host_tools_dir, args.profile, args.target)
    desktop_bin_dir = cargo_output_dir(desktop_dir, args.profile, args.target)

    required_bins = [
        desktop_bin_dir / f"probex-desktop{suffix}",
        desktop_bin_dir / f"probex-spi-programmer{suffix}",
        desktop_bin_dir / f"probex-fpga-programmer{suffix}",
        host_bin_dir / f"probex-mcp{suffix}",
        host_bin_dir / f"probex-cli{suffix}",
        host_bin_dir / f"probex-gdbserver{suffix}",
    ]
    if not windows:
        required_bins.append(host_bin_dir / "probexd")
    missing = [str(path) for path in required_bins if not path.is_file()]
    if missing:
        raise SystemExit("Missing built binary:\n  " + "\n  ".join(missing))

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    for binary in required_bins:
        shutil.copy2(binary, out_dir / binary.name)
    shutil.copy2(repo_root / "LICENSE", out_dir / "LICENSE")

    shutil.copy2(repo_root / "THIRD_PARTY.md", out_dir)
    for folder in (desktop_dir / "assets", desktop_dir / "tools"):
        for path in folder.rglob("*"):
            if path.is_file() and ("LICENSE" in path.name or "NOTICE" in path.name):
                dest = out_dir / "licenses" / path.relative_to(desktop_dir)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, dest)

    # 3. FPGA backend (auto-reuse, build from archive, or download pinned archive)
    fpga_bundled = False
    fpga_archive = args.fpga_archive or (
        Path(os.environ["PROBEX_FPGA_ARCHIVE"]) if os.environ.get("PROBEX_FPGA_ARCHIVE") else None
    )
    fpga_dir = args.fpga_dir or (
        Path(os.environ["PROBEX_FPGA_DIR"]) if os.environ.get("PROBEX_FPGA_DIR") else None
    )
    cached_archive = repo_root / "dist" / ".cache" / f"openFPGALoader-{OPENFPGALOADER_COMMIT}.tar.gz"
    existing_fpga_bin = out_dir / "fpga" / f"openFPGALoader{suffix}"

    if not args.skip_fpga:
        if fpga_archive is None and fpga_dir is None:
            if existing_fpga_bin.is_file():
                fpga_bundled = True
                print(f"Reusing existing FPGA backend in {out_dir / 'fpga'}", flush=True)
            elif cached_archive.is_file():
                fpga_archive = cached_archive
            elif not args.offline:
                cached_archive.parent.mkdir(parents=True, exist_ok=True)
                print(f"+ downloading {OPENFPGALOADER_URL}", flush=True)
                tmp_download = cached_archive.with_suffix(".tmp")
                urllib.request.urlretrieve(OPENFPGALOADER_URL, tmp_download)
                tmp_download.replace(cached_archive)
                fpga_archive = cached_archive

        if fpga_archive is not None:
            fpga_script = desktop_dir / "tools" / "build_fpga_backend.py"
            fpga_cmd = [
                sys.executable,
                str(fpga_script),
                str(fpga_archive.resolve()),
                str(out_dir),
                "--cli",
                str(out_dir / f"probex-cli{suffix}"),
                "-j",
                str(args.jobs),
            ]
            if args.target_windows:
                fpga_cmd.append("--target-windows")
            if args.cmake_toolchain:
                fpga_cmd.extend(["--cmake-toolchain", str(args.cmake_toolchain.resolve())])
            if args.zlib_archive:
                fpga_cmd.extend(["--zlib-archive", str(args.zlib_archive.resolve())])
            if args.runner:
                fpga_cmd.extend(["--runner", args.runner])
            run(fpga_cmd)
            fpga_bundled = True
        elif fpga_dir is not None:
            src_fpga = fpga_dir.resolve()
            if not src_fpga.is_dir():
                raise SystemExit(f"--fpga-dir is not a directory: {src_fpga}")
            dst_fpga = out_dir / "fpga"
            if dst_fpga.exists():
                shutil.rmtree(dst_fpga)
            shutil.copytree(src_fpga, dst_fpga)
            fpga_bundled = True

    # 4. Write top-level BUILD-INFO.json
    manifest_path = out_dir / "BUILD-INFO.json"
    files = {
        path.relative_to(out_dir).as_posix(): sha256(path)
        for path in sorted(out_dir.rglob("*"))
        if path.is_file() and path != manifest_path
    }
    build_info = {
        "bundle": "ProbeX-Desktop-AllInOne",
        "version": version,
        "git_revision": git_revision(repo_root),
        "profile": args.profile,
        "target": args.target or "host",
        "features": {
            "desktop": [] if args.no_embedded_mcp else ["embedded-mcp-http"],
            "probexd": ["cortex-flash"],
            "probex-mcp": ["cortex-m-bundled", "http"],
            "probex-cli": ["cortex-m"],
            "probex-gdbserver": ["cortex-m"],
        },
        "fpga_backend_bundled": fpga_bundled,
        "files": files,
    }
    if windows:
        del build_info["features"]["probexd"]
    manifest_path.write_text(json.dumps(build_info, indent=2) + "\n", encoding="utf-8")

    if not args.no_package:
        if args.package:
            archive = args.package.resolve()
        else:
            os_tag = "windows" if windows else platform.system().lower()
            arch_tag = platform.machine().lower()
            ext = ".zip" if windows else ".tar.gz"
            archive = (
                repo_root / "dist" / f"ProbeX-Desktop-{version}-{os_tag}-{arch_tag}{ext}"
            ).resolve()
        package_directory(out_dir, archive)
        print(f"Packaged all-in-one archive: {archive}", flush=True)
    else:
        print(f"Staged all-in-one directory: {out_dir}", flush=True)
    if not fpga_bundled and not args.skip_fpga:
        print(
            "Note: fpga/ backend was not bundled in --offline mode (provide --fpga-archive or --fpga-dir).",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
