#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

from pathlib import Path
import re
import sys


# Mask comments and literals so delimiters in UI labels and diagnostic text
# do not affect the nesting of asynchronous calls.
LITERALS = re.compile(
    r'(?s)/\*.*?\*/|//[^\n]*|r(?P<hash>#+)".*?"(?P=hash)|"(?:\\.|[^"\\])*"'
    r"|(?<![\w'])'(?:\\.|[^'\\\n])'",
)
ASYNC_CALL = re.compile(r"\b(?:run_async|read_latest|run_aux|spawn)\s*\(")
CORE_SESSION = re.compile(r"\bprobex_core\s*::\s*(?:\{[^}]*?\b)?Session\b")
DIALOG = re.compile(r"\brfd\s*::\s*FileDialog\b")
BLOCKED_COLOR = re.compile(r"from_rgb\(\s*(?:38,\s*163,\s*103|201,\s*131,\s*32|"
                           r"154,\s*40,\s*48|194,\s*78,\s*78)\s*\)")


def masked(match: re.Match) -> str:
    return "".join("\n" if char == "\n" else " " for char in match.group())


def background_dialogs(source: str):
    for match in ASYNC_CALL.finditer(source):
        depth = 1
        start = match.end()
        for delimiter in re.finditer(r"[()]", source[start:]):
            depth += 1 if delimiter.group() == "(" else -1
            if depth == 0:
                end = start + delimiter.start()
                for dialog in DIALOG.finditer(source, start, end):
                    yield source.count("\n", 0, dialog.start()) + 1
                break


def main() -> int:
    src = Path(__file__).resolve().parents[1] / "src"
    errors = []
    for source in sorted(src.rglob("*.rs")):
        name = source.relative_to(src)
        content = source.read_text(encoding="utf-8")
        lines = content.splitlines()
        if len(lines) >= 800:
            errors.append(f"{name} has {len(lines)} lines (limit: 799)")
        ui_source = name.parts[0] in {
            "app",
            "bin",
            "fpga_app",
            "fpga_app.rs",
            "rtt_ui",
            "rtt_ui.rs",
            "shared",
            "shared.rs",
            "spi_app",
            "spi_app.rs",
            "uart_ui.rs",
        }
        if not ui_source:
            continue
        for row, line in enumerate(lines, start=1):
            if "RuntimeClient::open" in line:
                errors.append(f"{name}:{row} bypasses the injected runtime")
            if "thread::sleep" in line:
                errors.append(f"{name}:{row} uses a blocking sleep in a UI module")
            if name.parts[0] in {"app", "shared", "spi_app", "fpga_app"} and BLOCKED_COLOR.search(line):
                errors.append(f"{name}:{row} uses a legacy status color")
        source_code = LITERALS.sub(masked, content)
        if CORE_SESSION.search(source_code):
            errors.append(f"{name} imports a core session directly instead of a typed Runtime handle")
        for row in sorted(set(background_dialogs(source_code))):
            errors.append(f"{name}:{row} opens a native dialog in an async operation")
    for error in errors:
        print(error, file=sys.stderr)
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
