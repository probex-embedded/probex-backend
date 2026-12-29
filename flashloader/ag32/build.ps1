# SPDX-License-Identifier: BSD-3-Clause
param(
    [string]$ToolchainBin = "",
    [string]$Prefix = "riscv64-unknown-elf",
    [string]$OutImage = (Join-Path $PSScriptRoot "code_flash.bin")
)

$ErrorActionPreference = "Stop"
$gcc = if ($ToolchainBin) { Join-Path $ToolchainBin "$Prefix-gcc.exe" } else { "$Prefix-gcc" }
$objcopy = if ($ToolchainBin) { Join-Path $ToolchainBin "$Prefix-objcopy.exe" } else { "$Prefix-objcopy" }
$scratch = Join-Path ([System.IO.Path]::GetTempPath()) ("probex-ag32-loader-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $scratch | Out-Null
try {
    $elf = Join-Path $scratch "loader.elf"
    & $gcc -march=rv32i -mabi=ilp32 -fPIC -Os -ffreestanding `
        -Wall -Wextra -Werror -fno-builtin -msmall-data-limit=0 -mno-relax -nostdlib `
        "-Wl,--build-id=none" `
        -T (Join-Path $PSScriptRoot "linker.ld") `
        (Join-Path $PSScriptRoot "entry.S") `
        (Join-Path $PSScriptRoot "code_flash.c") `
        -o $elf
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $objcopy -j .loader -O binary $elf $OutImage
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $size = (Get-Item $OutImage).Length
    if ($size -gt 2048) {
        throw "AG32 loader image is $size bytes (must be <= 2048 bytes)"
    }
    $hash = (Get-FileHash -Algorithm SHA256 $OutImage).Hash.ToLowerInvariant()
    Write-Output "$hash  $OutImage ($size bytes)"
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $scratch
}
