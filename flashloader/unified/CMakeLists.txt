# Copyright (c) 2021,2026 HPMicro
# SPDX-License-Identifier: BSD-3-Clause

cmake_minimum_required(VERSION 3.13)

set(CUSTOM_GCC_LINKER_FILE ${CMAKE_CURRENT_SOURCE_DIR}/linker.ld)
set(CUSTOM_GCC_STARTUP_FILE ${CMAKE_CURRENT_SOURCE_DIR}/func_table.S)

set(CMAKE_BUILD_TYPE RELEASE)
set(CMAKE_C_FLAGS_RELEASE "-Os -DNDEBUG")
set(HPM_SDK_LD_NO_NANO_SPECS 1)
set(HPM_SDK_LD_NO_WHOLE_SDK 1)

set(RV_ARCH "rv32imafc_zicsr_zifencei")
set(RV_ABI "ilp32f")

find_package(hpm-sdk REQUIRED HINTS $ENV{HPM_SDK_BASE})

project(probex_hpm_unified_flashloader)

sdk_app_src(loader.c)
# The SDK may supply a board default that includes the RISC-V B extension.
# Keep this final ISA setting here so the one reusable loader never emits B
# extension instructions. The hpm5100evk board is only the reference build
# environment; flash/XPI differences are supplied by flash_init() arguments.
sdk_compile_options(-fpic -Os -march=rv32imafc_zicsr_zifencei)
