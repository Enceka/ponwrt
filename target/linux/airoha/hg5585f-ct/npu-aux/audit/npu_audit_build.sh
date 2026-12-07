#!/bin/sh
set -eu
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
output_dir=${1:-/tmp/npu-audit-build}
toolchain=${RV32_TOOLCHAIN:-/workdir/an7581-rv32-toolchain/root/usr/bin/riscv64-unknown-elf-}
mkdir -p "$output_dir"
"${toolchain}gcc" -march=rv32imc_zicsr_zifencei -mabi=ilp32 -Os -ffreestanding -fno-builtin -fno-pic -fno-stack-protector -Wall -Wextra -Werror -nostdlib -nostartfiles -Wl,-T,"$source_dir/../payload.ld" -Wl,--gc-sections "$source_dir/npu_audit.c" -o "$output_dir/npu_audit.elf"
"${toolchain}objcopy" -O binary "$output_dir/npu_audit.elf" "$output_dir/npu_audit.bin"
"${toolchain}objdump" -d "$output_dir/npu_audit.elf" > "$output_dir/npu_audit.dis"
"${toolchain}size" "$output_dir/npu_audit.elf"
"${toolchain}readelf" -S "$output_dir/npu_audit.elf" | grep -E 'Name|\.text|\.rodata|\.data|\.bss' || true
