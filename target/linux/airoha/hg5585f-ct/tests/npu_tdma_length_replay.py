"""Replay the pinned 98K TDMA length calculation in Unicorn 2."""

import argparse
import hashlib
import importlib.util
import struct
from pathlib import Path

from unicorn import UC_ARCH_RISCV, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_RISCV32, Uc
from unicorn.riscv_const import (
    UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_A2, UC_RISCV_REG_A3,
    UC_RISCV_REG_A4, UC_RISCV_REG_PC, UC_RISCV_REG_RA, UC_RISCV_REG_SP,
)


CODE = 0x84000000
DATA = 0x3E900000
RING = 0x3E809780
MMIO = 0x1FB50000
STOP = CODE + 0x1F000
RELEASE = CODE + 0x378A
GENERATOR = Path(__file__).resolve().parents[5] / 'package/firmware/airoha-en7581-mt7916-npu-firmware/tools/tdma_length_guard.py'
SPEC = importlib.util.spec_from_file_location('tdma_length_guard', GENERATOR)
GENERATOR_MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GENERATOR_MODULE)


def replay(image, total, header, guarded, selector=1, debug=False):
    cpu = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    cpu.mem_map(CODE, 0x20000)
    cpu.mem_map(DATA, 0x10000)
    cpu.mem_map(RING & ~0xFFF, 0x10000)
    cpu.mem_map(MMIO, 0x3000)
    cpu.mem_map(0x40000000, 0x10000)
    cpu.mem_write(CODE, image)
    if guarded:
        cpu.mem_write(CODE, GENERATOR_MODULE.guard(image))

    def word(address, value):
        cpu.mem_write(address, struct.pack('<I', value))

    word(DATA + 0x35A4, 1)
    word(DATA + 0x366C, 0)
    word(DATA + 0x26E8 + 12 + selector * 4, 0)
    word(DATA + 0x3754 + selector * 4, RING)
    if debug:
        cpu.mem_write(DATA + 0x37C9, b'\x04')
        word(DATA + 0x2A8C, DATA + 0x5000)
        word(DATA + 0x2AA0, DATA + 0x6000)
    word(RING + 4, 0x80000000)
    word(MMIO + 0x80C + selector * 16, 256)
    for register, value in (
        (UC_RISCV_REG_A0, 5), (UC_RISCV_REG_A1, total),
        (UC_RISCV_REG_A2, header), (UC_RISCV_REG_A3, selector),
        (UC_RISCV_REG_A4, 0), (UC_RISCV_REG_SP, 0x4000F000),
        (UC_RISCV_REG_RA, STOP),
    ):
        cpu.reg_write(register, value)

    released = []
    writes = []

    def visit(machine, address, size, unused):
        if address == RELEASE:
            released.append(machine.reg_read(UC_RISCV_REG_A0))
            machine.reg_write(UC_RISCV_REG_PC, machine.reg_read(UC_RISCV_REG_RA))

    def written(machine, access, address, size, value, unused):
        if RING <= address < RING + 32 or address == MMIO + 0x808 + selector * 16:
            writes.append((address, size, value))

    cpu.hook_add(UC_HOOK_CODE, visit)
    cpu.hook_add(UC_HOOK_MEM_WRITE, written)
    cpu.emu_start(CODE + 0x5AE6, STOP, count=1000)
    assert cpu.reg_read(UC_RISCV_REG_PC) == STOP
    descriptor_length, = struct.unpack('<I', cpu.mem_read(RING + 4, 4))
    return descriptor_length, writes, released, bytes(cpu.mem_read(DATA, 0x10000))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('firmware', type=Path)
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    image = args.firmware.read_bytes()
    patched = GENERATOR_MODULE.guard(image)
    if args.candidate:
        patched = args.candidate.read_bytes()
    count = 0
    for selector in (0, 1):
        for debug in (False, True):
            for header in (0, 24, 40, 48, 56, 64, 72, 88, 120, 136, 152):
                for total in sorted({0, header, header + 1, header + 2, header + 3,
                                     header + 15, header + 62, header + 1516, 2048,
                                     4095, 4096, 65534, 65535}):
                    stock = replay(image, total, header, False, selector, debug)
                    guarded = replay(patched, total, header, False, selector, debug)
                    if total > header + 2:
                        assert guarded == stock, (total, header, stock, guarded)
                        assert stock[0] == max(60, total - header - 2)
                        assert not stock[2]
                        assert stock[1][-1][0] == MMIO + 0x808 + selector * 16
                    else:
                        assert guarded[1] == []
                        assert guarded[2] == [5]
                    count += 1
    example = replay(image, 0, 72, False)
    assert example[0] == 0xFFB6
    print(f'{count} cases passed; stock total=0 header=72 publishes length=0x{example[0]:04x}')
    print('Guard: invalid lengths release once without TDMA writes; valid traces match stock.')
    if args.output:
        with args.output.open('xb') as output:
            output.write(patched)
        print(hashlib.sha256(patched).hexdigest(), args.output)


if __name__ == '__main__':
    main()
