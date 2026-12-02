"""Replay concurrent producers of the pinned 98K TDMA descriptor ring."""

import argparse
import hashlib
import importlib.util
import struct
from pathlib import Path

from unicorn import UC_ARCH_RISCV, UC_HOOK_CODE, UC_MODE_RISCV32, Uc
from unicorn.riscv_const import (
    UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_A2, UC_RISCV_REG_A3,
    UC_RISCV_REG_PC, UC_RISCV_REG_RA, UC_RISCV_REG_SP,
)


BASE = 0x84000000
DATA = 0x3E900000
RING = 0x3E809780
MMIO = 0x1FB50000
ENTRY = BASE + 0xA82E
STOP = BASE + 0x1F000
ORIGINAL_SHA256 = 'd74aa2f81214fda24725529a6000bb05c22c2da6f40dfd63f0c20ef067db08af'


class Producers:
    def __init__(self, image, selector, locked=False):
        self.selector = selector
        self.cursor = DATA + 0x26E8 + 12 + selector * 4
        self.doorbell = MMIO + 0x808 + selector * 16
        self.shared = [(self.cursor, bytes(4)),
                       (RING, b''.join(struct.pack('<8I', 0, 0x80000000,
                                                  0, 0, 0, 0, 0, 0)
                                       for unused in range(1024))),
                       (self.doorbell, bytes(4))]
        self.cores = []
        self.owner = None
        self.lock_failures = 0
        self.locked = locked
        self.fences = []
        self.doorbells = []
        for packet_id in (5, 6):
            core = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
            core.mem_map(BASE, 0x40000)
            core.mem_map(DATA, 0x10000)
            core.mem_map(RING & ~0xFFF, 0x10000)
            core.mem_map(MMIO, 0x3000)
            core.mem_map(0x40000000, 0x10000)
            core.mem_write(BASE, image)
            def skip_log(machine, address, size, core_index):
                if address == BASE + 0x3664:
                    machine.reg_write(UC_RISCV_REG_PC, machine.reg_read(UC_RISCV_REG_RA))
                if address in (BASE + 0x476E, BASE + 0x47D6):
                    lock_pointer = machine.reg_read(UC_RISCV_REG_A0)
                    assert machine.mem_read(lock_pointer, 8) == struct.pack('<II', 10, 0)
                    result = 0
                    if address == BASE + 0x476E:
                        if self.owner is None:
                            self.owner = core_index
                        else:
                            self.lock_failures += 1
                            result = 0xFFFFFFFF
                    else:
                        assert self.owner == core_index
                        self.owner = None
                    machine.reg_write(UC_RISCV_REG_A0, result)
                    machine.reg_write(UC_RISCV_REG_PC, machine.reg_read(UC_RISCV_REG_RA))
            core.hook_add(UC_HOOK_CODE, skip_log, packet_id - 5)
            core.mem_write(DATA + 0x3754 + selector * 4, struct.pack('<I', RING))
            core.mem_write(MMIO + 0x80C + selector * 16, struct.pack('<I', 256))
            for register, value in (
                (UC_RISCV_REG_A0, packet_id), (UC_RISCV_REG_A1, 1514),
                (UC_RISCV_REG_A2, 0x94200000 + packet_id * 2048),
                (UC_RISCV_REG_A3, selector), (UC_RISCV_REG_SP, 0x4000F000),
                (UC_RISCV_REG_RA, STOP),
                (UC_RISCV_REG_PC, BASE + 0x3F000 if locked else ENTRY),
            ):
                core.reg_write(register, value)
            self.cores.append(core)

    def step(self, index):
        core = self.cores[index]
        address = core.reg_read(UC_RISCV_REG_PC)
        assert address != STOP
        if core.mem_read(address, 4) == bytes.fromhex('0f00f00f'):
            self.fences.append((index, address))
        if address == BASE + 0xA8F2:
            self.doorbells.append((index, len(self.fences)))
        for shared_address, shared_data in self.shared:
            core.mem_write(shared_address, shared_data)
        core.emu_start(address, STOP, count=1)
        self.shared = [(shared_address, bytes(core.mem_read(shared_address, len(shared_data))))
                       for shared_address, shared_data in self.shared]
        return address

    def finish(self, index):
        trace = []
        while self.cores[index].reg_read(UC_RISCV_REG_PC) != STOP:
            assert len(trace) < 500
            trace.append(self.step(index))
        return trace

    def result(self):
        cursor, = struct.unpack('<I', self.shared[0][1])
        doorbell, = struct.unpack('<I', self.shared[2][1])
        cookies = [struct.unpack_from('<I', self.shared[1][1], slot * 32 + 16)[0]
                   for slot in range(2)]
        return cursor, doorbell, cookies


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('firmware', type=Path)
    args = parser.parse_args()
    image = args.firmware.read_bytes()
    assert hashlib.sha256(image).hexdigest() == ORIGINAL_SHA256
    tools = Path(__file__).resolve().parents[5] / 'package/firmware/airoha-en7581-mt7916-npu-firmware/tools'
    modules = {}
    for name in ('tdma_length_guard', 'pipeline_order', 'tdma_enqueue_lock'):
        spec = importlib.util.spec_from_file_location(name, tools / f'{name}.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        modules[name] = module
    candidate = modules['tdma_enqueue_lock'].serialize_enqueue(
        modules['pipeline_order'].fix_order(modules['tdma_length_guard'].guard(image)))
    for selector in (0, 1):
        serial = Producers(image, selector)
        trace = serial.finish(0)
        serial.finish(1)
        expected = (2, 2, [0x80000000 | 5 << 14, 0x80000000 | 6 << 14])
        assert serial.result() == expected
        lost = []
        rejected = []
        for boundary in range(len(trace) + 1):
            concurrent = Producers(image, selector)
            for unused in range(boundary):
                concurrent.step(0)
            concurrent.finish(1)
            concurrent.finish(0)
            result = concurrent.result()
            if concurrent.cores[0].reg_read(UC_RISCV_REG_A0) != 0:
                rejected.append(boundary)
                continue
            if result[0] != 2:
                assert result[0:2] == (1, 1)
                assert result[2][0] in (0x80000000 | 5 << 14, 0x80000000 | 6 << 14)
                assert result[2][1] == 0
                lost.append(boundary)
        assert lost
        print(f'TDMA{selector}: {len(lost)}/{len(trace) + 1} tested pauses lose an enqueue; '
              f'serial producers preserve both descriptors; boundaries={lost}')
        example = Producers(image, selector)
        while example.cores[0].reg_read(UC_RISCV_REG_PC) != BASE + 0xA84E:
            example.step(0)
        example.finish(1)
        example.finish(0)
        assert example.result()[0:2] == (1, 1)
        reference = Producers(candidate, selector, True)
        locked_trace = reference.finish(0)
        reference.finish(1)
        assert reference.result() == expected
        for boundary in range(len(locked_trace) + 1):
            protected = Producers(candidate, selector, True)
            for unused in range(boundary):
                protected.step(0)
            for unused in range(120):
                if protected.cores[1].reg_read(UC_RISCV_REG_PC) == STOP:
                    break
                protected.step(1)
            protected.finish(0)
            protected.finish(1)
            result = protected.result()
            assert result[0:2] == (2, 2)
            assert set(result[2]) == set(expected[2])
            assert protected.owner is None
            assert len(protected.fences) == 6
            assert len(protected.doorbells) == 2
        print(f'TDMA{selector}: mutex candidate preserves both descriptors in '
              f'{len(locked_trace) + 1} tested pauses, including contended lock retries.')
        for packet_id in (0, 2999, 3000, 65535, 0xFFFFFFFF):
            for length in (0, 1, 60, 1514, 2047, 2048, 65462):
                guarded = Producers(candidate, selector, True)
                guarded.cores[0].reg_write(UC_RISCV_REG_A0, packet_id)
                guarded.cores[0].reg_write(UC_RISCV_REG_A1, length)
                guarded.finish(0)
                valid = packet_id < 3000 and 0 < length <= 2047
                assert guarded.result()[0] == int(valid)
                assert guarded.owner is None
                returned = guarded.cores[0].reg_read(UC_RISCV_REG_A0)
                assert returned == (0 if valid or packet_id >= 3000 else 0xFFFFFFFF)
    print('Both calls return success after reading the same software cursor; '
          'the later producer overwrites the earlier descriptor.')
    print('Candidate SHA256:', hashlib.sha256(candidate).hexdigest())


if __name__ == '__main__':
    main()
