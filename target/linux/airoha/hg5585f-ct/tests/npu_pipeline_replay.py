"""Replay dual-core handoff instruction interleavings with shared slot memory."""

import argparse
import hashlib
import importlib.util
import struct
from pathlib import Path

from unicorn import UC_ARCH_RISCV, UC_MODE_RISCV32, Uc
from unicorn import riscv_const
from unicorn.riscv_const import (
    UC_RISCV_REG_PC, UC_RISCV_REG_S0, UC_RISCV_REG_S1,
    UC_RISCV_REG_S2, UC_RISCV_REG_S3, UC_RISCV_REG_S6, UC_RISCV_REG_SP,
    UC_RISCV_REG_A5,
)

from npu_tdma_length_replay import replay


CODE = 0x84000000
DATA = 0x3E900000
SLOT = DATA + 0x4000
STACK = 0x40000000
TOOLS = Path(__file__).resolve().parents[5] / 'package/firmware/airoha-en7581-mt7916-npu-firmware/tools'


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Core:
    def __init__(self, image, slot, producer, index=0):
        self.cpu = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        self.cpu.mem_map(CODE, 0x20000)
        self.cpu.mem_map(DATA, 0x10000)
        self.cpu.mem_map(STACK, 0x1000)
        self.cpu.mem_write(CODE, image)
        self.cpu.mem_write(DATA + 0x2F4C, struct.pack('<I', SLOT - index * 8))
        self.cpu.mem_write(STACK + 10, struct.pack('<H', index))
        self.cpu.mem_write(STACK + 14, struct.pack('<H', index))
        self.slot = slot
        self.end = CODE + (0x800E if producer else 0x8DF4)
        self.cpu.reg_write(UC_RISCV_REG_SP, STACK)
        self.cpu.reg_write(UC_RISCV_REG_S0, 0xFFFFFFFF)
        self.cpu.reg_write(UC_RISCV_REG_S1, 1516 if producer else 0xFFFFFFFF)
        self.cpu.reg_write(UC_RISCV_REG_S2, 3200)
        self.cpu.reg_write(UC_RISCV_REG_S3, 5 if producer else DATA + 0x2F4C)
        self.cpu.reg_write(UC_RISCV_REG_A5, SLOT)
        self.cpu.reg_write(UC_RISCV_REG_PC, CODE + (0x7FF8 if producer else 0x8DBE))

    def step(self):
        if self.done():
            return
        self.cpu.mem_write(SLOT, bytes(self.slot))
        self.cpu.emu_start(self.cpu.reg_read(UC_RISCV_REG_PC), self.end, count=1)
        self.slot[:] = self.cpu.mem_read(SLOT, 8)

    def done(self):
        return self.cpu.reg_read(UC_RISCV_REG_PC) == self.end

    def finish(self):
        for unused in range(80):
            if self.done():
                return True
            self.step()
        return self.done()

    def length(self):
        return self.cpu.reg_read(UC_RISCV_REG_S6)


def steps(image, producer):
    slot = bytearray(struct.pack('<II', 5, 1516))
    core = Core(image, slot, producer)
    count = 0
    while not core.done():
        core.step()
        count += 1
        assert count < 80
    return count


def publication(image):
    observed = []
    for pause in range(steps(image, True) + 1):
        slot = bytearray(struct.pack('<II', 0xFFFFFFFF, 0))
        producer = Core(image, slot, True)
        consumer = Core(image, slot, False)
        for unused in range(pause):
            producer.step()
        completed = consumer.finish()
        assert producer.finish()
        assert completed or consumer.finish()
        observed.append(consumer.length())
    return observed


def reuse(image):
    observed = []
    for pause in range(steps(image, False) + 1):
        slot = bytearray(struct.pack('<II', 7, 1500))
        consumer = Core(image, slot, False)
        producer = Core(image, slot, True)
        for unused in range(pause):
            consumer.step()
        released, = struct.unpack_from('<I', slot)
        if released == 0xFFFFFFFF:
            assert producer.finish()
            assert consumer.finish()
        else:
            assert consumer.finish()
            assert producer.finish()
        assert consumer.length() == 1500
        next_consumer = Core(image, slot, False)
        assert next_consumer.finish()
        observed.append(next_consumer.length())
    return observed


def valid_traces(original, corrected):
    registers = [getattr(riscv_const, f'UC_RISCV_REG_X{index}') for index in range(32)]
    count = 0
    for index in (0, 3198, 3199):
        for length in (60, 86, 1516, 2048, 65535):
            for buffer_id in (0, 1, 1023, 32767):
                traces = []
                for image in (original, corrected):
                    slot = bytearray(struct.pack('<II', 0xFFFFFFFF, 0))
                    producer = Core(image, slot, True, index)
                    consumer = Core(image, slot, False, index)
                    producer.cpu.reg_write(UC_RISCV_REG_S1, length)
                    producer.cpu.reg_write(UC_RISCV_REG_S3, buffer_id)
                    assert producer.finish()
                    producer_state = [producer.cpu.reg_read(register) for register in registers]
                    published = bytes(slot)
                    assert consumer.finish()
                    consumer_state = [consumer.cpu.reg_read(register) for register in registers]
                    assert consumer.length() == length
                    traces.append((producer_state, published, consumer_state))
                assert traces[0] == traces[1], (index, length, buffer_id)
                count += 1
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('firmware', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    stock = args.firmware.read_bytes()
    guarded = load('tdma_length_guard').guard(stock)
    corrected = load('pipeline_order').fix_order(guarded)
    for image, name in ((guarded, 'original queue'), (corrected, 'ordered queue')):
        published = publication(image)
        reused = reuse(image)
        if image == guarded:
            assert 0 in published and 0 in reused
        else:
            assert set(published) == {1516}
            assert set(reused) == {1516}
        print(f'{name}: publication {len(published)} schedules, zero lengths={published.count(0)}; '
              f'reuse {len(reused)} schedules, zero lengths={reused.count(0)}')
        for index in (0, 3198, 3199):
            slot = bytearray(struct.pack('<II', 0xFFFFFFFF, 0))
            producer = Core(image, slot, True, index)
            consumer = Core(image, slot, False, index)
            assert producer.finish() and consumer.finish()
            assert consumer.length() == 1516
            next_index, = struct.unpack('<H', consumer.cpu.mem_read(STACK + 14, 2))
            assert next_index == (index + 1) % 3200
    print('Both original zero-length races reproduced; corrected schedules and index wrap passed.')
    print(f'{valid_traces(guarded, corrected)} valid traces match all producer/consumer registers and published bytes.')
    original_tdma = replay(stock, 0, 72, False)
    corrected_tdma = replay(corrected, 0, 72, False)
    assert original_tdma[0] == 0xFFB6
    assert corrected_tdma[1] == [] and corrected_tdma[2] == [5]
    print('Zero-length handoff feeds the original 0xffb6 TDMA descriptor; guard releases it once.')
    print(hashlib.sha256(corrected).hexdigest())
    if args.output:
        with args.output.open('xb') as output:
            output.write(corrected)


if __name__ == '__main__':
    main()
