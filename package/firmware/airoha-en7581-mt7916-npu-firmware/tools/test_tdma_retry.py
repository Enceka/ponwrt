"""Execute the CT lock trampoline and retry decision with stubbed firmware calls."""
import os
from pathlib import Path
import struct
import unittest

from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE
from unicorn.riscv_const import (UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_A2,
                                 UC_RISCV_REG_A3, UC_RISCV_REG_RA, UC_RISCV_REG_SP)

from pipeline_order import fix_order
from tdma_enqueue_lock import serialize_enqueue, TRAMPOLINE_OFFSET
from tdma_length_guard import guard
from tdma_retry import build, candidate, COUNTERS, END, ENTRY


BASE = 0x84000000
STACK = 0x8401c000
RETURN = BASE + 0x1000
STATS = 0x44000000 + COUNTERS
ARGS = (UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_A2, UC_RISCV_REG_A3)


class EnqueueTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = Path(__file__).parent.parent / 'files' / 'en7581_MT7916_npu_rv32.bin'
        cls.locked = serialize_enqueue(fix_order(guard(source.read_bytes())))
        binary = os.environ.get('TDMA_RETRY_CODE')
        cls.code = Path(binary).read_bytes() if binary else build()
        cls.image = candidate(cls.locked, cls.code)

    def setUp(self):
        machine = self.machine = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        machine.mem_map(BASE, END)
        machine.mem_write(BASE + TRAMPOLINE_OFFSET, self.image[TRAMPOLINE_OFFSET:])
        machine.mem_map(0x4403f000, 4096)
        machine.mem_write(STATS, struct.pack('<II', 2, 10000))
        machine.mem_map(0x54000000, 3000 * 2048)
        for offset in (0x476e, 0x47d6, 0xa82e):
            machine.mem_write(BASE + offset, bytes.fromhex('67800000'))
            machine.hook_add(UC_HOOK_CODE, self.stub, begin=BASE + offset, end=BASE + offset)

    def stub(self, machine, address, size, data):
        args = tuple(machine.reg_read(reg) for reg in ARGS)
        if address == BASE + 0xa82e:
            self.assertEqual(args, self.args)
            self.events.append('enqueue')
            result = self.status
        else:
            self.assertEqual(machine.mem_read(args[0], 4), struct.pack('<I', 10))
            self.events.append('lock' if address == BASE + 0x476e else 'unlock')
            result = int(self.busy and self.events == ['lock'])
        for reg in ARGS[1:]:
            machine.reg_write(reg, 0xdeadbeef)
        machine.reg_write(UC_RISCV_REG_A0, result)

    def packet(self, stamp, fmt=0, retry=True, drop=False, status=0, slot=5, length=293,
               offset=74, ring=0, station=3, tid=0, sn=908, pn=0x10203040506,
               changes=None, busy=False, pool=0x94000000):
        machine = self.machine
        self.busy, self.events, self.status = busy, [], status
        self.args = (slot, length, pool + slot * 2048 + offset, ring)
        words = [0] * 29
        words[:5] = [0x10000000 | (length + offset), 0x80047800 | station,
                     0x6000 | (tid << 16), 0x410000 if fmt else 0x10000, fmt]
        words[6] = 0xc988 if retry else 0xc188
        words[8] = (sn << 4) | (tid << 16)
        words[10:12] = [pn & 0xffffffff, pn >> 32]
        words[14] = stamp
        words[21:25] = [0x80000, 0x45, 0x1234, 0x1140]
        words[27] = int.from_bytes(struct.pack('!HH', 47660, 48660), 'little')
        words[28] = 0xbeef0000
        for index, value in (changes or {}).items():
            words[index] = value
        if slot < 3000:
            machine.mem_write(0x54000000 + slot * 2048, struct.pack('<29I', *words))
        for reg, value in zip(ARGS, self.args):
            machine.reg_write(reg, value)
        machine.reg_write(UC_RISCV_REG_SP, STACK)
        machine.reg_write(UC_RISCV_REG_RA, RETURN)
        machine.emu_start(BASE + TRAMPOLINE_OFFSET, RETURN, count=600)
        self.assertEqual(machine.reg_read(UC_RISCV_REG_SP), STACK)
        expected = ['lock'] * (1 + busy) + ([] if drop else ['enqueue']) + ['unlock']
        if slot >= 3000 or not 0 < length <= 2047:
            expected = []
            status = 0 if slot >= 3000 else -1
        self.assertEqual(self.events, expected)
        self.assertEqual(machine.reg_read(UC_RISCV_REG_A0), 0xffffffff if drop else status & 0xffffffff)

    def test_image(self):
        self.assertEqual(len(self.image), END)
        self.assertEqual(self.image[COUNTERS:], bytes(END - COUNTERS))
        self.assertEqual(self.locked[:TRAMPOLINE_OFFSET], self.image[:TRAMPOLINE_OFFSET])
        for source, code in [(self.image, self.code), (self.locked, b''),
                             (self.locked, bytes(COUNTERS - ENTRY + 1))]:
            with self.assertRaises(ValueError):
                candidate(source, code)

    def test_lab_scope(self):
        self.machine.mem_write(STATS, struct.pack('<II', 0, 6))
        self.packet(1)
        self.machine.mem_write(STATS, struct.pack('<I', 1))
        self.packet(2)
        self.packet(3)
        self.machine.mem_write(STATS, struct.pack('<I', 2))
        self.packet(4, changes={27: 0})
        self.packet(5, drop=True)
        self.packet(6, status=-1, sn=100)
        self.packet(7, sn=100)
        self.packet(8, sn=100)
        self.assertEqual(struct.unpack('<7I', self.machine.mem_read(STATS, 28)), (2, 0, 6, 5, 2, 1, 1))

    def test_guards(self):
        for slot in (0, 2999, 3000, 65535):
            for length in (0, 1, 41, 1975, 2047, 2048):
                self.packet(10, slot=slot, length=length)
        self.packet(11, ring=1)
        self.packet(12, offset=66)
        self.packet(13, busy=True)
        self.packet(14, drop=True, slot=2999)
        self.packet(15, drop=True, pool=0x54000000)

    def test_partial_enqueue(self):
        for stamp in (10, 20, 30):
            for index, fmt in enumerate((3, 2, 2, 1)):
                self.packet(stamp, fmt, status=-1 if stamp == 10 and index == 1 else 0,
                            drop=stamp == 30 or (stamp == 20 and index != 1))
        self.packet(40, 2)
        self.packet(40, 1)

    def test_clock_and_identity(self):
        self.packet(0xfffffff0, retry=False)
        self.packet(2, drop=True)
        self.packet(2)
        self.packet(100002)
        self.packet(100001)
        self.packet(100003, retry=False)
        self.packet(100004, station=67)
        self.packet(100005, tid=5)
        self.packet(100006, sn=972)
        self.packet(100007, pn=0x20203040506)
        self.packet(100008, pn=0x20203040507)
        self.packet(100009, pn=0x20203040507, drop=True)

    def test_bypass(self):
        for index, value in [(0, 367), (1, 0x80045803), (2, 0x80006000), (3, 0x20000),
                             (6, 0xcd88), (8, 1), (21, 0xdd860000), (22, 0x46),
                             (23, 0x00201234), (24, 0x640), (28, 0)]:
            with self.subTest(index=index):
                self.packet(1, retry=False)
                self.packet(2, changes={index: value})
        self.packet(3, pn=0)
        self.packet(4, station=0)
        self.packet(5, changes={23: 0x1235})
        self.packet(6, changes={28: 0xabcd0000})

    def test_mixed_aggregate(self):
        for stamp in (2602237658, 2602239096):
            self.packet(stamp, 3, changes={24: 0x640})
            for fmt in (2, 2, 1):
                self.packet(stamp, fmt, drop=stamp == 2602239096)
        for stamp in (100, 200):
            self.packet(stamp, 3, drop=stamp == 200)
            for index in range(7):
                self.packet(stamp, 2, drop=stamp == 200 and index < 5)
            self.packet(stamp, 1)


if __name__ == '__main__':
    unittest.main()
