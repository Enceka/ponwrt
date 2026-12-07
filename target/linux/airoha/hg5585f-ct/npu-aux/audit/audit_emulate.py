#!/usr/bin/env python3
"""Offline Unicorn RV32IMC verification for npu_audit.bin (Core 4 + Core 5)."""

import argparse
import struct
from pathlib import Path

from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.riscv_const import UC_RISCV_REG_A0, UC_RISCV_REG_A1, UC_RISCV_REG_A2, UC_RISCV_REG_PC, UC_RISCV_REG_RA, UC_RISCV_REG_SP

from npu_audit_cli import decode_shm, NPU_AUDIT_MAGIC


def build_tls_packet(sni=b'tls.example.com'):
    sni_body = struct.pack('>HBH', len(sni) + 3, 0, len(sni)) + sni
    exts = struct.pack('>HH', 0, len(sni_body)) + sni_body
    hs_body = b'\x03\x03' + (b'\xaa' * 32) + b'\x00' + b'\x00\x02\x13\x01' + b'\x01\x00' + struct.pack('>H', len(exts)) + exts
    hs = b'\x01' + len(hs_body).to_bytes(3, 'big') + hs_body
    tls = b'\x16\x03\x01' + struct.pack('>H', len(hs)) + hs
    tcp = struct.pack('>HHIIBBHHH', 54321, 443, 1, 0, 0x50, 0x18, 65535, 0, 0) + tls
    ip = struct.pack('>BBHHHBBHII', 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, 0xC0A80578, 0x01010101)
    return b'\x00' * 12 + b'\x08\x00' + ip + tcp


def emulate_core5(binary_path):
    mu = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    for base, size in [
        (0x84400000, 0x40000),
        (0x44400000, 0x320000),
        (0x1FB50000, 0x10000),
        (0x5A300000, 0x280000),
    ]:
        mu.mem_map(base, size)

    blob = Path(binary_path).read_bytes()
    mu.mem_write(0x84420000, blob)
    mu.mem_write(0x44420000, blob)

    def wr32(addr, val):
        mu.mem_write(addr, struct.pack('<I', val))

    def rd32(addr):
        return struct.unpack('<I', mu.mem_read(addr, 4))[0]

    # Setup QDMA0 RX16 (256 desc at 0x84620000, buf at 0x84628000)
    wr32(0x1FB54E00, 0x84620000)
    wr32(0x1FB54E04, (32 << 16) | 256)
    wr32(0x1FB54E08, 255)
    wr32(0x1FB54E0C, 1)
    # Setup PPE1 TB_BASE (foe_dma = 0x9A300000, TB_BASE = 0x9A440000)
    wr32(0x1FB50E20, 0x9A440000)

    # Inject a bound FOE SRAM slot 0x100 with AIROHA_FOE_DPI set
    foe_sram = [0] * 20
    foe_sram[0] = (2 << 28) | 0x100
    foe_sram[1] = 0xC0A80578
    foe_sram[2] = 0x01010101
    foe_sram[3] = (54321 << 16) | 443
    foe_sram[10] = 0x80

    # Inject completed TLS ClientHello packet at desc[0]
    pkt = build_tls_packet(b'audit.test.local')
    mu.mem_write(0x44628000, pkt)
    desc0 = struct.pack('<8I', 0, 0x80000000 | len(pkt), 0x84628000, 1, 0, (24 << 21) | (0x1B << 16) | 0x100, 0, 0)
    mu.mem_write(0x44620000, desc0)

    def on_write(_uc, _access, addr, _size, val, _data):
        if addr == 0x1FB50F1C:
            if (val & 3) == 1:
                for i, w in enumerate(foe_sram):
                    wr32(0x1FB50F20 + i * 4, w)
                wr32(0x1FB50F1C, val | 0x80000000)
            elif (val & 3) == 3:
                for i in range(20):
                    foe_sram[i] = rd32(0x1FB50F20 + i * 4)
                wr32(0x1FB50F1C, val | 0x80000000)

    steps = [0]
    def on_code(_uc, _addr, _size, _data):
        steps[0] += 1
        if steps[0] == 20000:
            wr32(0x44401040 + 20, 2)  # CMD_STOP

    mu.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=0x1FB50F1C, end=0x1FB50F20)
    mu.hook_add(UC_HOOK_CODE, on_code)

    ret_pc = 0x84400000
    mu.reg_write(UC_RISCV_REG_SP, 0x84414000)
    mu.reg_write(UC_RISCV_REG_RA, ret_pc)
    mu.reg_write(UC_RISCV_REG_A0, 5)
    mu.reg_write(UC_RISCV_REG_A1, 1)
    mu.reg_write(UC_RISCV_REG_A2, 0x44401040)
    mu.emu_start(0x84420000, ret_pc, count=200000)

    shm = bytes(mu.mem_read(0x44520000, 0x18000))
    d = decode_shm(shm)
    assert d['hdr']['magic'] == NPU_AUDIT_MAGIC
    assert d['stats']['rx16_crsn_dpi'] == 1
    assert d['stats']['l7_tls'] == 1
    assert d['stats']['dpi_clears_sram'] == 1
    assert (foe_sram[10] & 0x80) == 0
    assert d['events'][0]['host'] == 'audit.test.local'
    assert rd32(0x1FB54E08) == 0  # RX_CPU_IDX advanced 255 -> 0
    print('Unicorn Core 5 PASS:', d['events'][0])


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('binary', type=Path)
    emulate_core5(ap.parse_args().binary)
