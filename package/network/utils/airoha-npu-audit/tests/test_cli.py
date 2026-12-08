#!/usr/bin/env python3
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


def main():
    package = Path(__file__).resolve().parents[1]
    abi = Path(os.environ['AUDIT_ABI_DIR']) if 'AUDIT_ABI_DIR' in os.environ else (
        package.parents[3] / 'target/linux/airoha/hg5585f-ct/npu-aux/audit')
    with tempfile.TemporaryDirectory(prefix='audit-cli-') as directory:
        root = Path(directory)
        aux = root / 'airoha_npu_aux'
        aux.mkdir()
        (root / 'ppe').mkdir()
        binary = root / 'cli'
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Os', '-Wall', '-Wextra', '-Werror',
                        f'-DDEBUGFS_ROOT="{root}"', f'-DAUDIT_LOCK="{root}/lock"',
                        f'-I{abi}', str(package / 'src/airoha-npu-audit.c'), '-o', str(binary)], check=True)

        def run(*args, success=True):
            result = subprocess.run([str(binary), *args], capture_output=True, text=True)
            assert (result.returncode == 0) == success, (args, result)
            return result.stdout

        assert json.loads(run('status', '--json')) == {'available': False, 'running': False}
        memory = bytearray(0x58340)
        struct.pack_into('<16I', memory, 0, 0x4e505541, 2, 0, 8, 20, 30, 128, 5000,
                         2, 2, 10, 20, 30, 40, 0, 0)
        struct.pack_into('<16I', memory, 0x100, 2, 0, 512, 0, 1, 0, 128, 0, 1, 64, 0, 1, 0, 128, 0, 0)
        struct.pack_into('<12I', memory, 0x200, 0xc0a80578, 22, 22, 22, 1, 10, 0, 1, 0, 0, 0, 0)
        struct.pack_into('<10I6I', memory, 0x1000, 1, 10, 1, 17, 0xc0a80578, 22, 20, 0xc0a806e7, 8443, 22, *([0] * 6))
        special = b'quote" slash\\ control\x01\n\t\x7f\xff'
        event = [1, 10, 0, 123, 27, 4, 17, 6, 1200, 4, 1, 1,
                 0xc0a80578, 0, 0, 0, 0xc0a806e7, 0, 0, 0, 45000, 8443, 0, len(special), special]
        struct.pack_into('<IIHHBBBBHBBI4I4IHHHH96s', memory, 0x4000, *event)
        event[0], event[9], event[12:16], event[16:20] = 2, 6, [0x20010db8, 0, 0, 1], [0x20010db8, 0, 0, 2]
        struct.pack_into('<IIHHBBBBHBBI4I4IHHHH96s', memory, 0x40a0, *event)
        struct.pack_into('<16I', memory, 0x4f000, 2, 10, 20, 0, 0, 0, 2, 1, 10, 0, *([0] * 6))
        struct.pack_into('<8I80s', memory, 0x54000, 1, 10, 0, 3, 0xc0a80578, 1, 0xc0a806e7, 8443, special)
        memory[0x58000] = 70
        struct.pack_into('<H', memory, 0x58040, 1)
        (aux / 'shm').write_bytes(memory)
        (root / 'ppe/audit_dpi_mode').write_text('1\n')
        (aux / 'status').write_text(''.join(
            f'core={core} enabled=1 state=0x00000002 cmd=0x00000000 '
            'fault_mcause=0x00000000 fault_mepc=0x00000000 fault_mtval=0x00000000\n'
            for core in (4, 5, 6)))
        data = json.loads(run('snapshot', '--json'))
        assert data['running'] and data['available']
        assert data['events'][0]['seq'] == 2 and data['events'][1]['seq'] == 1
        assert data['events'][0]['src_ip'] == '2001:db8::1'
        assert data['events'][1]['src_ip'] == '192.168.5.120'
        assert data['events'][0]['host'] == special.decode('latin1')
        assert data['events'][0]['dpi_cleared'] is True
        assert data['events'][0]['sni_decrypted'] is True
        assert data['rule_hits'][0]['host'] == special.decode('latin1')
        assert data['clients'][0]['risk_score'] == 70
        assert data['clients'][0]['port_scan_hits'] == 1
        assert data['alerts'][0]['type'] == 'PORT_SCAN'
        assert len(json.loads(run('snapshot', '--limit', '1'))['events']) == 1
        assert not json.loads(run('snapshot', '--limit', '0'))['events']
        assert 'aux' in json.loads(run('status', '--json'))
        assert 'RUNNING' in run('status')
        rules = root / 'rules'
        rules.write_text('# watchlist\nsuffix high *.AuDiT.Test\nexact 1 login.audit.test\n'
                         'ip med 192.168.6.231/24\nport 3 8443\nip low 0.0.0.0/0\n')
        run('rules-load', str(rules))
        updated = (aux / 'shm').read_bytes()
        assert struct.unpack_from('<II', updated, 0x4f010) == (2, 5)
        assert struct.unpack_from('<8I88s', updated, 0x50000)[:4] == (1, 1, 3, 0)
        assert updated[0x50020:0x5002a] == b'audit.test'
        assert struct.unpack_from('<II', updated, 0x50000 + 240 + 16) == (0xc0a80600, 0xffffff00)
        assert struct.unpack_from('<I', updated, 0x50000 + 360 + 12)[0] == 8443
        assert struct.unpack_from('<II', updated, 0x50000 + 480 + 16) == (0, 0)
        assert updated[0x50258:0x51e00] == bytes(0x51e00 - 0x50258)
        for invalid in ('port high 0', 'ip low 1.2.3.4/33', 'suffix high .', 'exact med ' + 'a' * 88,
                        'port 4 443', 'suffix high a extra', '\n'.join(['port low 80'] * 65)):
            rules.write_text(invalid)
            run('rules-load', str(rules), success=False)
            assert (aux / 'shm').read_bytes() == updated
        with (aux / 'shm').open('r+b') as file:
            file.seek(0x4f010)
            file.write(struct.pack('<I', 3))
        rules.write_text('')
        run('rules-load', str(rules))
        cleared = (aux / 'shm').read_bytes()
        assert struct.unpack_from('<II', cleared, 0x4f010) == (4, 0)
        assert cleared[0x50000:0x51e00] == bytes(7680)
        for args in [('snapshot', '--limit', '513'), ('start', '--dpi-mode', '3'),
                     ('start', '--port-scan', '256'), ('stop', '--json')]:
            run(*args, success=False)
        print('PASS: absent interface, JSON escaping/IPv6/rings/risk, rule encoding/generations/validation, options')


if __name__ == '__main__':
    main()
