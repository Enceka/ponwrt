"""Check flow selection against recorded IPv6/PPE text formats."""

import contextlib
import io
import shlex
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from npu_fin_recover import Tuple, conntrack_original, main, ppe_states, require_active


ORIGINAL = Tuple('fdad:5fa7:2bd4:0:18ae:2dde:cd6b:d112',
                 'fdad:5fa7:2bd4:0:8368:c0d:aac6:167a', 63008, 5201)
CONNTRACK = (
    'ipv6 10 tcp 6 src=fdad:5fa7:2bd4:0:18ae:2dde:cd6b:d112 '
    'dst=fdad:5fa7:2bd4:0:8368:c0d:aac6:167a sport=63008 dport=5201 '
    'packets=37 bytes=2713 src=fdad:5fa7:2bd4:0:8368:c0d:aac6:167a '
    'dst=fdad:5fa7:2bd4:0:18ae:2dde:cd6b:d112 sport=5201 dport=63008 '
    'packets=16 bytes=42593 [HW_OFFLOAD] mark=0 use=2 id=3499428563\n')
PPE = (
    '006c4 BND IPv6 5T orig=fdad:5fa7:2bd4:0000:18ae:2dde:cd6b:d112:63008'
    '->fdad:5fa7:2bd4:0000:8368:0c0d:aac6:167a:5201 eth=unknown->aa data=007f4800 ib1=2a0002db\n'
    '019d4 FIN IPv6 5T orig=fdad:5fa7:2bd4:0000:8368:0c0d:aac6:167a:5201'
    '->fdad:5fa7:2bd4:0000:18ae:2dde:cd6b:d112:63008 eth=unknown->bb data=007f4800 ib1=3a0002db\n')
FLOW = (
    'dir={direction} family=10 proto=6 src={source} dst={destination} '
    'sport={source_port} dport={destination_port} '
    'hw_mask=3 state=installed dying=0 closing=0 teardown=0\n')


class RecoverySelectionTest(unittest.TestCase):
    def test_reply_maps_to_original_tuple(self):
        self.assertEqual(conntrack_original(CONNTRACK, ORIGINAL.reverse()), ORIGINAL)
        self.assertEqual(conntrack_original(CONNTRACK, ORIGINAL), ORIGINAL)

    def test_ambiguous_or_missing_conntrack_is_rejected(self):
        for text in ('', CONNTRACK + CONNTRACK):
            with self.assertRaises(ValueError):
                conntrack_original(text, ORIGINAL)

    def test_nat_and_nonzero_zones_are_rejected(self):
        for text in (CONNTRACK.replace('sport=5201', 'sport=5202'),
                     CONNTRACK + ' zone=2', CONNTRACK + ' orig-zone=2'):
            with self.assertRaises(ValueError):
                conntrack_original(text.replace('\n', ''), ORIGINAL)

    def test_closing_tcp_connection_is_rejected(self):
        with self.assertRaises(ValueError):
            conntrack_original(CONNTRACK.replace('tcp 6 ', 'tcp 6 120 FIN_WAIT '), ORIGINAL)

    def test_ipv6_normalization_and_exact_ports(self):
        self.assertEqual(ppe_states(PPE, ORIGINAL), {'006c4': 'BND', '019d4': 'FIN'})
        other = Tuple(ORIGINAL.source, ORIGINAL.destination, 63009, 5201)
        self.assertEqual(ppe_states(PPE, other), {})
        with self.assertRaises(ValueError):
            ppe_states(PPE + PPE.splitlines()[0] + '\n', ORIGINAL)

    def test_non_tcp_and_three_tuple_entries_are_ignored(self):
        unrelated = ('001b0 UNB IPv4 3T orig=192.168.5.100->1.1.1.1 '
                     'ib1=120001da\n')
        udp = PPE.replace('2a0002db', '6a0002db').replace('3a0002db', '7a0002db')
        self.assertEqual(ppe_states(unrelated + udp, ORIGINAL), {})

    def test_both_active_software_directions_are_required(self):
        forward = FLOW.format(direction='original', **ORIGINAL.__dict__)
        reverse = FLOW.format(direction='reply', **ORIGINAL.reverse().__dict__)
        require_active(forward + reverse, ORIGINAL)
        for text in (forward, forward + reverse.replace('closing=0', 'closing=1'),
                     forward + reverse.replace('hw_mask=3', 'hw_mask=1')):
            with self.assertRaises(ValueError):
                require_active(text, ORIGINAL)

    def test_ipv4_arguments_are_restricted(self):
        flow = Tuple('192.168.5.100', '192.168.5.112', 12345, 5202)
        self.assertEqual(flow.arguments(), ['-f', 'ipv4', '-p', 'tcp', '-s',
                         '192.168.5.100', '-d', '192.168.5.112',
                         '--sport', '12345', '--dport', '5202'])
        with self.assertRaises(ValueError):
            Tuple('192.168.5.100', '192.168.5.112', 0, 5202)

    def test_cli_withdrawal_requires_flag_and_uses_original_direction(self):
        for withdraw in (False, True):
            with self.subTest(withdraw=withdraw), tempfile.TemporaryDirectory() as folder:
                calls = []
                expected = shlex.join(['conntrack', '-D'] + ORIGINAL.arguments())

                def fake_board(ssh, command):
                    calls.append(command)
                    if command == 'cat /tmp/sysinfo/board_name':
                        return 'fiberhome,hg5585f-ct\n'
                    if command == 'cat /proc/sys/kernel/random/boot_id':
                        return 'test-boot\n'
                    if command == 'devmem 0x1fb5016c':
                        return '0x00020000\n'
                    if command == 'cat /sys/kernel/debug/ppe/entries':
                        return PPE.replace('FIN', 'BND') if expected in calls else PPE
                    if command == 'cat /proc/net/nf_flowtable_hw':
                        return (FLOW.format(direction='original', **ORIGINAL.__dict__) +
                                FLOW.format(direction='reply', **ORIGINAL.reverse().__dict__))
                    if command.startswith('conntrack -L'):
                        return CONNTRACK
                    self.assertEqual(command, expected)
                    return CONNTRACK

                requested = ORIGINAL.reverse()
                output = Path(folder) / 'evidence'
                arguments = ['npu_fin_recover.py', '--ssh', '/test/ssh',
                             '--source-port', str(requested.source_port),
                             '--destination-port', str(requested.destination_port),
                             requested.source, requested.destination, str(output)]
                if withdraw:
                    arguments.append('--withdraw')
                with patch('sys.argv', arguments), patch('npu_fin_recover.board', fake_board), \
                        contextlib.redirect_stdout(io.StringIO()):
                    main()
                self.assertEqual(expected in calls, withdraw)
                self.assertEqual((output / 'result.json').exists(), withdraw)


if __name__ == '__main__':
    unittest.main()
