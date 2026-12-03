import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    'native_meter_runner', Path(__file__).with_name('npu_native_meter_run.py'))
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


class Board:
    def __init__(self):
        self.commands = []
        self.saved = False
        self.flows = 0
        self.bank = 0
        self.boot = 'original-boot'
        self.fail_rate = False
        self.change_boot = False
        self.extra = ''
        self.entries = ('00001 BND IPv4 5T orig=192.168.5.100:40001->'
                        '192.168.6.231:5201 new=unchanged data=007f1800\n')

    def call(self, arguments, **kwargs):
        command = arguments[1]
        if command.startswith('echo '):
            request = command.split('"')[1]
            self.commands.append(request)
            if request.startswith('rate '):
                self.saved = True
                if self.change_boot:
                    self.boot = 'another-boot'
                if self.fail_rate:
                    raise subprocess.CalledProcessError(1, arguments)
            elif request.startswith('flow '):
                self.flows += 1
            elif request == 'restore':
                self.saved = False
                self.flows = 0
            elif request.startswith('bank '):
                self.bank = int(request.split()[1])
            return ''
        if command == 'cat /proc/sys/kernel/random/boot_id':
            return self.boot + '\n'
        return (f'{self.boot}\nid=126 saved={int(self.saved)} flows={self.flows} '
                f'bank={self.bank} config=8008007d\n' +
                ''.join(f'parameter{index}={int(self.saved):016x}\n'
                        for index in range(4)) + self.entries + self.extra)


class NativeMeterRunnerTest(unittest.TestCase):
    def run_case(self, board, directory, *extra):
        arguments = ['runner', '--ssh', '/unused-ssh', '--source', '192.168.5.100',
                     '--destination', '192.168.6.231', '--destination-port', '5201',
                     '--seconds', '5', *extra, str(directory / 'result')]
        with patch.object(sys, 'argv', arguments), \
                patch.object(RUNNER.subprocess, 'check_output', side_effect=board.call), \
                patch.object(RUNNER.time, 'sleep'), \
                contextlib.redirect_stdout(io.StringIO()):
            RUNNER.main()

    def test_two_connections_share_one_meter_and_restore(self):
        board = Board()
        board.entries += board.entries.replace('00001', '00002').replace('40001', '40002')
        with tempfile.TemporaryDirectory() as directory:
            self.run_case(board, Path(directory), '--flows', '2')
            self.assertTrue((Path(directory) / 'result/result.json').exists())
        self.assertEqual(board.commands, [
            'rate 100000 131072',
            'flow 00001 192.168.5.100 192.168.6.231 40001 5201',
            'flow 00002 192.168.5.100 192.168.6.231 40002 5201',
            'rate 200000 131072', 'restore'])
        self.assertFalse(board.saved)

    def test_partially_failed_rate_write_restores(self):
        board = Board()
        board.fail_rate = True
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(subprocess.CalledProcessError):
                self.run_case(board, Path(directory))
        self.assertEqual(board.commands, ['rate 100000 131072', 'restore'])
        self.assertFalse(board.saved)

    def test_reboot_does_not_write_into_another_boot(self):
        board = Board()
        board.fail_rate = True
        board.change_boot = True
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(subprocess.CalledProcessError):
                self.run_case(board, Path(directory))
        self.assertEqual(board.commands, ['rate 100000 131072'])

    def test_existing_ipv6_meter_reference_is_rejected(self):
        board = Board()
        board.extra = '00002 BND IPv6 5T orig=unrelated data=007e4800\n'
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, 'already referenced'):
                self.run_case(board, Path(directory))
        self.assertEqual(board.commands, [])

    def test_wrong_number_of_flows_is_rejected(self):
        board = Board()
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, 'found 1'):
                self.run_case(board, Path(directory), '--flows', '2')
        self.assertEqual(board.commands, [])

    def test_selects_requested_bank_before_saving_parameters(self):
        board = Board()
        with tempfile.TemporaryDirectory() as directory:
            self.run_case(board, Path(directory), '--bank', '1')
        self.assertEqual(board.commands[0], 'bank 1')
        self.assertEqual(board.bank, 1)
        self.assertFalse(board.saved)

    def test_default_bank_resets_previous_selection(self):
        board = Board()
        board.bank = 1
        with tempfile.TemporaryDirectory() as directory:
            self.run_case(board, Path(directory))
        self.assertEqual(board.commands[0], 'bank 0')
        self.assertEqual(board.bank, 0)


if __name__ == '__main__':
    unittest.main()
