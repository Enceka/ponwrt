import unittest
from unittest.mock import Mock, patch
from pathlib import Path
import subprocess
import tempfile

from npu_offload_run import main, stream_outages


class StreamOutagesTest(unittest.TestCase):
    def test_one_stream_stops_while_another_transfers(self):
        data = dict(start=dict(connected=[dict(socket=4, local_port=10000),
                                          dict(socket=6, local_port=10001)]), intervals=[])
        for duration, first, second, omitted in [
                (3, 0, 1, True), (1, 0, 1, False), (2, 0, 1, False),
                (.5, 1, 1, False), (1.5, 0, 1, False)]:
            data['intervals'].append(dict(sum=dict(omitted=omitted), streams=[
                dict(socket=4, bytes=first, seconds=duration),
                dict(socket=6, bytes=second, seconds=duration)]))
        self.assertEqual(stream_outages(data), [
            dict(local_port=10000, zero_data_seconds=4.5, longest_zero_data_seconds=3),
            dict(local_port=10001, zero_data_seconds=0, longest_zero_data_seconds=0)])

    def test_stream_omitted_flag_takes_precedence(self):
        data = dict(start=dict(connected=[dict(socket=4, local_port=10000)]),
                    intervals=[dict(sum=dict(omitted=False), streams=[
                        dict(socket=4, bytes=0, seconds=3, omitted=True)])])
        self.assertEqual(stream_outages(data), [
            dict(local_port=10000, zero_data_seconds=0, longest_zero_data_seconds=0)])

    def test_ssh_loss_stops_owned_iperf_and_marks_interrupted(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / 'run'
            process = Mock()
            process.poll.return_value = None
            failure = subprocess.CalledProcessError(255, ['ssh'])
            with patch('sys.argv', ['npu_offload_run.py', '--ssh', '/tmp/test-ssh',
                                   '192.0.2.1', str(output)]), \
                    patch('npu_offload_run.board', side_effect=['station', 'boot\ncpu 1 2', failure]), \
                    patch('npu_offload_run.subprocess.Popen', return_value=process), \
                    patch('npu_offload_run.time.monotonic', side_effect=[0, 6, 7]):
                with self.assertRaises(subprocess.CalledProcessError):
                    main()
            process.terminate.assert_called_once()
            process.wait.assert_called_once_with(timeout=5)
            self.assertIn('CalledProcessError', (output / 'interrupted.txt').read_text())
            self.assertFalse((output / 'result.json').exists())


if __name__ == '__main__':
    unittest.main()
