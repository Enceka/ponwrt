import unittest
from unittest.mock import Mock, patch
from pathlib import Path
import subprocess
import tempfile

import json

from npu_offload_run import LiveStreams, main, stream_outages, stream_tcp_metrics


class StreamOutagesTest(unittest.TestCase):
    def test_live_stall_captures_once_until_data_resumes(self):
        monitor = LiveStreams(2)
        start = json.dumps(dict(event='start', data=dict(connected=[
            dict(socket=4, local_port=10000), dict(socket=6, local_port=10001)]))) + '\n'
        self.assertEqual(monitor.consume(start[:10]), [])
        self.assertEqual(monitor.consume(start[10:]), [])
        alerts = []
        for index, first_bytes in enumerate([0, 0, 0, 1, 0, 0]):
            interval = dict(sum=dict(omitted=False), streams=[
                dict(socket=4, bytes=first_bytes, seconds=1, end=index + 1),
                dict(socket=6, bytes=10, seconds=1, end=index + 1)])
            alerts.extend(monitor.consume(json.dumps(dict(event='interval', data=interval)) + '\n'))
        self.assertEqual([alert['interval_end'] for alert in alerts], [2, 6])
        self.assertEqual([alert['local_port'] for alert in alerts], [10000, 10000])
        self.assertEqual(len(monitor.data['intervals']), 6)
        self.assertIsNone(alerts[0]['last_data_interval'])
        self.assertEqual(alerts[1]['last_data_interval']['end'], 4)
        self.assertEqual(alerts[1]['stalled_interval']['bytes'], 0)

    def test_tcp_metrics_exclude_omit_and_preserve_missing_values(self):
        data = dict(start=dict(connected=[dict(socket=4, local_port=10000),
                                          dict(socket=6, local_port=10001)]), intervals=[])
        for duration, window, retransmits, omitted in [
                (3, 0, 100, True), (1, 10000, 5, False),
                (2, 0, 0, False), (.5, 12000, 2, False)]:
            data['intervals'].append(dict(sum=dict(omitted=omitted), streams=[
                dict(socket=4, seconds=duration, snd_cwnd=window, retransmits=retransmits),
                dict(socket=6, seconds=duration)]))
        self.assertEqual(stream_tcp_metrics(data), [
            dict(local_port=10000, retransmits=7, min_snd_cwnd=0, zero_snd_cwnd_seconds=2),
            dict(local_port=10001, retransmits=None, min_snd_cwnd=None,
                 zero_snd_cwnd_seconds=0)])

    def test_tcp_metrics_ignore_negative_unavailable_and_stream_omit(self):
        data = dict(start=dict(connected=[dict(socket=4, local_port=10000)]),
                    intervals=[dict(sum=dict(omitted=False), streams=[
                        dict(socket=4, seconds=1, snd_cwnd=-1, retransmits=-1),
                        dict(socket=4, seconds=3, snd_cwnd=0, retransmits=20, omitted=True)])])
        self.assertEqual(stream_tcp_metrics(data), [
            dict(local_port=10000, retransmits=None, min_snd_cwnd=None,
                 zero_snd_cwnd_seconds=0)])

    def test_live_omitted_intervals_do_not_trigger_and_errors_are_retained(self):
        monitor = LiveStreams(1)
        interval = dict(sum=dict(omitted=True), streams=[
            dict(socket=4, bytes=0, seconds=3, end=3)])
        self.assertEqual(monitor.consume(json.dumps(dict(event='interval', data=interval)) + '\n'), [])
        monitor.consume(json.dumps(dict(event='error', data='connection failed')) + '\n' +
                        json.dumps(dict(event='end', data={}))+ '\n')
        self.assertEqual(monitor.data['error'], 'connection failed')
        self.assertEqual(monitor.data['end'], {})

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
