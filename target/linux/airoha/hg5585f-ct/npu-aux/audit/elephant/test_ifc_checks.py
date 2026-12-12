import copy
import unittest

from test_ifc_auto import high, low, pressure, validate_lease
from test_ifc_policy import LAN, NAT, WAN, bindings, match


class IfcChecks(unittest.TestCase):
    def setUp(self):
        self.lines = [
            f'abc BND orig={LAN}:47839->{WAN}:47731 new={NAT}:60001->{WAN}:47731 data=007f0300 bind_gen=3',
            f'def BND orig={WAN}:47731->{NAT}:60001 new={WAN}:47731->{LAN}:47839 data=007f0300 bind_gen=7',
        ]
        self.before = dict(rows=bindings(self.lines, 47839, 60001, 47731))

    def test_nat(self):
        for lines in (self.lines * 2, [self.lines[0].replace('60001', '47839')],
                      [self.lines[1].replace('60001', '47839')], [self.lines[1].replace('gen=7', 'gen=0')]):
            with self.assertRaises(RuntimeError):
                bindings(lines, 47839, 60001, 47731)

    def test_policy(self):
        flow = dict(self.before, replies=50, matches=[[70, 2068, 1]])
        self.assertTrue(match(flow, 69, 2068, 1, 3))
        for args in [(70, 2068, 1, 3), (69, 2050, 1, 3), (69, 2068, 10, 3), (69, 2068, 1, 7)]:
            self.assertFalse(match(flow, *args))
        flow['rows']['down']['meter'] = 64
        self.assertFalse(match(flow, 69, 2068, 1, 3))

    def test_migration(self):
        for direction, meter, reverse in [('up', 66, 'down'), ('down', 64, 'up')]:
            selected = dict(copy.deepcopy(self.before), active=1, migrated=1, epoch=3)
            selected['rows'][direction].update(slot='111', gen=8, qid=1, meter=meter)
            self.assertEqual(validate_lease(selected, self.before, selected, direction), (1, meter))
            for side, change in [(direction, dict(gen=9)), (reverse, dict(gen=8)),
                                 (direction, dict(meter=meter ^ 2)), (reverse, dict(qid=1)),
                                 (direction, dict(dpi=True)), (reverse, dict(dpi=True))]:
                row = copy.deepcopy(selected)
                row['rows'][side].update(change)
                with self.assertRaises(RuntimeError):
                    validate_lease(row, self.before, selected, direction)

    def test_tcp_channel_only(self):
        for direction in ('up', 'down'):
            row = dict(copy.deepcopy(self.before), active=1, migrated=1, epoch=3)
            row['rows']['up']['channel'] = 2
            target = row['rows'][direction]
            target.update(slot='111', gen=8, qid=1)
            self.assertEqual(validate_lease(row, self.before, row, direction, channel_only=True), (1, 127))
            with self.assertRaises(RuntimeError):
                validate_lease(row, self.before, row, direction)
            for change in (dict(channel=1), dict(channel=2 if direction == 'up' else 0,
                                                meter=66 if direction == 'up' else 64)):
                target.update(change)
                with self.assertRaises(RuntimeError):
                    validate_lease(row, self.before, row, direction, channel_only=True)

    def test_rate_and_pressure_are_independent(self):
        row = dict(decision=2, kbps=10000, ul_kbps=20001, dl_kbps=20000,
                   wan_tx_kbps=15000, wan_rx_kbps=15000)
        self.assertTrue(high(row))
        self.assertFalse(pressure(row, 'up'))
        self.assertTrue(pressure(row, 'down'))
        self.assertTrue(low(dict(decision=1, kbps=5000)))
        self.assertFalse(low(dict(decision=1, kbps=0)))


class TcpCounterChecks(unittest.TestCase):
    def test_tcp_delta(self):
        from test_ifc_tcp import delta
        before = dict(epoch=2, samples=1, bhi=7, blo=0xffffff00, phi=4, plo=0xffffffff)
        after = dict(epoch=2, samples=4, bhi=8, blo=0x100, phi=5, plo=1)
        self.assertEqual(delta(before, after, 332), dict(payload=332, octets=512, packets=2, overhead=90))
        for change in (dict(epoch=3), dict(samples=1), dict(bhi=6), dict(phi=4)):
            with self.assertRaises(RuntimeError):
                delta(before, dict(after, **change), 332)
        with self.assertRaises(RuntimeError):
            delta(before, after, 513)


class TcpReplayChecks(unittest.TestCase):
    def test_tcp_retransmission(self):
        from test_ifc_tcp import check_delivery
        sent = dict(tx_bytes=6669600, retransmit_bytes=2400)
        received = dict(rx_bytes=6667200)
        check_delivery(sent, received, 6667200)
        check_delivery(sent, dict(rx_bytes=6667600), 6667200)
        with self.assertRaises(RuntimeError):
            check_delivery(sent, dict(rx_bytes=6669601), 6667200)
        for tx, rx, payload in [(dict(sent, retransmit_bytes=0), received, 6667200),
                                (sent, dict(rx_bytes=6666000), 6667200), (sent, received, 6669600)]:
            with self.assertRaises(RuntimeError):
                check_delivery(tx, rx, payload)

    def test_tcp_padding_and_segmentation(self):
        from test_ifc_tcp import check_window
        for packets, octets, data, payload in [(80, 6720, 0, 0), (168, 61632, 80, 48000),
                                               (240, 67200, 160, 48000)]:
            window = dict(packets=packets, octets=octets, payload=payload)
            check_window(window, data, False)
            with self.assertRaises(RuntimeError):
                check_window(window, data, True)
            with self.assertRaises(RuntimeError):
                check_window(window, data + 1, False)

    def test_endpoint_drift(self):
        from replay_tcp import intervals
        rows = [dict(delivered=1200, sender=dict(tx_packets=1, tx_bytes=1200, retransmit_packets=0),
                     receiver=dict(rx_packets=1, rx_bytes=1200, out_of_order_bytes=0)),
                dict(passed=True, restored=True, windows=[dict(octets=7200, payload=0, packets=80),
                                                         dict(octets=1290, payload=1200, packets=1)])]
        self.assertEqual(intervals(rows), '90\n')
        for section, key in [('sender', 'tx_packets'), ('receiver', 'rx_bytes'),
                             ('sender', 'retransmit_packets'), ('receiver', 'out_of_order_bytes')]:
            bad = copy.deepcopy(rows)
            bad[0][section][key] += 1
            with self.assertRaises(RuntimeError):
                intervals(bad)
        bare = [dict(options=[0, 0])] + copy.deepcopy(rows)
        bare[-1]['windows'][0]['octets'] = 6720
        bare[-1]['windows'][1]['octets'] = 1278
        self.assertEqual(intervals(bare), '78\n')
        for options in [[0, 1], [1, 1], [0]]:
            bare[0]['options'] = options
            with self.assertRaises(RuntimeError):
                intervals(bare)
        rows[-1]['windows'][1]['octets'] += 1200
        with self.assertRaises(RuntimeError):
            intervals(rows)


class TcpThresholdChecks(unittest.TestCase):
    def test_thresholds_and_duplicate_poll(self):
        from test_ifc_tcp import ThresholdProbe
        probe = ThresholdProbe()
        phase = 'baseline'
        for i, (rate, bulk, loaded) in enumerate([
                (2500, False, False), (9999, False, True), (9999, False, True), (9999, False, True),
                (10000, False, True), (10000, False, True), (10000, True, True),
                (5001, True, False), (5001, True, False), (5000, True, False), (5000, False, False)]):
            qid = 1 if bulk and loaded else 3
            row = dict(seq=i * 2 + 2, kbps=rate, decision=2 if bulk else 1, qid=qid)
            phase = probe.step(phase, row, (qid, 127), loaded)
            self.assertEqual(phase, probe.step(phase, row, (qid, 127), loaded))
        self.assertEqual(phase, 'done')

    def test_premature_detection(self):
        from test_ifc_tcp import ThresholdProbe
        with self.assertRaises(RuntimeError):
            ThresholdProbe().step('below', dict(seq=2, kbps=9900, decision=2), (3, 127), True)


class LoadChecks(unittest.TestCase):
    def test_sample_windows(self):
        from test_sqm_load import latency
        samples = [(i, i + i / 1000) for i in range(101)]
        self.assertEqual(latency(samples, 0, 100), dict(count=100, p50=49, p95=94, p99=98, p100=99))
        with self.assertRaises(RuntimeError):
            latency(samples, 0, 49)
        self.assertEqual(latency(samples, 0, 49, diagnostic=True)['count'], 49)
        self.assertEqual(latency(samples, 101, 102, diagnostic=True), dict(count=0))

    def test_recovery_stops_at_idle(self):
        import json
        from unittest.mock import Mock, patch
        from test_sqm_load import recovery
        def frame(active, flows):
            return ['', json.dumps(dict(sqm=dict(mode_name='idle', game_active=active,
                                                game_flows=flows, game_last_ms=1)))]
        observer = Mock()
        observer.read.side_effect = [frame(True, 0), frame(False, 1), frame(False, 0)]
        with patch('test_sqm_load.time.monotonic', side_effect=[10, 11, 12, 12.5, 13, 13.25]), \
                patch('test_sqm_load.time.sleep'), patch('builtins.print'):
            self.assertEqual(recovery(observer, 10, 3000), 3.25)
        with patch('test_sqm_load.time.monotonic', return_value=17), self.assertRaises(RuntimeError):
            recovery(observer, 10, 3000)

    def test_classified_wed(self):
        from test_sqm_load import policy
        flow = dict(replies=60, matches=[[99, 2068, 1]], rows={
            'up': dict(qid=3, meter=127, channel=2, pse=1),
            'down': dict(qid=0, meter=70, channel=9, pse=3)})
        base = dict(cursor=98, active_gen=2, oaf_gen=1)
        state = dict(base, game_flows=0, game_active=False, flows=[flow])
        self.assertTrue(policy(state, base, False, True))
        for change in (dict(meter=68), dict(qid=3), dict(pse=9)):
            copy_state = copy.deepcopy(state)
            copy_state['flows'][0]['rows']['down'].update(change)
            self.assertFalse(policy(copy_state, base, False, True))
        flow.update(matches=[[99, 2050, 10]])
        state.update(game_flows=2, game_active=True)
        flow['rows']['up']['qid'] = 7
        self.assertFalse(policy(state, base, True, True))
        flow['rows']['down']['meter'] = 127
        self.assertTrue(policy(state, base, True, True))

    def test_observer_framing(self):
        from unittest.mock import Mock, patch
        from test_ifc_tcp import Observer
        observer = Observer.__new__(Observer)
        observer.proc = Mock()
        with patch('test_ifc_tcp.select.select', return_value=([1], [], [])), \
                patch('test_ifc_tcp.os.read', side_effect=[b'info\n{}\nEN', b'D\n', b'info\n', b'']):
            self.assertEqual(observer.read(), ['info', '{}'])
            with self.assertRaisesRegex(RuntimeError, 'incomplete CT snapshot'):
                observer.read()
        with patch('test_ifc_tcp.select.select', return_value=([], [], [])):
            with self.assertRaisesRegex(RuntimeError, 'CT poll timeout'):
                observer.read()


class TcpOverloadChecks(unittest.TestCase):
    def test_same_window(self):
        from test_ifc_tcp import burst_rates
        start = (0, 1200, 600)
        r = burst_rates(start, (2.8, 8401200, 6300600))
        self.assertEqual(r['goodput_kbps'], 18000)
        self.assertAlmostEqual(r['offered_kbps'], 24000)
        for duration in (0, 2.7, 2.9):
            with self.assertRaises(RuntimeError):
                burst_rates(start, (duration, 8401200, 6300600))

    def test_counter_selection(self):
        from contextlib import ExitStack
        from unittest.mock import patch, call
        from test_ifc_tcp import select_counters
        read = 'airoha-npu-audit sqm-status --json'
        ch2 = '{"sqm":{"queue_armed":[true], "queue_chan":[2]}}'
        ch0 = ch2.replace('[2]', '[0]')
        with patch('test_ifc_tcp.remote', side_effect=[ch2, '', ch0, '', ch2]) as remote:
            with self.assertRaisesRegex(RuntimeError, 'test failure'), ExitStack() as stack:
                select_counters(stack, 0)
                raise RuntimeError('test failure')
            self.assertEqual(remote.call_args_list, [call(read), call('echo counters 0 0 >sqm_qos'),
                                                    call(read), call('echo counters 0 2 >sqm_qos'), call(read)])
        with patch('test_ifc_tcp.remote', return_value=ch2) as remote, ExitStack() as stack:
            select_counters(stack, 2)
        remote.assert_called_once_with(read)

    def test_counter_wrap_and_channel_mismatch(self):
        from test_ifc_tcp import queue_delta
        first = dict(queue_armed=[True], queue_chan=[0], wred=[True],
                     queue_tx=[[0, 0xfffffffe]], queue_drop=[[0, 0xffffffff]])
        last = dict(first, queue_tx=[[20, 2]], queue_drop=[[1, 0]])
        self.assertEqual(queue_delta(first, last, 1), (4, 1))
        for change in [dict(queue_armed=[False]), dict(queue_chan=[2]), dict(wred=[False])]:
            with self.assertRaises(RuntimeError):
                queue_delta(first, dict(last, **change), 1)


class ClientAddressChecks(unittest.TestCase):
    def test_wireless_dhcp(self):
        from unittest.mock import patch
        from test_sqm_load import LAN, client_address
        with patch('test_sqm_load.subprocess.check_output', return_value='10.10.10.20\n') as read:
            self.assertEqual(client_address('en6'), LAN)
            read.assert_not_called()
            self.assertEqual(client_address('en0'), '10.10.10.20')
            read.assert_called_once_with(['ipconfig', 'getifaddr', 'en0'], text=True, timeout=3)
            for addr in (LAN, '10.10.20.20', '10.10.10.0', '10.10.10.1', '10.10.10.255'):
                read.return_value = addr
                with self.assertRaises(RuntimeError):
                    client_address('en0')


class TcpStateChecks(unittest.TestCase):
    def test_counter_and_window_offsets(self):
        import struct
        from unittest.mock import Mock, patch
        from test_ifc_tcp import tcp_state
        def info(base):
            raw = bytearray(112)
            struct.pack_into('=11I', raw, 8, *range(base, base+11))
            struct.pack_into('=7Q', raw, 56, *range(base+11, base+18))
            return raw
        with patch('test_ifc_tcp.connection_info', side_effect=[info(1), info(101)]):
            state = tcp_state(Mock(), Mock())
        self.assertEqual([state[k] for k in ('flags', 'rto', 'cwnd', 'pending', 'peer_rx_window')],
                         [1, 2, 5, 7, 108])
        self.assertEqual(state['tx']['retransmit_packets'], 18)
        self.assertEqual(state['rx']['out_of_order_bytes'], 117)

    def test_drain_deadline(self):
        from unittest.mock import patch
        from test_ifc_tcp import wait_drain
        with patch('test_ifc_tcp.tcp_state', return_value={}), patch('builtins.print'), \
                patch('test_ifc_tcp.time.monotonic', side_effect=[10, 10, 12.9, 13]), \
                patch('test_ifc_tcp.select.select', return_value=([], [], [])) as poll:
            with self.assertRaisesRegex(RuntimeError, 'TCP drain timeout'):
                wait_drain(None, None, 1200, 0)
            self.assertAlmostEqual(poll.call_args.args[-1], .1)


class DualLeaseChecks(unittest.TestCase):
    def test_fresh_ports(self):
        from test_ifc_dual import fresh_ports
        rows = [f'src={LAN} dst={WAN} sport={port} dport=47734' for port in range(47863, 47899)]
        self.assertEqual(fresh_ports('\n'.join(rows[::2])), [(47864, 47734), (47866, 47735)])
        with self.assertRaises(RuntimeError):
            fresh_ports('\n'.join(rows))

    def test_meter_order_and_slot_identity(self):
        from test_ifc_dual import read_pairs
        row = dict(side='down', slot=11, slot2=12, seq=2, seq2=6, ack=2, ack2=6,
                   kbps=12400, kbps2=900, decision=2, decision2=1, qid=1, qid2=3,
                   migrated=1, migrated2=1)
        a = dict(up=dict(slot='a'), down=dict(slot='c'))
        b = dict(up=dict(slot='d'), down=dict(slot='b'))
        self.assertEqual([x['kbps'] for x in read_pairs(row, [a, b])], [900, 12400])
        for bad in (dict(up=b['up']), dict(b, up=a['down']), dict(b, down=dict(slot='e'))):
            with self.assertRaises(RuntimeError):
                read_pairs(row, [a, bad])
