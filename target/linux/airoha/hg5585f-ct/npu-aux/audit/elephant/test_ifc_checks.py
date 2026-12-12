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
