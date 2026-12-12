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

    def test_rate_and_pressure_are_independent(self):
        row = dict(decision=2, kbps=10000, ul_kbps=20001, dl_kbps=20000,
                   wan_tx_kbps=15000, wan_rx_kbps=15000)
        self.assertTrue(high(row))
        self.assertFalse(pressure(row, 'up'))
        self.assertTrue(pressure(row, 'down'))
        self.assertTrue(low(dict(decision=1, kbps=5000)))
        self.assertFalse(low(dict(decision=1, kbps=0)))
