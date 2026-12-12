import copy
import unittest

from observe_rebind import verify


class RebindTest(unittest.TestCase):
    def setUp(self):
        self.frames = []
        for tick in range(12):
            active = 4 <= tick < 8
            rows = [['011d4' if active else '012e0', 'up', tick, False, 3,
                     '1' if tick < 8 else '3', True],
                    ['01958', 'down', tick, False, 3, '1', True]]
            self.frames.append(dict(ifc=int(active), rows=rows))

    def test_migration(self):
        verify(self.frames, 'up', [3860, 10, 0, 0], [30, 30])
        for frame in self.frames:
            for row in frame['rows']:
                row[1] = 'up' if row[1] == 'down' else 'down'
        verify(self.frames, 'down', [3860, 10, 0, 0], [30, 30])

    def test_bad_binding(self):
        for change in ('duplicate', 'missing', 'stale', 'reverse', 'ethernet', 'idle'):
            with self.subTest(change=change):
                frames = copy.deepcopy(self.frames)
                rows = frames[6]['rows']
                if change == 'duplicate':
                    rows.append(rows[0])
                elif change == 'missing':
                    rows[0][5] = None
                elif change == 'stale':
                    for frame in frames[8:]:
                        frame['rows'][0][5] = '1'
                elif change == 'reverse':
                    rows[1][5] = '2'
                elif change == 'ethernet':
                    rows[0][6] = False
                elif change == 'idle':
                    for frame in frames[4:8]:
                        frame['rows'][0][2] = 4
                with self.assertRaises(ValueError):
                    verify(frames, 'up', [3860, 10, 0, 0], [30, 30])

    def test_bad_counters(self):
        for delta, counts in [([0, 0, 0, 0], [30, 30]), ([3860, 10, 0, 1], [30, 30]),
                              ([3860, 10, 0, 0], [30, 29]), ([3861, 10, 0, 0], [30, 30])]:
            with self.assertRaises(ValueError):
                verify(self.frames, 'up', delta, counts)


if __name__ == '__main__':
    unittest.main()
