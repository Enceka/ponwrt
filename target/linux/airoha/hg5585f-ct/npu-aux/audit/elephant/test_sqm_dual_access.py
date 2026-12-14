#!/usr/bin/env python3
"""Compare default-service wired and Wi-Fi probes during one CT TCP upload."""
import argparse
from contextlib import ExitStack
import json
import time

from test_ifc_live import check, remote
from test_ifc_policy import WAN
from test_ifc_udp_policy import classify, policy_events
from test_sqm_datagrams import inspect, probes, snapshot, wait_for_idle_game_table
from test_sqm_load import CLIENTS, client_address, iperf, latency, profile, result, streams


def summarize(start, probe):
    sent, replies, seen, _ = probe
    stats = {}
    for kind in ('udp', 'icmp'):
        times = {seq: stamp for seq, stamp in sent[kind].items() if start <= stamp < start + 7}
        samples = [(stamp, replies[kind][seq]) for seq, stamp in times.items() if seq in replies[kind]]
        stats[kind] = dict(sent=len(times), lost=len(times) - len(samples),
                           ms=latency(samples, start, start + 7, diagnostic=True),
                           startup_ms=latency(samples, start, start + 3, diagnostic=True),
                           steady_ms=latency(samples, start + 3, start + 7, diagnostic=True))
        if kind == 'udp':
            requests = [(stamp, seen[seq]) for seq, stamp in times.items() if seq in seen]
            echoes = [(seen[seq], replies[kind][seq]) for seq in times if seq in replies[kind]]
            stats[kind].update(uplink_lost=len(times) - len(requests),
                               request_ms=latency(requests, start, start + 7, diagnostic=True),
                               echo_ms=latency(echoes, start, float('inf'), diagnostic=True))
    return stats


def run(nic, port, tcp_window=None):
    addresses = {name: client_address(name) for name in CLIENTS}
    before = profile()
    dest, load = port + 1000, port - 42000
    initial = snapshot(dest, load, other=dest + 1)
    check(not initial[1] and not initial[2], 'test ports in use')
    check(remote('cat ifc_auto preserve_ecn').split() == ['0', '0'], 'expected default CT configuration')
    with classify(port, 2124, 1, server=dest) as confirm, ExitStack() as stack:
        base = json.loads(remote('airoha-npu-audit snapshot --json --limit 0'))
        active = {name: stack.enter_context(probes(name, addresses[name], port + index, dest + index,
                                                  200, service='default'))
                  for index, name in enumerate(CLIENTS)}

        def games(state):
            return {name: inspect(addresses[name], port + index, dest + index, active[name][3][0],
                                  before[1], False, state, game_flows=4)
                    for index, name in enumerate(CLIENTS)}

        for _ in range(12):
            time.sleep(.35)
            if all(probe[3] and len(probe[0]['udp']) >= 200 for probe in active.values()):
                pairs = games(snapshot(dest, other=dest + 1))
                if all(pairs.values()):
                    break
        else:
            raise RuntimeError('both game pairs must bind before load')
        confirm()
        events = policy_events(base['rings']['l7_write_idx'], base['oaf']['gen'])
        matches = {(event['app_id'], event['cat_id']) for event in events if event['proto'] == 'UDP'
                   and event['src_ip'] == addresses['en0'] and event['src_port'] == port + 1
                   and event['dst_ip'] == WAN and event['dst_port'] == dest + 1}
        check(matches == {(2124, 1)}, ('Wi-Fi game classification', matches))
        bulk = []
        window = ['-w', tcp_window] if tcp_window else []
        with iperf('-s', '-1', '-B', WAN + '%en4', '-p', str(load)) as server:
            time.sleep(.3)
            with iperf('-c', WAN, '-B', addresses[nic] + '%' + nic, '-t', '7', '-P', '4',
                       '--connect-timeout', '2500', '-p', str(load), *window) as client:
                start = time.monotonic()
                for offset in (1, 4, 6):
                    time.sleep(max(0, start + offset - time.monotonic()))
                    state = snapshot(dest, load, other=dest + 1)
                    check(games(state) == pairs, 'game bindings changed')
                    check(client.poll() is None, 'load ended early')
                    if offset >= 4:
                        bulk.append(state[2])
                report = result(client)
            back = result(server)
        time.sleep(1)
    stats = {name: summarize(start, probe) for name, probe in active.items()}
    mbps = report['end']['sum_received']['bits_per_second'] / 1e6
    print(json.dumps(dict(upload=nic, tcp_window=tcp_window or 'default', mbps=round(mbps, 3),
                          probes=stats)), flush=True)
    first, second = [streams(lines, report, back, addresses[nic], load, nic == 'en0', 4) for lines in bulk]
    check(first == second, 'bulk identity changed')
    check(all(139 <= sample['sent'] <= 141 for pair in stats.values() for sample in pair.values()),
          'incomplete probe schedule')
    wait_for_idle_game_table(before[1])
    check(profile() == before, 'CT recovery')
    print(json.dumps(dict(upload=nic, bulk=first, recovered=True)), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('nic', choices=CLIENTS)
    parser.add_argument('port', type=int, choices=range(47600, 47679), metavar='47600..47678')
    parser.add_argument('--tcp-window', choices=('8K', '10K', '11K', '12K', '13K', '14K', '16K', '32K'),
                        help='cap each TCP stream window for controlled queue-delay measurements')
    args = parser.parse_args()
    run(args.nic, args.port, args.tcp_window)
