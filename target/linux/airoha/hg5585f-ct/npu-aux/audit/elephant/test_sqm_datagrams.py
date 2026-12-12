#!/usr/bin/env python3
"""HG5585F-CT only. Measure a local UDP game echo and ICMP during four TCP streams."""
import argparse
from contextlib import contextmanager
import json
import select
import socket
import struct
import threading
import time

from test_ifc_live import check, endpoint, remote
from test_ifc_policy import LAN, NAT, WAN, bindings
from test_ifc_udp_policy import classify
from test_sqm_load import CLIENTS, client_address, iperf, latency, profile, result, streams
from sqm_path_probe import IP_BOUND_IF


def ping_request(token, seq):
    msg = struct.pack('!BBHHH', 8, 0, 0, token, seq) + b'ct-sqm-echo-' + bytes(36)
    total = sum(struct.unpack('!28H', msg))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return msg[:2] + struct.pack('!H', 65535 - total) + msg[4:]


@contextmanager
def probes(nic, lan, port, dest, warmup):
    sent = {'udp': {}, 'icmp': {}}
    replies = {'udp': {}, 'icmp': {}}
    seen, peers, errors = set(), [], []
    stop = threading.Event()
    with endpoint(nic, lan, port) as client, endpoint('en4', WAN, dest) as server, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as icmp:
        icmp.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(nic))
        icmp.bind((lan, 0))
        address = server.getsockname()

        def payload(seq):
            return bytes.fromhex('7500730073') + struct.pack('!HH', port, seq) + bytes(87)

        def pump():
            try:
                deadline = time.monotonic()
                seq = 0
                while not stop.is_set():
                    now = time.monotonic()
                    if now >= deadline:
                        check(now - deadline < .05, 'missed 20 Hz transmit deadline')
                        sent['udp'][seq] = now
                        client.sendto(payload(seq), address)
                        packet = ping_request(port, seq)
                        sent['icmp'][seq] = time.monotonic()
                        icmp.sendto(packet, (WAN, 0))
                        seq += 1
                        deadline += .004 if seq < warmup else .05
                    for sock in select.select([server, client, icmp], [], [],
                                              max(0, deadline-time.monotonic()))[0]:
                        data, peer = sock.recvfrom(512)
                        end = time.monotonic()
                        if sock is icmp:
                            offset = (data[0] & 15) * 4
                            msg = data[offset:]
                            if peer[0] != WAN or len(msg) != 56 or msg[:2] != b'\0\0':
                                continue
                            token, i = struct.unpack('!HH', msg[4:8])
                            if token != port:
                                continue
                            check(data[8] == 63 and msg[8:] == ping_request(port, i)[8:], 'unexpected echo path')
                            kind = 'icmp'
                        else:
                            i = int.from_bytes(data[7:9], 'big')
                            check(data == payload(i) and i in sent['udp'], 'unexpected UDP payload')
                            if sock is server:
                                if not peers:
                                    peers.append(peer)
                                check(peer[0] == NAT and peers[0] == peer, ('UDP NAT', peers[0], peer, i))
                                check(i not in seen, ('duplicate UDP request', i, len(seen)))
                                seen.add(i)
                                server.sendto(data, peer)
                                continue
                            check(peer == address and i in seen, 'unexpected UDP reply')
                            kind = 'udp'
                        check(i in sent[kind] and i not in replies[kind], 'unknown or duplicate reply')
                        replies[kind][i] = end
            except Exception as exc:
                errors.append(exc)

        thread = threading.Thread(target=pump)
        thread.start()
        try:
            yield sent, replies, seen, peers
        finally:
            stop.set()
            thread.join()
            if errors:
                raise errors[0]


def inspect(lan, port, dest, peer, gen):
    raw = remote('airoha-npu-audit sqm-status --json && '
                 f"{{ grep ' BND .*10[.]10[.]20[.]2:{dest}' entries || :; }}")
    msg, *lines = raw.splitlines()
    s = json.loads(msg)['sqm']
    check(s['active_gen'] == s['config_gen'] == gen and s['active'] and not s['meter_pending'] and
          not s['meter_prog_fail'] and not s['foe_rewrite_fail'], 'profile changed')
    rows = bindings(lines, port, peer[1], dest, lan)
    print(json.dumps(dict(rows=rows, mode=s['mode_name'], tx=s['wan_tx_kbps'], rx=s['wan_rx_kbps'],
                          game_flows=s['game_flows'], demotions=s['auto_demoted'])), flush=True)
    if s['mode_name'] != 'game' or s['game_flows'] != 2 or len(rows) != 2:
        return None
    for side in ('up', 'down'):
        row = rows[side]
        expected = (1, 7) if side == 'up' else (9, 7) if lan == LAN else (3, 0)
        if (row['pse'], row['qid']) != expected or row['meter'] != 127:
            return None
    return rows


def run(nic, direction, port, warmup):
    lan = client_address(nic)
    dest, load = port + 1000, port - 42000
    before = profile()
    with classify(port, 2124, 1, server=dest, lan=lan) as confirm, \
            probes(nic, lan, port, dest, warmup) as (sent, replies, seen, peers):
        for _ in range(12):
            time.sleep(.35)
            if peers:
                pair = inspect(lan, port, dest, peers[0], before[1])
                if pair and len(sent['udp']) >= warmup:
                    break
        else:
            print(json.dumps(dict(sent=len(sent['udp']), replied=len(replies['udp']), warmup=warmup)))
            confirm()
            raise RuntimeError('no protected UDP binding')
        confirm()
        opts = ['-p', str(load)]
        with iperf('-s', '-1', '-B', WAN+'%en4', *opts) as server:
            time.sleep(.3)
            if direction == 'down':
                opts.append('-R')
            with iperf('-c', WAN, '-B', lan+'%'+nic, '-t', '7', '-P', '4',
                       '--connect-timeout', '2500', *opts) as client:
                start = time.monotonic()
                snapshots = []
                for offset in (3.5, 5.5):
                    time.sleep(max(0, start + offset - time.monotonic()))
                    check(inspect(lan, port, dest, peers[0], before[1]) == pair, 'UDP protection changed')
                    snapshots.append(remote(f"grep ' BND .*10[.]10[.]20[.]2:{load}' entries").splitlines())
                    check(client.poll() is None, 'load ended early')
                report = result(client)
            back = result(server)
        time.sleep(.25)
    first, second = [streams(lines, report, back, lan, load, nic == 'en0', 4) for lines in snapshots]
    check(first == second, 'bulk identity changed')
    mbps = report['end']['sum_received']['bits_per_second']/1e6
    record = dict(nic=nic, lan=lan, direction=direction, port=port, warmup=warmup, mbps=round(mbps, 3), bulk=first)
    for kind in ('udp', 'icmp'):
        ids = [i for i, ts in sent[kind].items() if start <= ts < start + 6.5]
        samples = [(sent[kind][i], replies[kind][i]) for i in ids if i in replies[kind]]
        stats = dict(sent=len(ids), lost=len(ids)-len(samples), ms=latency(samples, start, start+6.5))
        if kind == 'udp':
            stats['uplink_lost'] = len(set(ids) - seen)
        record[kind] = stats
    print(json.dumps(dict(measured=record)), flush=True)
    released = time.monotonic()
    previous = None
    for _ in range(135):
        time.sleep(.5)
        s = json.loads(remote('airoha-npu-audit sqm-status --json'))['sqm']
        state = s['game_flows'], s['game_active'], s['mode_name']
        if state != previous:
            print(json.dumps(dict(seconds=round(time.monotonic()-released, 3), state=state,
                                  last=s['game_last_ms'])), flush=True)
            previous = state
        if not s['game_active'] and s['mode_name'] == 'idle':
            break
    record['recovery_s'] = round(time.monotonic()-released, 3)
    check(profile() == before, 'CT recovery')
    record['passed'] = mbps >= (50 if direction == 'up' else 150) and all(
        129 <= record[k]['sent'] <= 131 and not record[k]['lost'] and record[k]['ms']['p95'] < 10
        for k in ('udp', 'icmp'))
    print(json.dumps(record), flush=True)
    check(record['passed'], 'load, loss or latency target missed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('nic', choices=CLIENTS)
    parser.add_argument('direction', choices=('up', 'down'))
    parser.add_argument('port', type=int, choices=range(47600, 47680), metavar='47600..47679')
    parser.add_argument('--cold', action='store_true', help='start at 20 Hz without a binding burst')
    args = parser.parse_args()
    run(args.nic, args.direction, args.port, 0 if args.cold else 200)
