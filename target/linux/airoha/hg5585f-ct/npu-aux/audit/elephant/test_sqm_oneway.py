#!/usr/bin/env python3
"""Measure independently scheduled default-service Wi-Fi datagrams during a CT upload."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import select
import socket
import struct
import threading
import time

from test_ifc_live import check, endpoint, remote
from test_ifc_policy import NAT, WAN
from test_ifc_udp_policy import classify
from test_sqm_datagrams import (SO_TIMESTAMP, first_arrival, inspect, probe_service, receive_delay,
                                snapshot, wait_for_idle_game_table)
from test_sqm_dual_access import socket_upload, uplink_window
from test_sqm_load import CLIENTS, client_address, latency, profile, streams


def summarize(sent, arrivals, waits, start, end):
    scheduled = {seq: stamp for seq, stamp in sent.items() if start <= stamp < end}
    received = scheduled.keys() & arrivals.keys()
    samples = [(scheduled[seq], arrivals[seq]) for seq in received]
    pending = [(scheduled[seq], scheduled[seq] + waits[seq]) for seq in received]
    return dict(sent=len(scheduled), missing=sorted(scheduled.keys() - received),
                path_ms=latency(samples, start, end, diagnostic=True),
                socket_wait_ms=latency(pending, start, end, diagnostic=True))


def pump(client, server, peers, stop):
    address = server.getsockname()
    prefix = bytes.fromhex('7500730073') + struct.pack('!H', client.getsockname()[1])
    records = {side: ({}, {}, {}) for side in ('up', 'down')}
    copies = []

    def packet(side, seq):
        return prefix + struct.pack('!BI', side == 'down', seq) + bytes(84)

    deadline = time.monotonic()
    seq = 0
    while not stop.is_set():
        now = time.monotonic()
        if now >= deadline:
            check(now - deadline < .05, 'missed probe deadline')
            for side, channel in (('up', client), ('down', server)):
                if side == 'down' and not peers:
                    continue
                data = packet(side, seq)
                records[side][0][seq] = time.monotonic()
                channel.sendto(data, address if side == 'up' else peers[0])
            seq += 1
            deadline += .004 if seq < 200 else .05
        for channel in select.select([client, server], [], [], max(0, deadline - time.monotonic()))[0]:
            data, control, flags, peer = channel.recvmsg(256, 128)
            wall = time.time()
            stamp = time.monotonic()
            delay = receive_delay(control, wall)
            side = 'up' if channel is server else 'down'
            sent, arrivals, waits = records[side]
            index = int.from_bytes(data[8:12], 'big')
            check(not flags and index in sent and data == packet(side, index), 'invalid probe')
            if side == 'up':
                if not peers:
                    peers.append(peer)
                check(peer[0] == NAT and peer == peers[0], 'unexpected NAT peer')
            else:
                check(peer == address, 'unexpected WAN peer')
            check(stamp - delay >= sent[index], 'receive timestamp precedes send')
            if first_arrival(arrivals, index, stamp - delay, side, copies):
                waits[index] = delay
    return records, copies


def run(uploader, port):
    before = profile()
    lan, origin = client_address('en0'), client_address(uploader)
    dest, load = port + 1000, port - 42000
    _, games, bulk = snapshot(dest, load)
    check(not games and not bulk, 'test ports in use')
    check(remote('cat ifc_auto preserve_ecn').split() == ['0', '0'], 'expected default CT profile')
    peers, stop = [], threading.Event()
    with endpoint('en0', lan, port) as client, endpoint('en4', WAN, dest) as server, \
            classify(port, 2124, 1, server=dest, lan=lan) as confirm, ThreadPoolExecutor(1) as pool:
        probe_service(client, server, 'default')
        for channel in (client, server):
            channel.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMP, 1)
        job = pool.submit(pump, client, server, peers, stop)

        def binding(state):
            if job.done():
                job.result()
                raise RuntimeError('probe stopped early')
            check(peers, 'no NAT mapping')
            return inspect(lan, port, dest, peers[0], before[1], False, state)

        try:
            time.sleep(2)
            initial = snapshot(dest, load)
            pair = binding(initial)
            check(pair and not initial[2], 'expected protected game pair before upload')
            confirm()
            samples = []
            with socket_upload(uploader, origin, load, 'default', None) as (start, running, report, back):
                for offset in (1, 4, 6):
                    time.sleep(max(0, start + offset - time.monotonic()))
                    state = snapshot(dest, load)
                    check(binding(state) == pair and running(), 'game binding changed or upload ended')
                    if offset >= 4:
                        samples.append(state[2])
            first, last = [streams(rows, report, back, origin, load, uploader == 'en0', 4) for rows in samples]
            check(first == last, 'bulk binding changed')
            queues = uplink_window(initial[0], snapshot(dest, load)[0])
            time.sleep(2)
        finally:
            stop.set()
        records, copies = job.result()
    stats = {side: summarize(*record, start, start + 7) for side, record in records.items()}
    print(json.dumps(dict(upload=uploader, mbps=report['end']['sum_received']['bits_per_second'] / 1e6,
                          probes=stats, copies=copies, queues=queues)), flush=True)
    wait_for_idle_game_table(before[1])
    check(profile() == before, 'CT recovery')
    check(not copies and all(139 <= row['sent'] <= 141 and not row['missing'] for row in stats.values()),
          'incomplete or duplicate probe delivery')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('uploader', choices=CLIENTS)
    parser.add_argument('port', type=int, choices=range(47600, 47680), metavar='47600..47679')
    args = parser.parse_args()
    run(args.uploader, args.port)
