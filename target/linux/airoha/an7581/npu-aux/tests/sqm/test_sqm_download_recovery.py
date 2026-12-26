"""Verify that four paced CT downloads can accelerate without reconnecting."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import socket
import time

from sqm_path_probe import IP_BOUND_IF
from test_ifc_live import check, remote
from test_ifc_policy import NAT, WAN, bindings
from test_sqm_datagrams import snapshot, wait_for_idle_game_table
from test_sqm_load import client_address, profile


def send(peer, start):
    block = bytes(128 * 1024)
    sent = 0
    for packet in range(400):
        time.sleep(max(0, start + packet * .005 - time.monotonic()))
        peer.sendall(block[:1448])
        sent += 1448
    while time.monotonic() < start + 7:
        peer.sendall(block)
        sent += len(block)
    peer.shutdown(socket.SHUT_WR)
    return sent


def receive(client, start):
    total = 0
    counts = [0] * 7
    while True:
        data = client.recv(128 * 1024)
        if not data:
            return total, counts
        elapsed = int(time.monotonic() - start)
        if 0 <= elapsed < len(counts):
            counts[elapsed] += len(data)
        total += len(data)


def sample(port, lan, pairs, generation):
    sqm, _, lines = snapshot(None, port)
    check(sqm['active'] and sqm['config_gen'] == sqm['active_gen'] == generation and
          not any(sqm[key] for key in ('game_active', 'meter_pending', 'meter_prog_fail',
                                       'foe_rewrite_fail')), 'SQM state changed')
    identities = []
    for client, peer in pairs:
        rows = bindings(lines, client.getsockname()[1], peer.getpeername()[1], port, lan)
        check(set(rows) == {'down'}, rows)
        down = rows['down']
        check((down['pse'], down['channel'], down['qid'], down['meter']) == (3, 9, 0, 68), down)
        identities.append((down['slot'], down['gen']))
    air = int(remote('cat /sys/module/nf_flow_table/parameters/wifi_ack_last_down_air'))
    print(json.dumps(dict(air=air, rx=sqm['wan_rx_kbps'])), flush=True)
    return identities


def run(port):
    lan = client_address('en0')
    _, generation = profile()
    wait_for_idle_game_table(generation)
    with ExitStack() as stack:
        def endpoint(interface, address, number):
            sock = stack.enter_context(socket.socket())
            sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(interface))
            sock.settimeout(5)
            sock.bind((address, number))
            return sock

        listener = endpoint('en4', WAN, port)
        listener.listen()
        pairs = []
        for _ in range(4):
            client = endpoint('en0', lan, 0)
            client.connect((WAN, port))
            peer, address = listener.accept()
            stack.enter_context(peer)
            check(address[0] == NAT, 'unexpected WAN peer')
            peer.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex('en4'))
            peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            peer.settimeout(5)
            pairs.append((client, peer))
        with ThreadPoolExecutor(8) as pool:
            start = time.monotonic() + .1
            reads = [pool.submit(receive, client, start) for client, _ in pairs]
            writes = [pool.submit(send, peer, start) for _, peer in pairs]
            time.sleep(max(0, start + 1.5 - time.monotonic()))
            initial = sample(port, lan, pairs, generation)
            time.sleep(max(0, start + 5 - time.monotonic()))
            final = sample(port, lan, pairs, generation)
            totals, counts = zip(*(task.result() for task in reads))
            check(totals == tuple(task.result() for task in writes), 'incomplete download')
    rates = [round(sum(bucket) * 8 / 1e6, 2) for bucket in zip(*counts)]
    print(json.dumps(dict(port=port, mbps=rates)), flush=True)
    check(initial == final, 'binding changed')
    check(8 <= rates[0] <= 11, 'missing paced start')
    check(sum(rates[3:]) / 4 >= 250, 'download failed to recover')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('port', type=int, choices=range(5800, 5900), metavar='5800..5899')
    run(parser.parse_args().port)
