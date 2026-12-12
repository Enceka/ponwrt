#!/usr/bin/env python3
"""Check CT persistent TCP and UDP leases on identical wired endpoints."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
import re
import socket
import threading
import time

from test_ifc_auto import traffic
from test_ifc_dual import fresh_ports
from test_ifc_live import check, remote, status
from test_ifc_policy import IP_BOUND_IF, LAN, NAT, WAN, bindings
from test_ifc_tcp import Observer, consume_stream, counter_channel, pace_stream, select_counters, socket_counts


@contextmanager
def stream(direction, port, server):
    with ExitStack() as stack:
        def bound(device, address, number):
            sock = stack.enter_context(socket.socket())
            sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(device))
            sock.settimeout(3)
            sock.bind((address, number))
            return sock

        listener = bound('en4', WAN, server)
        listener.listen(1)
        client = bound('en6', LAN, port)
        client.connect((WAN, server))
        peer, public = listener.accept()
        stack.enter_context(peer)
        check(public[0] == NAT, 'unexpected TCP peer')
        peer.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex('en4'))
        peer.settimeout(3)
        sender, receiver = (client, peer) if direction == 'up' else (peer, client)
        sender.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        fast, stop, done = threading.Event(), threading.Event(), threading.Event()
        submitted, delivered = [0], [0]

        def transmit():
            deadline = time.monotonic()
            try:
                while not stop.is_set():
                    sender.sendall(submitted[0].to_bytes(4, 'big') + bytes(1196))
                    submitted[0] += 1200
                    deadline = pace_stream(stop, deadline, 9.6 / (15400 if fast.is_set() else 1800))
            finally:
                done.set()

        with ThreadPoolExecutor(max_workers=2) as pool:
            reader = pool.submit(consume_stream, sender, receiver, 1200, done, submitted, delivered)
            writer = pool.submit(transmit)
            try:
                yield fast, public[1], reader, writer, sender, receiver
            finally:
                stop.set()
                writer.result()
                reader.result()
                tx, rx = socket_counts(sender), socket_counts(receiver)
                print(json.dumps(dict(submitted=submitted[0], delivered=delivered[0], tx=tx, rx=rx)), flush=True)
        check(submitted[0] == delivered[0] and not tx['retransmit_packets'] and
              not rx['out_of_order_bytes'], 'TCP loss, reordering or incomplete delivery')


def split_pairs(lines, port, server, tcp_public, udp_public):
    legs = {'tcp': [], 'udp': []}
    for line in lines:
        bits = int(re.search(r'\bib1=([0-9a-fA-F]+)', line)[1], 16)
        legs['udp' if bits & (1 << 30) else 'tcp'].append(line)
    return {proto: bindings(legs[proto], port, public, server)
            for proto, public in [('tcp', tcp_public), ('udp', udp_public)]}


def run(direction, server, hold=0):
    base = status()
    check(base.get('persistent') and base['arming'] and not base['active'], base)
    config = json.loads(remote('airoha-npu-audit sqm-status --json'))['sqm']
    rates = (20000, 300000) if direction == 'up' else (100000, 20000)
    check((config['ul_kbps'], config['dl_kbps']) == rates and config['wred'][0] and
          not config['auto_demote_en'] and config['active'], 'unexpected SQM profile')
    records = remote("grep 'src=10[.]10[.]10[.]10 dst=10[.]10[.]20[.]2 ' /proc/net/nf_conntrack || :")
    port = fresh_ports(records)[0][0]
    reverse = 'down' if direction == 'up' else 'up'
    with ExitStack() as stack:
        channel = 2 if direction == 'up' else 0
        select_counters(stack, channel)
        monitor = Observer(stack, server)
        udp, counts, peers, errors = stack.enter_context(traffic(port, server_port=server))
        tcp, public, reader, writer, sender, receiver = stack.enter_context(stream(direction, port, server))
        start = time.monotonic()
        initial = selected = None
        for phase in ('warmup', 'tcp', 'udp', 'release'):
            tcp.clear()
            udp.clear()
            if phase == 'tcp':
                tcp.set()
            elif phase == 'udp':
                udp.set()
            duration = hold if phase == 'tcp' else 0
            end = time.monotonic() + 18 + duration
            steady = None
            seen = set()
            while time.monotonic() < end:
                time.sleep(.25 if steady is not None else .025)
                check(not errors and not reader.done() and not writer.done(), 'traffic stopped')
                flags, report, *lines = monitor.read()
                sqm = json.loads(report)['sqm']
                check(sqm['active'] and sqm['config_gen'] == sqm['active_gen'] == config['active_gen']
                      and not any(sqm[key] for key in ('meter_pending', 'meter_prog_fail', 'foe_rewrite_fail'))
                      and counter_channel(sqm) == channel and sqm['wred'][0], 'SQM state changed')
                row = dict((key, int(value)) for key, value in (item.split('=') for item in flags.split()))
                check(row.get('persistent') and not row['isolated'] and row['failures'] == base['failures']
                      and row['rejected'] == base['rejected'], row)
                if not peers:
                    continue
                pairs = split_pairs(lines, port, server, public, peers[0][1])
                print(json.dumps(dict(phase=phase, seconds=round(time.monotonic() - start, 3),
                                      state=row, pairs=pairs, counts=counts[:],
                                      queue_tx=sqm['queue_tx'][0], queue_drop=sqm['queue_drop'][0],
                                      wan_rx=sqm['wan_rx_kbps'], wan_tx=sqm['wan_tx_kbps'],
                                      retransmits=socket_counts(sender)['retransmit_packets'],
                                      reordered=socket_counts(receiver)['out_of_order_bytes'])), flush=True)
                if steady is not None:
                    check(row['active'] and row['epoch'] == epoch and pairs == stable_pairs,
                          'lease or queue changed during sustained load')
                if any(len(pair) != 2 for pair in pairs.values()):
                    continue
                check(len({leg['slot'] for pair in pairs.values() for leg in pair.values()}) == 4, 'shared slot')
                check(all((pair[reverse]['qid'], pair[reverse]['meter']) == (3, 127)
                          for pair in pairs.values()), 'reverse path changed')
                if initial:
                    check(all(pair[reverse] == initial[proto][reverse] for proto, pair in pairs.items()),
                          'reverse binding changed')
                if phase in ('warmup', 'release'):
                    if not row['arming'] or not all((leg['qid'], leg['meter'], leg['dpi']) == (3, 127, False)
                                                    for pair in pairs.values() for leg in pair.values()):
                        continue
                    if phase == 'warmup':
                        initial = pairs
                    elif not all(pair[direction]['slot'] != selected[proto][direction]['slot']
                                 and pair[direction] != initial[proto][direction] for proto, pair in pairs.items()):
                        continue
                    break
                if not row['active'] or row['groups'] != 2 or row['measured'] != 2:
                    continue
                if any(row['seq' + key] != row['ack' + key] or not row['migrated' + key] for key in ('', '2')):
                    continue
                check(row['direction'] == int(direction == 'down') and row['tcp'] != row['peertcp'] and
                      row['tcp'] == row['bounded'], 'wrong protocol or direction')
                suffix = '' if row['tcp'] == (phase == 'tcp') else '2'
                other = '' if suffix else '2'
                slow = 'udp' if phase == 'tcp' else 'tcp'
                high, low = pairs[phase][direction], pairs[slow][direction]
                check(int(high['slot'], 16) == row['slot' + suffix] and
                      int(low['slot'], 16) == row['slot' + other], 'protocol/slot mismatch')
                meter = 127 if phase == 'tcp' else (66 if direction == 'up' else 64)
                if (high['qid'], high['meter'], low['qid'], low['meter']) != (1, meter, 3, 127):
                    continue
                if (row['qid' + suffix], row['qid' + other]) != (1, 3):
                    continue
                if row['decision' + suffix] != 2 or row['kbps' + suffix] < 10000 or \
                        row['decision' + other] != 1 or not 0 < row['kbps' + other] <= 5000:
                    continue
                seen.add(row['seq' + suffix])
                if len(seen) >= 2:
                    if steady is None:
                        steady, epoch, stable_pairs = time.monotonic(), row['epoch'], pairs
                    if time.monotonic() - steady < duration:
                        continue
                    report = json.loads(remote('ubus call luci.airoha_npu getSqmStatus'))
                    observer = report['ifc_observer']
                    check(report['status']['sqm']['active_gen'] == config['active_gen']
                          and observer['persistent'] and observer['active']
                          and observer['tcp'] == row['tcp'] and observer['second']['tcp'] == row['peertcp'],
                          'RPC protocol mismatch')
                    check(all(pair[direction]['slot'] != initial[proto][direction]['slot']
                              for proto, pair in pairs.items()), 'missing IFC migration')
                    selected = pairs
                    print(json.dumps(dict(rpc=observer, held=time.monotonic() - steady)), flush=True)
                    break
            else:
                raise RuntimeError('mixed lease timeout: ' + phase)
    print(json.dumps(dict(direction=direction, passed=True, port=port, server=server)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('direction', choices=('up', 'down'))
    parser.add_argument('--server', type=int, choices=range(47770, 47790), default=47784)
    parser.add_argument('--hold', type=int, choices=range(301), default=0, metavar='0..300',
                        help='seconds to keep the TCP lease under steady pressure')
    run(**vars(parser.parse_args()))
