#!/usr/bin/env python3
"""CT wired TCP calibration and IFC3 policy checks via the kernel observer."""
import argparse
from contextlib import ExitStack
import json
import socket
import struct
import threading
import time

from test_ifc_live import check, remote, status
from test_ifc_policy import LAN, NAT, WAN, IP_BOUND_IF, bindings, receive


def connection_info(sock):
    # Darwin netinet/tcp.h, struct tcp_connection_info. Check the ABI before
    # comparing endpoint counters to the calibrated hardware deltas.
    info = sock.getsockopt(socket.IPPROTO_TCP, 0x106, 112)
    check(len(info) == 112, 'unsupported TCP_CONNECTION_INFO size')
    return info


def socket_counts(sock):
    info = connection_info(sock)
    names = ('tx_packets', 'tx_bytes', 'retransmit_bytes', 'rx_packets',
             'rx_bytes', 'out_of_order_bytes', 'retransmit_packets')
    return dict(zip(names, struct.unpack_from('=7Q', info, 56)))


def raw(state):
    return (state['bhi'] << 32) | state['blo'], (state['phi'] << 32) | state['plo']


def delta(a, b, payload):
    x, p = raw(a)
    y, q = raw(b)
    check(a['epoch'] == b['epoch'] and b['samples'] > a['samples'] and
          y >= x + payload and q > p, ('invalid sample', a, b))
    return dict(payload=payload, octets=y-x, packets=q-p, overhead=(y-x-payload)/(q-p))


def check_window(window, data_packets, timestamps):
    # Use actual data segments, not writes (MSS can vary). A pure
    # ACK without options is padded by six bytes at the Ethernet minimum frame size.
    acks = window['packets'] - data_packets
    data_cost, ack_cost = (90, 90) if timestamps else (78, 84)
    check(acks >= 0 and window['octets'] == window['payload'] +
          data_packets * data_cost + acks * ack_cost, ('TCP framing mismatch', window, data_packets))


def check_delivery(sent, received, payload):
    # Darwin tx_bytes includes retransmissions. rx_bytes can count repeated
    # ranges during recovery. The verified byte stream is the delivery oracle.
    check(payload > 0 and sent['tx_bytes'] - sent['retransmit_bytes'] == payload and
          payload <= received['rx_bytes'] <= sent['tx_bytes'], 'TCP payload or retransmit accounting mismatch')


class ThresholdProbe:
    # The 12 Mbps profile puts WAN pressure below the 10 Mbps entry
    # threshold. Exercise rate hysteresis independently of queue pressure.
    rates = {'baseline': 2500, 'below': 10100, 'above': 11100, 'retain': 5600, 'release': 4900}

    def __init__(self):
        self.high = self.low = self.count = 0
        self.bulk = False
        self.last = None

    def step(self, phase, row, queue, loaded):
        if row['seq'] == self.last:
            return phase
        self.last = row['seq']
        rate = row['kbps']
        self.high = self.high + 1 if rate >= 10000 else 0
        self.low = self.low + 1 if rate <= 5000 else 0
        if self.high >= 3:
            self.bulk = True
        if self.low >= 2:
            self.bulk = False
        check(row['decision'] == (2 if self.bulk else 1), ('unexpected hysteresis', phase, rate))
        if phase in ('baseline', 'below'):
            check(queue == (3, 127) and not self.bulk, 'premature demotion')
        if phase == 'baseline' and 0 < rate <= 5000 and not loaded:
            return 'below'
        if phase == 'below':
            self.count = self.count + 1 if 9000 <= rate < 10000 and loaded else 0
            if self.count >= 3:
                self.count = 0
                return 'above'
        if phase == 'above' and self.bulk and loaded and queue == (1, 127) and row['qid'] == 1:
            return 'retain'
        if phase == 'retain':
            check(self.bulk, 'lost detection in hysteresis band')
            self.count = self.count + 1 if 5000 < rate <= 5900 and not loaded and queue == (3, 127) else 0
            if self.count >= 2:
                return 'release'
        if phase == 'release' and 4000 <= rate <= 5000 and not self.bulk and queue == (3, 127):
            return 'done'
        return phase


def exercise_policy(mode, direction, before, selected, sample, sender, receiver, chunk, target_kbps):
    from concurrent.futures import ThreadPoolExecutor
    from test_ifc_auto import high, low, pressure, validate_lease
    from test_ifc_policy import GAME, http_pair, match, observe

    probe = ThresholdProbe() if mode == 'threshold' else None
    fast = threading.Event()
    overload = threading.Event()
    measure = None
    stop = threading.Event()
    errors = []
    delivered = [0]
    loaded = mode in ('pressure', 'override')
    reverse = 'down' if direction == 'up' else 'up'
    normal, bulk = (3, 127), (1, 127)
    initial = (socket_counts(sender), socket_counts(receiver))
    sender.settimeout(5)
    receiver.settimeout(5)

    submitted = [0]
    done = threading.Event()

    def transmit():
        deadline = time.monotonic()
        try:
            while not stop.is_set():
                sender.sendall(submitted[0].to_bytes(4, 'big') + bytes(chunk - 4))
                submitted[0] += chunk
                rate = target_kbps if overload.is_set() else min(17000, target_kbps)
                rate = rate if fast.is_set() else 2500
                if probe:
                    rate = probe.rates[phase]
                interval = chunk * 8 / (rate * 1000)
                deadline = max(deadline + interval, time.monotonic() - interval)
                delay = deadline - time.monotonic()
                if delay > .00025:
                    stop.wait(delay - .00020)
                while time.monotonic() < deadline:
                    pass
        except Exception as exc:
            errors.append(exc)
        finally:
            done.set()

    def consume():
        import select
        try:
            while not done.is_set() or delivered[0] < submitted[0]:
                if not select.select([receiver], [], [], .1)[0]:
                    if done.is_set() and delivered[0] < submitted[0]:
                        check(select.select([receiver], [], [], 3)[0], 'TCP drain timeout')
                    continue
                receive(receiver, delivered[0].to_bytes(4, 'big') + bytes(chunk - 4))
                delivered[0] += chunk
        except Exception as exc:
            stop.set()
            errors.append(exc)

    tx_thread = threading.Thread(target=transmit)
    rx_thread = threading.Thread(target=consume)
    phase, held, seen = 'baseline', False, set()
    prev = None
    cursor = observe()['cursor'] if mode == 'game' else None
    evidence = None
    rx_thread.start()
    tx_thread.start()
    try:
        with ExitStack() as game_stack, ThreadPoolExecutor(max_workers=1) as audit:
            for _ in range(80):
                time.sleep(.055)
                row = sample(phase)
                if mode == 'pressure':
                    info = connection_info(sender)
                    print(json.dumps(dict(offset=delivered[0], submitted=submitted[0], rto=struct.unpack_from('=I', info, 12)[0],
                                          pending=struct.unpack_from('=I', info, 32)[0],
                                          tx=socket_counts(sender), rx=socket_counts(receiver))), flush=True)
                queue = validate_lease(row, {'rows': before}, selected, direction, channel_only=True)
                check(not errors and not pressure(row, reverse), ('TCP pressure or stream error', errors))
                if mode != 'game':
                    check(not row['game_active'], 'unexpected game')
                if not loaded and not probe:
                    check(not pressure(row, direction), 'unexpected congestion')
                if not row['decision'] or row['seq'] != row['ack']:
                    continue
                check(not (row['seq'] & 1), 'odd decision')
                if prev and row['samples'] != prev['samples']:
                    dt = (row['ms'] - prev['ms']) & 0xffffffff
                    db, dp = (a - b for a, b in zip(raw(row), raw(prev)))
                    check(row['samples'] == prev['samples'] + 1, ('missed TCP window', prev['samples'], row['samples']))
                    check(500 <= dt <= 1250 and db >= 78 * dp >= 0 and
                          row['kbps'] == max(0, db - 158 * dp) * 8 // dt,
                          'TCP lower bound inconsistent with hardware')
                prev = row
                if probe:
                    next_phase = probe.step(phase, row, queue, pressure(row, direction))
                    if next_phase == 'done':
                        break
                    phase = next_phase
                    continue
                if phase == 'baseline' and low(row) and queue == normal:
                    fast.set()
                    phase = 'high'
                elif phase == 'high':
                    if mode != 'pressure':
                        check(queue == normal, 'unexpected idle demotion')
                    target = bulk if mode == 'pressure' else normal
                    if high(row) and queue == target and row['qid'] == target[0] and pressure(row, direction) == loaded:
                        seen.add(row['seq'])
                        if len(seen) >= (5 if mode == 'override' else 2):
                            if target_kbps > 20000:
                                phase = 'saturate'
                                overload.set()
                            elif mode == 'game':
                                game = game_stack.enter_context(http_pair(GAME))
                                phase = 'protect'
                            else:
                                phase = 'slow'
                                fast.clear()
                elif phase == 'saturate':
                    check(queue == bulk and high(row) and pressure(row, direction),
                          'lost Q1 or pressure while saturating channel')
                    now = time.monotonic()
                    if measure is None:
                        measure = now, delivered[0]
                    elif now - measure[0] >= 2.5:
                        elapsed = now - measure[0]
                        octets = delivered[0] - measure[1]
                        goodput = int(octets * 8 / elapsed / 1000)
                        print(json.dumps(dict(seconds=elapsed, payload=octets, goodput_kbps=goodput)), flush=True)
                        check(16000 <= goodput <= 20500, ('unexpected 20 Mbps shaper delivery', goodput))
                        fast.clear()
                        phase = 'slow'
                elif phase == 'protect' and high(row) and row['game_active'] and queue == bulk and row['qid'] == 1:
                    if evidence is None:
                        evidence = audit.submit(observe, game)
                    if not evidence.done():
                        continue
                    result = evidence.result()
                    check(result['mode_name'] == 'game' and result['game_flows'] == 2 and
                          match(result['flows'][0], cursor, 2050, 10, 7), 'game not protected')
                    game_stack.close()
                    phase = 'hold'
                elif phase == 'hold':
                    check(high(row), 'TCP slowed during release')
                    if row['game_active'] and not row['game_flows'] and queue == bulk:
                        held = True
                    if not row['game_active'] and row['mode_name'] == 'idle' and queue == normal:
                        check(held, 'missing game hold')
                        phase = 'slow'
                        fast.clear()
                elif phase == 'slow' and low(row) and queue == normal and row['qid'] == 3 and not pressure(row, direction):
                    break
            else:
                raise RuntimeError('TCP policy timeout: ' + phase)
    finally:
        stop.set()
        tx_thread.join()
        rx_thread.join()
    check(not errors and submitted[0] == delivered[0], (errors, submitted, delivered))
    tx, rx = socket_counts(sender), socket_counts(receiver)
    sent = {k: v - initial[0][k] for k, v in tx.items()}
    received = {k: v - initial[1][k] for k, v in rx.items()}
    print(json.dumps(dict(policy=mode, target_kbps=probe.rates if probe else target_kbps,
                          held=held, sent=sent, received=received,
                          delivered=delivered[0])), flush=True)
    check_delivery(sent, received, delivered[0])
    if probe or target_kbps > 20000:
        check(not sent['retransmit_packets'] and not received['out_of_order_bytes'],
              'unexpected retransmission or reordering during rate change')


def run(direction, server, rate=False, no_options=False, chunk=1200, policy=None, target_kbps=15400):
    base = status()
    check(not policy or 'bounded' in base, 'need CT IFC3 kernel')
    cfg = remote('devmem 0x1fb50200 32')
    check('tcp' in base and base['ready'] and not int(cfg, 16) & 1 and
          not any(base[k] for k in ('arming', 'active', 'isolated')), base)
    rev = 'up' if direction == 'down' else 'down'
    with ExitStack() as stack:
        def bind(interface, ip, port):
            s = stack.enter_context(socket.socket())
            s.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(interface))
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if no_options:
                s.setsockopt(socket.IPPROTO_TCP, 0x08, 1)  # Darwin TCP_NOOPT, before SYN
            s.settimeout(2)
            s.bind((ip, port))
            return s

        listener = bind('en4', WAN, server)
        listener.listen(1)
        client = bind('en6', LAN, 0)
        port = client.getsockname()[1]
        if policy == 'override':
            from test_ifc_policy import NORMAL
            from test_ifc_udp_policy import classify
            confirm = stack.enter_context(classify(port, 2068, 1, proto='TCP', server=server, host=NORMAL))
            request = f'GET / HTTP/1.1\r\nHost: {NORMAL}\r\nConnection: keep-alive\r\n\r\n'.encode()
        client.connect((WAN, server))
        peer, public = listener.accept()
        stack.enter_context(peer)
        listener.close()
        check(public[0] == NAT, 'unexpected TCP peer')
        if policy:
            bound = peer.getsockopt(socket.IPPROTO_IP, IP_BOUND_IF)
            print(json.dumps(dict(accepted_if=bound, wan_if=socket.if_nametoindex('en4'))), flush=True)
            if not bound:
                peer.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex('en4'))
            check(peer.getsockopt(socket.IPPROTO_IP, IP_BOUND_IF) == socket.if_nametoindex('en4'),
                  'accepted socket is not scoped to the WAN endpoint')
        for sock in (peer, client):
            sock.settimeout(2)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sender, receiver = (client, peer) if direction == 'up' else (peer, client)
        options = [struct.unpack_from('=I', connection_info(s), 4)[0] for s in (sender, receiver)]
        print(json.dumps(dict(no_options=no_options, options=options, chunk=chunk)), flush=True)
        check((options[0] & 1) == (options[1] & 1) and not (no_options and options[0] & 1),
              'unexpected TCP timestamp negotiation')
        timestamps = bool(options[0] & 1)
        errors = []
        stop = threading.Event()
        generation = None
        start = time.monotonic()

        def exchange(n):
            buf = bytes([n % 251]) * n
            sender.sendall(buf)
            receive(receiver, buf)
            receiver.sendall(buf)
            receive(sender, buf)

        def pump():
            try:
                while not stop.is_set():
                    if policy == 'override':
                        client.sendall(request)
                        receive(peer, request)
                        peer.sendall(b'HTTP/1.1 204 No Content\r\n\r\n')
                        receive(client, b'HTTP/1.1 204 No Content\r\n\r\n')
                    else:
                        exchange(200)
                    stop.wait(.003)
            except Exception as e:
                errors.append(e)

        def sample(phase):
            nonlocal generation
            text = remote("cat ifc_status && airoha-npu-audit sqm-status --json && "
                          "{ grep ' BND .*10[.]10[.]20[.]2:%d' entries || :; }" % server)
            info, report, *lines = text.splitlines()
            row = dict((k, int(v)) for k, v in (item.split('=') for item in info.split()))
            rows = bindings(lines, port, public[1], server)
            row.update(phase=phase, rows=rows, seconds=round(time.monotonic()-start, 3))
            st = json.loads(report)['sqm']
            if policy:
                for key in ('ul_kbps', 'dl_kbps', 'wan_tx_kbps', 'wan_rx_kbps', 'game_active',
                            'game_flows', 'mode_name', 'auto_demote_en', 'active_gen'):
                    row[key] = st[key]
                cap = {'pressure': 20000, 'override': 20000, 'threshold': 12000}.get(policy)
                limits = (cap if cap and direction == 'up' else 100000,
                          cap if cap and direction == 'down' else 300000)
                check(not row['auto_demote_en'] and (row['ul_kbps'], row['dl_kbps']) == limits,
                      'unexpected TCP policy profile')
            print(json.dumps(row), flush=True)
            if generation is None:
                generation = st['config_gen']
            check(st['active'] and (policy or st['mode_name'] == 'idle') and generation == st['config_gen'] ==
                  st['active_gen'] and not st['meter_pending'] and not st['foe_rewrite_fail'] and
                  not st['meter_prog_fail'] and not errors, ('SQM or echo failure', errors))
            check(row['ready'] and not row['isolated'] and all(row[k] == base[k] for k in
                  ('failures', 'rejected')), 'IFC rejected or failed')
            if phase in ('warmup', 'restored'):
                check(not row['arming'] and not row['active'], 'unexpected lease')
            else:
                check(row['tcp'] and row['automatic'] and row['direction'] == int(direction == 'down')
                      and (row['active'] or row['arming']) and bool(row.get('bounded')) == bool(policy),
                      'TCP lease unavailable or wrong type')
                if not policy:
                    check(not row['ack'] and not row['decision'] and not row['kbps'], 'decision in calibration')
            return row

        def stable(phase):
            last = None
            count = 0
            for _ in range(24):
                time.sleep(.25)
                rows = sample(phase)['rows']
                if len(rows) == 2 and all((b['qid'], b['meter'], b['dpi']) == (3, 127, False)
                                          for b in rows.values()):
                    count = count+1 if rows == last else 1
                    if count >= 4:
                        return rows
                last = rows
            raise RuntimeError('TCP pair did not stabilize')

        def start_echo():
            stop.clear()
            thread = threading.Thread(target=pump)
            thread.start()
            return thread

        thread = start_echo()
        owned = False
        try:
            before = stable('warmup')
            if policy == 'override':
                confirm()
            remote('echo %d >ifc_test' % ((7 if policy else 5) + int(direction == 'down')))
            owned = True
            for _ in range(21):
                time.sleep(.16)
                lease = sample('migration')
                if lease['samples'] and lease['migrated']:
                    break
            else:
                raise RuntimeError('no TCP sample')
            stop.set()
            thread.join()
            pair = lease['rows']
            check(pair[rev] == before[rev] and pair[direction]['slot'] != before[direction]['slot'],
                  'wrong TCP migration')

            windows = []
            if policy:
                exercise_policy(policy, direction, before, lease, sample, sender, receiver, chunk, target_kbps)
            else:
                def idle(phase, after):
                    last = None
                    for _ in range(12):
                        time.sleep(.13)
                        row = sample(phase)
                        check(row['epoch'] == lease['epoch'] and row['rows'] == pair and
                              row['qid'] == 3 and all((b['qid'], b['meter'], b['dpi']) == (3, 127, False)
                              for b in pair.values()), 'unstable TCP pair')
                        if row['samples'] <= after:
                            continue
                        after = row['samples']
                        if last and raw(last) == raw(row):
                            return row
                        last = row
                    raise RuntimeError('TCP counters did not settle')

                prior = idle('base', lease['samples'])
                for size in ((0,) if rate else (0, 80, 600, chunk)):
                    tx = socket_counts(sender)
                    rx = socket_counts(receiver)
                    for _ in range(80):
                        if size:
                            exchange(size)
                        else:
                            receiver.sendall(bytes(800))
                            receive(sender, bytes(800))
                    time.sleep(.15)
                    end = idle('ack' if not size else 'echo%d' % size, status()['samples'])
                    windows.append(delta(prior, end, 80 * size))
                    print(json.dumps(windows[-1]), flush=True)
                    tx_end, rx_end = socket_counts(sender), socket_counts(receiver)
                    data_packets = tx_end['tx_packets'] - tx['tx_packets']
                    received = rx_end['rx_packets'] - rx['rx_packets']
                    print(json.dumps(dict(data_packets=data_packets, received=received)), flush=True)
                    check(data_packets == received, 'echo segment mismatch')
                    check(tx_end['tx_bytes'] - tx['tx_bytes'] == rx_end['rx_bytes'] - rx['rx_bytes'] == 80 * size
                          and tx_end['retransmit_packets'] == tx['retransmit_packets'] and
                          rx_end['out_of_order_bytes'] == rx['out_of_order_bytes'], 'echo counter mismatch')
                    check_window(windows[-1], data_packets, timestamps)
                    prior = end
                if rate:
                    sockets = (sender, receiver)
                    initial = [socket_counts(sock) for sock in sockets]
                    counter = [0]
                    slow = threading.Event()
                    high = 0
                    low = 0

                    def stream():
                        buf = bytes(chunk)
                        try:
                            while not stop.is_set():
                                seq = (counter[0] // chunk).to_bytes(4, 'big') + buf[4:]
                                sender.sendall(seq)
                                receive(receiver, seq)
                                counter[0] += len(buf)
                                if slow.is_set():
                                    stop.wait(.003)
                                elif chunk == 1200:
                                    stop.wait(.00032)
                        except Exception as exc:
                            errors.append(exc)

                    stop.clear()
                    thread = threading.Thread(target=stream)
                    thread.start()
                    last = prior
                    overhead = 90 if timestamps else 78
                    for _ in range(28):
                        time.sleep(.12)
                        row = sample('slow' if slow.is_set() else 'fast')
                        check(row['epoch'] == lease['epoch'] and row['rows'] == pair and row['qid'] == 3,
                              'lost Q3 during rate calibration')
                        if row['samples'] == last['samples']:
                            continue
                        dt = (row['ms'] - last['ms']) & 0xffffffff
                        check(row['samples'] == last['samples'] + 1 and 500 <= dt <= 1250, 'sample gap')
                        octets = raw(row)[0] - raw(last)[0]
                        packets = raw(row)[1] - raw(last)[1]
                        kbps = int((octets - packets * overhead) * 8 / dt)
                        check(kbps >= 0, 'invalid TCP sample')
                        print(json.dumps(dict(dt=dt, kbps=kbps, octets=octets, packets=packets)), flush=True)
                        last = row
                        if not slow.is_set():
                            high = high + 1 if kbps >= 10000 else 0
                            if high >= 5:
                                slow.set()
                        else:
                            low = low + 1 if 0 < kbps <= 5000 else 0
                            if low >= 3:
                                break
                    stop.set()
                    thread.join()
                    check(high >= 5 and low >= 3, ('missing rate transition', high, low))
                    end = idle('drain', status()['samples'])
                    diffs = [{k: v - initial[i][k] for k, v in socket_counts(sock).items()}
                             for i, sock in enumerate(sockets)]
                    print(json.dumps(dict(sender=diffs[0], receiver=diffs[1], delivered=counter[0])), flush=True)
                    check(diffs[0]['tx_bytes'] == counter[0] == diffs[1]['rx_bytes'] and
                          not diffs[0]['retransmit_packets'] and not diffs[1]['out_of_order_bytes'],
                          'TCP retransmission, reordering or endpoint discrepancy')
                    windows.append(delta(prior, end, counter[0]))
                    print(json.dumps(windows[-1]), flush=True)
                    check(diffs[0]['tx_packets'] == diffs[1]['rx_packets'] == windows[-1]['packets'],
                          'packet count differs across endpoints or IFC')
                    check_window(windows[-1], diffs[0]['tx_packets'], timestamps)
            thread = start_echo()
            remote('echo 0 >ifc_test')
            owned = False
            after = stable('restored')
            if policy == 'override':
                confirm()
            check(after[rev] == before[rev] and after[direction]['slot'] != pair[direction]['slot']
                  and after[direction] != before[direction], 'TCP rebind not observed')
        finally:
            stop.set()
            thread.join()
            if owned:
                remote('echo 0 >ifc_test')
            last = status()
            check(not last['isolated'] and not last['active'] and not last['arming'] and
                  last['failures'] == base['failures'] and remote('devmem 0x1fb50200 32') == cfg, last)
        check(not errors, errors)
        print(json.dumps(dict(direction=direction, windows=windows, restored=True, passed=True)))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('direction', choices=('up', 'down'))
    p.add_argument('--server', type=int, default=47771, choices=range(47770, 47790), metavar='47770..47789')
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--policy', choices=('idle', 'pressure', 'game', 'override', 'threshold'), help='IFC3 policy with age disabled')
    mode.add_argument('--rate', action='store_true', help='measure a sustained high to low TCP transition')
    p.add_argument('--no-options', action='store_true', help='disable TCP options on these two Darwin sockets')
    p.add_argument('--chunk', type=int, choices=(512, 1200), default=1200)
    p.add_argument('--target-kbps', type=int, choices=(15400, 17000, 24000), default=15400)
    args = p.parse_args()
    if args.policy == 'threshold' and (args.target_kbps != 15400 or args.no_options or args.chunk != 1200):
        p.error('threshold requires the default socket profile and uses its own rates')
    if args.target_kbps > 20000 and args.policy != 'pressure':
        p.error('overload requires the 20 Mbps pressure profile')
    run(args.direction, args.server, args.rate, args.no_options, args.chunk, args.policy, args.target_kbps)
