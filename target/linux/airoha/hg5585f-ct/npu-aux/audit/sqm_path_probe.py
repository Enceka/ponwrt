"""Measure a routed UDP echo path between two macOS interfaces."""

import argparse
import collections
import json
import math
import socket
import struct
import sys
import threading
import time

# Darwin ip.h. Some Python builds omit the symbolic socket options.
IP_BOUND_IF = getattr(socket, 'IP_BOUND_IF', 25)
IP_RECVTOS = getattr(socket, 'IP_RECVTOS', 27)


def endpoint(interface, address, port):
    channel = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    channel.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, socket.if_nametoindex(interface))
    channel.bind((address, port))
    channel.settimeout(0.2)
    return channel


def measure(args):
    stop = threading.Event()
    peers = set()
    samples = []
    received = collections.Counter()
    with endpoint(args.wan, args.server, args.port) as server, endpoint(args.lan, args.client, 0) as client:
        client.setsockopt(socket.IPPROTO_IP, IP_RECVTOS, 1)
        client.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, args.client_tos)
        server.setsockopt(socket.IPPROTO_IP, IP_RECVTOS, 1)
        uplink = collections.Counter()

        def echo():
            while not stop.is_set():
                try:
                    packet, control, _, peer = server.recvmsg(256, 128)
                except socket.timeout:
                    continue
                if len(packet) != 12 or packet[:8] != b'sqmcheck' or peer[0] != args.nat:
                    continue
                peers.add(peer[0])
                sequence = struct.unpack('!I', packet[8:])[0]
                if sequence >= 100:
                    for level, kind, value in control:
                        if level == socket.IPPROTO_IP and kind in (IP_RECVTOS, socket.IP_TOS):
                            uplink[value[0]] += 1
                server.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, args.tos if sequence >= 100 else args.initial_tos)
                server.sendto(packet, peer)

        worker = threading.Thread(target=echo)
        worker.start()
        try:
            for sequence in range(100 + args.count):
                packet = b'sqmcheck' + struct.pack('!I', sequence)
                begin = time.monotonic()
                client.sendto(packet, (args.server, args.port))
                try:
                    while True:
                        remaining = begin + 0.2 - time.monotonic()
                        if remaining <= 0:
                            raise socket.timeout
                        client.settimeout(remaining)
                        reply, control, _, peer = client.recvmsg(256, 128)
                        if reply == packet and peer == (args.server, args.port):
                            break
                    if sequence >= 100:
                        samples.append((time.monotonic() - begin) * 1000)
                        for level, kind, value in control:
                            if level == socket.IPPROTO_IP and kind in (IP_RECVTOS, socket.IP_TOS):
                                received[value[0]] += 1
                except socket.timeout:
                    if not peers and sequence >= 4:
                        raise RuntimeError('Expected NAT peer did not reach the WAN socket')
                time.sleep(max(0, args.interval - (time.monotonic() - begin)))
        finally:
            stop.set()
            worker.join()
    samples.sort()
    if not samples:
        raise RuntimeError('No matching UDP responses')
    return dict(nat=sorted(peers), replies=len(samples), lost=args.count - len(samples),
                uplink_tos=dict(uplink), downlink_tos=dict(received),
                milliseconds={str(percent): round(samples[math.ceil(len(samples) * percent / 100) - 1], 3)
                                                for percent in (50, 95, 99)})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('wan', 'lan', 'server', 'client', 'nat'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--port', type=int, default=55339)
    parser.add_argument('--count', type=int, default=300)
    parser.add_argument('--interval', type=float, default=0.01)
    parser.add_argument('--tos', type=int, choices=range(256), default=0)
    parser.add_argument('--initial-tos', type=int, choices=range(256), default=0)
    parser.add_argument('--client-tos', type=int, choices=range(256), default=0)
    args = parser.parse_args()
    if sys.platform != 'darwin':
        parser.error('This probe uses macOS IP_BOUND_IF')
    if args.count < 1 or not 0 < args.port <= 65535 or not 0 <= args.interval < math.inf:
        parser.error('Invalid count, port or interval')
    print(json.dumps(measure(args)))
