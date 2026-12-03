#!/usr/bin/env python3
import ctypes
import os
from pathlib import Path
import re
import shlex
import socket
import struct
import subprocess
import tempfile
import unittest


PATCH = Path(__file__).resolve().parents[2] / "patches-6.18/998-04-net-airoha-revalidate-live-tcp-data-in-fin-state.patch"
SHIM = r"""
#include <arpa/inet.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint8_t u8;
#define AIROHA_FOE_IB1_BIND_PACKET_TYPE (7u << 25)
#define AIROHA_FOE_IB1_BIND_STATE (3u << 28)
#define AIROHA_FOE_IB1_BIND_UDP (1u << 30)
#define AIROHA_FOE_STATE_FIN 3
#define FIELD_GET(mask, value) (((value) & (mask)) >> __builtin_ctz(mask))
#define PPE_PKT_TYPE_IPV4_HNAPT 0
#define PPE_PKT_TYPE_IPV6_ROUTE_5T 5
#define AIROHA_PPE_RX_GEM_NONE 0xffff
#define ip_is_fragment(header) ((header)->frag_off & htons(0x3fff))
struct sk_buff {
    unsigned char *data;
    unsigned int len;
    unsigned int linear;
};
struct airoha_foe_entry {
    u32 ib1;
    struct {
        struct { u32 src_ip, dest_ip; u16 src_port, dest_port; } orig_tuple;
    } ipv4;
    struct { u32 src_ip[4], dest_ip[4]; u16 src_port, dest_port; } ipv6;
};
static void *skb_header_pointer(struct sk_buff *skb, unsigned int offset,
                                unsigned int length, void *buffer)
{
    if (offset > skb->len || length > skb->len - offset)
        return NULL;
    if (offset + length <= skb->linear)
        return skb->data + offset;
    memcpy(buffer, skb->data + offset, length);
    return buffer;
}
struct airoha_eth { bool is_7581; };
struct airoha_ppe { struct airoha_eth *eth; };
struct airoha_ppe_dev { void *priv; };
static bool airoha_is_7581(struct airoha_eth *eth) { return eth->is_7581; }
static unsigned int submitted;
static void airoha_ppe_check_skb_internal(struct airoha_ppe_dev *dev,
                                         struct sk_buff *skb, u16 hash,
                                         bool rx_wlan, bool fin_relearn)
{
    (void)dev;
    (void)skb;
    submitted = rx_wlan && fin_relearn ? hash + 1 : 0;
}
"""
WRAPPER = r"""
int valid(const unsigned char *data, unsigned int length,
          unsigned int linear, unsigned int type, unsigned int state, unsigned int udp)
{
    unsigned char storage[512] __attribute__((aligned(8)));
    struct sk_buff skb = { .data = storage + 2, .len = length, .linear = linear };
    struct airoha_foe_entry entry = { .ib1 = (type << 25) | (state << 28) | (udp << 30) };
    if (length > sizeof(storage) - 2)
        return -1;
    memcpy(skb.data, data, length);
    entry.ipv4.orig_tuple.src_ip = 0xc0000201;
    entry.ipv4.orig_tuple.dest_ip = 0xc6336402;
    entry.ipv4.orig_tuple.src_port = entry.ipv6.src_port = 50000;
    entry.ipv4.orig_tuple.dest_port = entry.ipv6.dest_port = 443;
    entry.ipv6.src_ip[0] = entry.ipv6.dest_ip[0] = 0x20010db8;
    entry.ipv6.src_ip[3] = 1;
    entry.ipv6.dest_ip[3] = 2;
    return airoha_ppe_fin_data_skb(&skb, &entry);
}
unsigned int event(unsigned int model, u8 reason, u16 gem, u16 hash)
{
    struct airoha_eth eth = { .is_7581 = model };
    struct airoha_ppe ppe = { .eth = &eth };
    struct airoha_ppe_dev dev = { .priv = &ppe };
    submitted = 0;
    airoha_ppe_check_skb_reason(&dev, NULL, hash, reason, gem);
    return submitted;
}
"""


def patched_function(name):
    added = "\n".join(line[1:] for line in PATCH.read_text().splitlines()
                      if line.startswith(("+", " ")) and not line.startswith("+++"))
    pattern = r"static (?:bool|void) " + name + r"\([^;]+?\)\n\{.*?\n\}"
    match = re.search(pattern, added, re.S)
    if not match:
        raise ValueError(f"missing complete patched function: {name}")
    return match.group(0)


def frame(version=4, payload=b"payload", flags=0x10, ip_options=b"", tcp_options=b""):
    tcp = struct.pack("!HHIIBBHHH", 50000, 443, 1, 1,
                      (5 + len(tcp_options) // 4) << 4, flags, 4096, 0, 0)
    body = tcp + tcp_options + payload
    if version == 4:
        network = struct.pack("!BBHHHBBH4s4s", 0x45 + len(ip_options) // 4, 0,
                              20 + len(ip_options) + len(body), 0, 0, 64, 6, 0,
                              socket.inet_aton("192.0.2.1"), socket.inet_aton("198.51.100.2"))
        protocol = 0x0800
    else:
        network = struct.pack("!IHBB16s16s", 6 << 28, len(body), 6, 64,
                              socket.inet_pton(socket.AF_INET6, "2001:db8::1"),
                              socket.inet_pton(socket.AF_INET6, "2001:db8::2"))
        protocol = 0x86dd
    return bytearray(b"\0" * 12 + struct.pack("!H", protocol) + network + ip_options + body)


class FinBackendTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch = tempfile.TemporaryDirectory(prefix="npu-fin-backend-")
        source = Path(cls.scratch.name) / "fin.c"
        library = Path(cls.scratch.name) / "fin.so"
        source.write_text(SHIM + patched_function("airoha_ppe_fin_data_skb") + "\n" +
                          patched_function("airoha_ppe_check_skb_reason") + WRAPPER)
        command = shlex.split(os.environ.get("CC", "cc"))
        subprocess.run(command + ["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-O2",
                                  "-fPIC", "-shared", str(source), "-o", str(library)], check=True)
        cls.library = ctypes.CDLL(str(library))
        cls.library.valid.argtypes = [ctypes.c_void_p] + [ctypes.c_uint] * 5
        cls.library.event.argtypes = [ctypes.c_uint, ctypes.c_uint8, ctypes.c_uint16, ctypes.c_uint16]
        cls.library.event.restype = ctypes.c_uint
        cls.evaluations = 0

    @classmethod
    def tearDownClass(cls):
        print(f"actual C packet parser: {cls.evaluations} evaluations")
        cls.scratch.cleanup()

    def check(self, packet, expected, version=4, entry_type=None, state=3, udp=False):
        if entry_type is None:
            entry_type = 0 if version == 4 else 5
        for linear in (0, 13, 14, 33, len(packet)):
            with self.subTest(length=len(packet), linear=linear, version=version, entry_type=entry_type):
                actual = self.library.valid(bytes(packet), len(packet), linear, entry_type, state, udp)
                type(self).evaluations += 1
                self.assertEqual(actual, int(expected))

    def test_payload_options_and_padding(self):
        for version in (4, 6):
            for payload_size in (1, 7, 128):
                for tcp_options in (b"", b"\x01" * 4, b"\x01" * 40):
                    packet = frame(version, b"x" * payload_size, tcp_options=tcp_options)
                    self.check(packet, True, version)
                    self.check(packet + b"padding", True, version)
            for options_size in (4, 40):
                self.check(frame(4, ip_options=b"\x01" * options_size), True)

    def test_tcp_flags(self):
        for version in (4, 6):
            for flags in range(256):
                expected = bool(flags & 0x10) and not flags & 0x07
                self.check(frame(version, flags=flags), expected, version)

    def test_truncation_and_ack_only(self):
        for version in (4, 6):
            packet = frame(version)
            for length in range(len(packet)):
                self.check(packet[:length], False, version)
            self.check(frame(version, payload=b""), False, version)
            self.check(frame(version, payload=b"") + b"padding", False, version)

    def test_wrong_tuple_and_type(self):
        for version in (4, 6):
            packet = frame(version)
            address_start, address_end = (26, 34) if version == 4 else (22, 54)
            transport = 34 if version == 4 else 54
            for offset in list(range(address_start, address_end)) + list(range(transport, transport + 4)):
                wrong = packet.copy()
                wrong[offset] ^= 1
                self.check(wrong, False, version)
            for entry_type in range(8):
                self.check(packet, entry_type == (0 if version == 4 else 5), version, entry_type)

    def test_invalid_headers(self):
        for version in (4, 6):
            packet = frame(version)
            transport = 34 if version == 4 else 54
            changes = [(12, 0x81), (13, 0), (14, 0)]
            changes += [(transport + 12, value << 4) for value in (0, 1, 4, 7, 15)]
            if version == 4:
                changes += [(14, 0x44), (23, 17), (20, 0x20), (21, 1),
                            (16, 0xff), (17, 19), (17, 20), (17, 39)]
            else:
                changes += [(20, protocol) for protocol in (0, 17, 43, 44, 60)]
                changes += [(18, 0xff), (18, 0), (19, 0), (19, 19)]
            for offset, value in changes:
                wrong = packet.copy()
                wrong[offset] = value
                if wrong == packet:
                    continue
                self.check(wrong, False, version)

    def test_reason_callback(self):
        for model in (0, 1):
            for reason in range(32):
                for gem in (0, 1, 0xfffe, 0xffff):
                    expected = 124 if model and reason == 0x10 and gem == 0xffff else 0
                    self.assertEqual(self.library.event(model, reason, gem, 123), expected)

    def test_hardware_state_and_protocol(self):
        for version in (4, 6):
            for state in range(4):
                for udp in (False, True):
                    self.check(frame(version), state == 3 and not udp, version, state=state, udp=udp)


if __name__ == "__main__":
    unittest.main(verbosity=2)
