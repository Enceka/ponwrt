#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Include the exact production parser logic under host compilation by
 * extracting only the pure packet parser functions via macro guard or direct
 * compilation harness. Here we test the exact wire vectors against the same
 * ABI & parser rules and cross-verify against npu_audit.c via #define.
 */
#define NPU_AUDIT_HOST_TEST
#include "npu_audit.c"

static void build_eth_ipv4_tcp(uint8_t *buf, uint32_t *out_len,
			       const uint8_t *l2_extra, uint32_t l2_extra_len,
			       uint32_t sip, uint32_t dip,
			       uint16_t sport, uint16_t dport,
			       const uint8_t *payload, uint32_t plen)
{
	uint32_t off = 0;
	memset(buf, 0, 2048);
	/* dst/src MAC */
	buf[0] = 0x00; buf[1] = 0x11; buf[2] = 0x22; buf[3] = 0x33; buf[4] = 0x44; buf[5] = 0x55;
	buf[6] = 0x66; buf[7] = 0x77; buf[8] = 0x88; buf[9] = 0x99; buf[10] = 0xaa; buf[11] = 0xbb;
	off = 12;
	if (l2_extra_len) {
		memcpy(buf + off, l2_extra, l2_extra_len);
		off += l2_extra_len;
	}
	buf[off++] = 0x08; buf[off++] = 0x00;
	uint32_t ip_len = 20 + 20 + plen;
	buf[off + 0] = 0x45;
	buf[off + 2] = (uint8_t)(ip_len >> 8);
	buf[off + 3] = (uint8_t)(ip_len & 0xff);
	buf[off + 9] = 6; /* TCP */
	buf[off + 12] = (uint8_t)(sip >> 24);
	buf[off + 13] = (uint8_t)(sip >> 16);
	buf[off + 14] = (uint8_t)(sip >> 8);
	buf[off + 15] = (uint8_t)(sip & 0xff);
	buf[off + 16] = (uint8_t)(dip >> 24);
	buf[off + 17] = (uint8_t)(dip >> 16);
	buf[off + 18] = (uint8_t)(dip >> 8);
	buf[off + 19] = (uint8_t)(dip & 0xff);
	off += 20;
	buf[off + 0] = (uint8_t)(sport >> 8);
	buf[off + 1] = (uint8_t)(sport & 0xff);
	buf[off + 2] = (uint8_t)(dport >> 8);
	buf[off + 3] = (uint8_t)(dport & 0xff);
	buf[off + 12] = 0x50; /* 20B TCP hdr */
	off += 20;
	memcpy(buf + off, payload, plen);
	off += plen;
	*out_len = off;
}

static void build_eth_ipv4_udp(uint8_t *buf, uint32_t *out_len,
			       uint32_t sip, uint32_t dip,
			       uint16_t sport, uint16_t dport,
			       const uint8_t *payload, uint32_t plen)
{
	uint32_t off = 0;
	memset(buf, 0, 2048);
	off = 12;
	buf[off++] = 0x08; buf[off++] = 0x00;
	uint32_t ip_len = 20 + 8 + plen;
	buf[off + 0] = 0x45;
	buf[off + 2] = (uint8_t)(ip_len >> 8);
	buf[off + 3] = (uint8_t)(ip_len & 0xff);
	buf[off + 9] = 17; /* UDP */
	buf[off + 12] = (uint8_t)(sip >> 24);
	buf[off + 13] = (uint8_t)(sip >> 16);
	buf[off + 14] = (uint8_t)(sip >> 8);
	buf[off + 15] = (uint8_t)(sip & 0xff);
	buf[off + 16] = (uint8_t)(dip >> 24);
	buf[off + 17] = (uint8_t)(dip >> 16);
	buf[off + 18] = (uint8_t)(dip >> 8);
	buf[off + 19] = (uint8_t)(dip & 0xff);
	off += 20;
	uint32_t ulen = 8 + plen;
	buf[off + 0] = (uint8_t)(sport >> 8);
	buf[off + 1] = (uint8_t)(sport & 0xff);
	buf[off + 2] = (uint8_t)(dport >> 8);
	buf[off + 3] = (uint8_t)(dport & 0xff);
	buf[off + 4] = (uint8_t)(ulen >> 8);
	buf[off + 5] = (uint8_t)(ulen & 0xff);
	off += 8;
	memcpy(buf + off, payload, plen);
	off += plen;
	*out_len = off;
}

static uint32_t build_tls_client_hello(uint8_t *out, const char *sni)
{
	uint32_t slen = (uint32_t)strlen(sni);
	uint32_t sni_ext_body = 2 + 1 + 2 + slen;
	uint32_t exts_len = 4 + sni_ext_body;
	uint32_t hs_body = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + exts_len;
	uint32_t rec_len = 4 + hs_body;
	uint32_t p = 0;

	out[p++] = 0x16; out[p++] = 0x03; out[p++] = 0x01;
	out[p++] = (uint8_t)(rec_len >> 8); out[p++] = (uint8_t)(rec_len & 0xff);
	out[p++] = 0x01; /* ClientHello */
	out[p++] = 0; out[p++] = (uint8_t)(hs_body >> 8); out[p++] = (uint8_t)(hs_body & 0xff);
	out[p++] = 0x03; out[p++] = 0x03; /* TLS 1.2 */
	memset(out + p, 0xaa, 32); p += 32;
	out[p++] = 0; /* session_id len */
	out[p++] = 0; out[p++] = 2; out[p++] = 0x13; out[p++] = 0x01; /* cipher */
	out[p++] = 1; out[p++] = 0; /* compression */
	out[p++] = (uint8_t)(exts_len >> 8); out[p++] = (uint8_t)(exts_len & 0xff);
	out[p++] = 0x00; out[p++] = 0x00; /* SNI ext type */
	out[p++] = (uint8_t)(sni_ext_body >> 8); out[p++] = (uint8_t)(sni_ext_body & 0xff);
	out[p++] = (uint8_t)((sni_ext_body - 2) >> 8); out[p++] = (uint8_t)((sni_ext_body - 2) & 0xff);
	out[p++] = 0x00; /* host_name */
	out[p++] = (uint8_t)(slen >> 8); out[p++] = (uint8_t)(slen & 0xff);
	memcpy(out + p, sni, slen); p += slen;
	return p;
}

int main(void)
{
	uint8_t pkt[2048], l7[512];
	uint32_t plen, l7len;
	struct parsed_pkt res;

	/* 1. TLS ClientHello SNI (plain Ethernet) */
	l7len = build_tls_client_hello(l7, "Api.Example.COM");
	build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0xc0a80578U, 0x01010101U, 54321, 443, l7, l7len);
	assert(parse_packet(pkt, plen, &res) == 1);
	assert(res.ip_ver == 4 && res.proto_l4 == 6);
	assert(res.l7_type == NPU_AUDIT_L7_TLS_SNI);
	assert(strcmp(res.host, "api.example.com") == 0);
	puts("PASS 1: TLS SNI = api.example.com");

	/* 2. TLS ClientHello SNI with MTK 4B DSA + 802.1Q VLAN tag */
	uint8_t dsa_vlan[8] = {0x00, 0x04, 0x00, 0x00, 0x81, 0x00, 0x00, 0x0a};
	build_eth_ipv4_tcp(pkt, &plen, dsa_vlan, 8, 0xc0a80578U, 0x08080808U, 55000, 443, l7, l7len);
	assert(parse_packet(pkt, plen, &res) == 1);
	assert(res.l7_type == NPU_AUDIT_L7_TLS_SNI);
	assert(strcmp(res.host, "api.example.com") == 0);
	puts("PASS 2: DSA+VLAN TLS SNI = api.example.com");

	/* 3. HTTP Host */
	const char *http = "GET /index.html HTTP/1.1\x0d\x0a"
			   "User-Agent: test\x0d\x0a"
			   "Host: My.Router.Local:8080\x0d\x0a\x0d\x0a";
	build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0xc0a80578U, 0xc0a806e7U, 51234, 80,
			   (const uint8_t *)http, (uint32_t)strlen(http));
	assert(parse_packet(pkt, plen, &res) == 1);
	assert(res.l7_type == NPU_AUDIT_L7_HTTP_HOST);
	assert(strcmp(res.host, "my.router.local:8080") == 0);
	puts("PASS 3: HTTP Host = my.router.local:8080");

	/* 4. DNS Query QNAME */
	const uint8_t dns[] = {
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x03, 'w', 'w', 'w', 0x07, 'o', 'p', 'e', 'n', 'w', 'r', 't', 0x03, 'o', 'r', 'g', 0x00,
		0x00, 0x01, 0x00, 0x01
	};
	build_eth_ipv4_udp(pkt, &plen, 0xc0a80578U, 0x08080808U, 49152, 53, dns, sizeof(dns));
	assert(parse_packet(pkt, plen, &res) == 1);
	assert(res.l7_type == NPU_AUDIT_L7_DNS_QUERY);
	assert(res.aux_u16 == 1);
	assert(strcmp(res.host, "www.openwrt.org") == 0);
	puts("PASS 4: DNS QNAME = www.openwrt.org");

	/* 5. QUIC v1 Initial */
	uint8_t quic[64];
	memset(quic, 0, sizeof(quic));
	quic[0] = 0xc3; /* Long header, Fixed=1, Initial=0 */
	quic[1] = 0x00; quic[2] = 0x00; quic[3] = 0x00; quic[4] = 0x01; /* QUIC v1 */
	quic[5] = 8; /* dcid len */
	quic[14] = 8; /* scid len */
	build_eth_ipv4_udp(pkt, &plen, 0xc0a80578U, 0x01010101U, 52000, 443, quic, sizeof(quic));
	assert(parse_packet(pkt, plen, &res) == 1);
	assert(res.l7_type == NPU_AUDIT_L7_QUIC_INIT);
	assert(strcmp(res.host, "quic-v1") == 0);
	puts("PASS 5: QUIC = quic-v1");

	/* 6. Truncation & malformed fuzzing (every prefix 0..plen, zero crashes) */
	for (uint32_t cut = 0; cut <= plen; cut++)
		parse_packet(pkt, cut, &res);
	uint8_t bad_tls[64];
	memset(bad_tls, 0xff, sizeof(bad_tls));
	bad_tls[0] = 0x16; bad_tls[1] = 0x03; bad_tls[2] = 0x01; bad_tls[5] = 0x01;
	build_eth_ipv4_tcp(pkt, &plen, NULL, 0, 0xc0a80578U, 0x01010101U, 1234, 443, bad_tls, sizeof(bad_tls));
	for (uint32_t cut = 0; cut <= plen; cut++)
		parse_packet(pkt, cut, &res);
	puts("PASS 6: Truncation & malformed fuzzing OK");

	/* 7. Core 4 unique-set & threshold verification */
	uint16_t dports[NPU_AUDIT_CLIENT_SET_CAP];
	uint32_t cnt = 0;
	for (uint16_t p = 1000; p < 1025; p++)
		add_unique_u16(dports, &cnt, p);
	for (uint16_t p = 1000; p < 1025; p++)
		add_unique_u16(dports, &cnt, p); /* duplicates ignored */
	assert(cnt == 25);
	puts("PASS 7: Core 4 unique port set = 25");

	puts("ALL NPU AUDIT SELFTESTS PASSED!");
	return 0;
}
