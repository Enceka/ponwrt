#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

typedef uint32_t u32;
typedef uint16_t u16;
typedef uint8_t u8;
struct sk_buff { u8 data[64]; unsigned int len; };
struct airoha_foe_entry {
	u32 ib1;
	struct { struct { u32 src_ip, dest_ip, src_port, dest_port; } orig_tuple; u32 ib2; } ipv4;
	struct { u32 src_ip[4], dest_ip[4], src_port, dest_port, ib2; } ipv6;
};
struct airoha_flow_table_entry { u32 hash, type, dpi_epoch, slot_gen; struct airoha_foe_entry data; };
struct airoha_ppe { bool preserve_ecn; u32 audit_dpi_epoch; struct { u32 generation, owner; } slots[2]; };
struct file { struct airoha_ppe *private_data; };
struct airoha_foe_bridge { int unused; };
static struct airoha_flow_table_entry flow;
static struct airoha_foe_entry hardware;
static unsigned int retired, commits;
#define __user
#define ETH_HLEN 14
#define INET_DSCP_MASK 252
#define INET_ECN_MASK 3
#define INET_ECN_NOT_ECT 0
#define AIROHA_FOE_IB1_BIND_PACKET_TYPE (7U << 25)
#define AIROHA_FOE_IB1_BIND_UDP (1U << 30)
#define AIROHA_FOE_IB1_BIND_STATE (3U << 28)
#define AIROHA_FOE_IB2_DSCP (255U << 24)
#define AIROHA_FOE_STATE_BIND 2
#define AIROHA_PPE_SLOT_OWNER_INTRA 2
#define PPE_PKT_TYPE_BRIDGE 7
#define PPE_PKT_TYPE_IPV4_HNAPT 0
#define PPE_PKT_TYPE_IPV6_ROUTE_5T 5
#define FLOW_TYPE_L4 1
#define FLOW_TYPE_L2_SUBFLOW 2
#define FIELD_GET(mask, value) (((value) & (mask)) >> __builtin_ctz(mask))
#define FIELD_PREP(mask, value) ((u32)(value) << __builtin_ctz(mask))
#define READ_ONCE(value) (value)
#define WRITE_ONCE(dest, value) ((dest) = (value))
#define copy_from_user(dest, src, size) (!memcpy(dest, src, size))
#define spin_lock_bh(lock) ((void)0)
#define spin_unlock_bh(lock) ((void)0)
#define ip_is_fragment(ip) ((ip)->frag_off != 0)
#define ipv6_get_dsfield(ip) ((ntohl(*(u32 *)(void *)(ip)) >> 20) & 255)
#define skb_header_pointer(skb, off, size, buf) ((off) + (size) <= (skb)->len ? memcpy(buf, (skb)->data + (off), size) : NULL)
#define skb_copy_bits(skb, off, buf, size) (!skb_header_pointer(skb, off, size, buf))
#define airoha_ppe_foe_get_entry_locked(...) (&hardware)
#define airoha_intra_check(...) false
#define airoha_ppe_fin_data_skb(...) true
#define airoha_is_7581(eth) true
#define airoha_ppe_foe_get_entry_hash(...) 0
#define hlist_for_each_entry_safe(row, node, head, member) \
	for ((row) = &flow, (node) = NULL; (row) && !(node) && !index; (row) = NULL)
#define airoha_ppe_foe_remove_flow(...) assert(false)
#define airoha_ppe_foe_compare_entry(...) true
#define airoha_ppe_retire_binding(...) (retired++, 0)
#define airoha_ppe_foe_commit_entry(...) (assert(!sampled), commits++, 0)
#define airoha_ppe_verify_migration(...) ((void)0)
#define airoha_ppe_foe_set_bridge_addrs(...) ((void)br)
#define rhashtable_lookup_fast(...) NULL
#define airoha_ppe_foe_commit_subflow_entry(...) assert(false)
#include "bind.h"

static void check(bool v6, bool wlan, bool udp, bool enabled, u8 ds, int mismatch)
{
	struct airoha_ppe ppe = { .preserve_ecn = enabled, .audit_dpi_epoch = 4 };
	struct sk_buff skb = { .len = wlan ? ETH_HLEN : 0 };
	u16 ports[] = { htons(1234), htons(4040 + (mismatch == 1)) };
	u8 proto = (udp ^ (mismatch == 2)) ? IPPROTO_UDP : IPPROTO_TCP;
	u32 *ib2;

	commits = retired = 0;
	flow = (struct airoha_flow_table_entry){ .type = FLOW_TYPE_L4, .hash = 1, .slot_gen = 22 };
	flow.data.ib1 = (udp ? AIROHA_FOE_IB1_BIND_UDP : 0) | (1U << 28);
	if (v6) {
		struct ipv6hdr header = { .nexthdr = proto };
		u32 first = htonl((6U << 28) | ((u32)ds << 20));

		memcpy(&header, &first, sizeof(first));
		header.daddr.s6_addr32[3] = htonl(5 + (mismatch == 3));
		memcpy(skb.data + skb.len, &header, sizeof(header));
		skb.len += sizeof(header);
		flow.data.ib1 |= PPE_PKT_TYPE_IPV6_ROUTE_5T << 25;
		flow.data.ipv6.dest_ip[3] = 5;
		flow.data.ipv6.src_port = 1234;
		flow.data.ipv6.dest_port = 4040;
		ib2 = &flow.data.ipv6.ib2;
	} else {
		struct iphdr header = { .version = 4, .ihl = 5, .tos = ds, .protocol = proto,
					.daddr = htonl(5 + (mismatch == 3)) };

		memcpy(skb.data + skb.len, &header, sizeof(header));
		skb.len += sizeof(header);
		flow.data.ipv4.orig_tuple.dest_ip = 5;
		flow.data.ipv4.orig_tuple.src_port = 1234;
		flow.data.ipv4.orig_tuple.dest_port = 4040;
		ib2 = &flow.data.ipv4.ib2;
	}
	*ib2 = 0x40000042;
	memcpy(skb.data + skb.len, ports, sizeof(ports));
	skb.len += sizeof(ports) - (mismatch == 4);
	struct airoha_flow_table_entry saved = flow;
	airoha_ppe_foe_insert_entry(&ppe, &skb, 0, wlan, false);
	if (enabled && (ds & 3) && !mismatch) {
		assert(!commits && !retired && !memcmp(&saved, &flow, sizeof(flow)));
	} else {
		assert(commits == 1 && retired == 1 && !flow.hash);
		assert(FIELD_GET(AIROHA_FOE_IB1_BIND_STATE, flow.data.ib1) == AIROHA_FOE_STATE_BIND);
		assert(*ib2 == (mismatch ? 0x40000042 : ((u32)(ds & 252) << 24) | 0x42));
	}
}

int main(void)
{
	struct airoha_ppe ppe = {};
	struct file file = { &ppe };
	const char *bad[] = { "", "2", "yes", "01", "1x", "0\n\n" };

	assert(!ppe.preserve_ecn && preserve_ecn_write(&file, "1\n", 2, NULL) == 2);
	for (unsigned int index = 0; index < sizeof(bad) / sizeof(*bad); index++)
		assert(preserve_ecn_write(&file, bad[index], strlen(bad[index]), NULL) == -EINVAL);
	assert(ppe.preserve_ecn && preserve_ecn_write(&file, "0", 1, NULL) == 1 && !ppe.preserve_ecn);
	for (int flags = 0; flags < 16; flags++)
		for (int ds = 0; ds < 256; ds++)
			for (int mismatch = 0; mismatch < 5; mismatch++)
				check(flags & 1, flags & 2, flags & 4, flags & 8, ds, mismatch);
	puts("PASS strict debugfs writes and 20480 IPv4/IPv6 TCP/UDP Ethernet/WED bind cases");
}
