#ifndef NPU_AUDIT_HOST_TEST
#include "../npu_aux.h"
#endif
#include "npu_audit_abi.h"

#define NPU_AUX_CMD_STOP	2U
#define FE_BASE			0x1fb50000U
#define QDMA0_BASE		(FE_BASE + 0x4000U)
#define QDMA1_BASE		(FE_BASE + 0x6000U)
#define RX16_RING_OFF		0x0e00U
#define QDMA_DESC_DONE		0x80000000U
#define QDMA_DESC_MORE		0x20000000U
#define PPE1_BASE		(FE_BASE + 0x0c00U)
#define PPE2_BASE		(FE_BASE + 0x1c00U)
#define PPE_TB_BASE_OFF		0x0220U
#define PPE_RAM_CTRL_OFF	0x031cU
#define PPE_RAM_ENTRY_OFF	0x0320U
#define AIROHA_FOE_DPI_BIT	0x00000080U
#define NPU_CYCLES_PER_MS	880000U
#define NPU_CYCLES_PER_US	880U

/* GDM MIB bases (from airoha_regs.h) */
#define GDM_MIB_BASE_1		0x0500U
#define GDM_MIB_BASE_2		0x1500U
#define GDM_MIB_BASE_3		0x1100U
#define GDM_MIB_BASE_4		0x2500U

struct qdma_rx_desc {
	uint32_t tcp_ts_reply;
	uint32_t ctrl;
	uint32_t addr;
	uint32_t data;
	uint32_t msg0;
	uint32_t msg1;
	uint32_t msg2;
	uint32_t msg3;
};

struct rx16_ring_ctx {
	uint32_t qdma_base;
	uint32_t desc_phys;
	uint32_t buf_phys;
	uint32_t ndesc;
	uint32_t cpu_idx;
	uint32_t tail_idx;
	uint32_t active;
	uint32_t in_sg;
};

struct parsed_pkt {
	uint8_t ip_ver;
	uint8_t proto_l4;
	uint8_t l7_type;
	uint8_t pad;
	uint32_t src_ip[4];
	uint32_t dst_ip[4];
	uint16_t src_port;
	uint16_t dst_port;
	uint16_t aux_u16;
	uint16_t host_len;
	char host[96];
};

#ifndef NPU_AUDIT_HOST_TEST
static inline void mem_fence(void)
{
	__asm__ volatile("fence iorw, iorw" ::: "memory");
}

static inline uint32_t rd32(uint32_t addr)
{
	return *(volatile uint32_t *)addr;
}

static inline void wr32(uint32_t addr, uint32_t val)
{
	*(volatile uint32_t *)addr = val;
}

static inline uint32_t rd_mcycle(void)
{
	uint32_t v;

	__asm__ volatile("csrr %0, mcycle" : "=r"(v));
	return v;
}

static inline uint32_t phys_to_uncached(uint32_t phys)
{
	return 0x40000000U | (phys & 0x3fffffffU);
}
#endif

static inline uint16_t rd_be16(const volatile uint8_t *p)
{
	return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static inline uint32_t rd_be32(const volatile uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline int is_ascii_host_char(uint8_t c)
{
	if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	    (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' ||
	    c == ':')
		return 1;
	return 0;
}

static inline uint8_t ascii_lower(uint8_t c)
{
	if (c >= 'A' && c <= 'Z')
		return (uint8_t)(c + ('a' - 'A'));
	return c;
}

static void zero_mem32(volatile uint32_t *dst, uint32_t words)
{
	for (uint32_t i = 0; i < words; i++)
		dst[i] = 0;
}

/* ---------- L7 Parsers (all strictly bounds-checked, zero libc) ---------- */

static uint16_t parse_tls_sni(const volatile uint8_t *p, uint32_t len,
			      char *out, uint32_t cap)
{
	uint32_t off, hs_len, ext_end;

	/* TLS record header (5B) + Handshake header (4B) + ClientHello fixed (34B) */
	if (len < 44)
		return 0;
	if (p[0] != 0x16 || p[1] != 0x03 || p[2] > 0x04)
		return 0;
	if (p[5] != 0x01) /* ClientHello */
		return 0;

	hs_len = ((uint32_t)p[6] << 16) | ((uint32_t)p[7] << 8) | p[8];
	if (hs_len < 38)
		return 0;
	off = 9;
	/* client_version(2) + random(32) */
	off += 34;
	if (off >= len)
		return 0;
	/* session_id */
	uint32_t sid_len = p[off++];
	if (sid_len > 32 || off + sid_len + 2 > len)
		return 0;
	off += sid_len;
	/* cipher_suites */
	uint32_t cs_len = rd_be16(p + off);
	off += 2;
	if (cs_len == 0 || (cs_len & 1) || off + cs_len + 1 > len)
		return 0;
	off += cs_len;
	/* compression_methods */
	uint32_t cm_len = p[off++];
	if (cm_len == 0 || off + cm_len + 2 > len)
		return 0;
	off += cm_len;
	/* extensions */
	uint32_t ext_len = rd_be16(p + off);
	off += 2;
	ext_end = off + ext_len;
	if (ext_end > len)
		ext_end = len;

	for (uint32_t iter = 0; iter < 64 && off + 4 <= ext_end; iter++) {
		uint16_t etype = rd_be16(p + off);
		uint16_t elen = rd_be16(p + off + 2);
		off += 4;
		if (off + elen > ext_end)
			break;
		if (etype == 0x0000 && elen >= 5) {
			uint32_t list_len = rd_be16(p + off);
			uint32_t pos = off + 2;
			uint32_t end = pos + list_len;
			if (end > off + elen)
				end = off + elen;
			if (pos + 3 <= end && p[pos] == 0x00) {
				uint16_t nlen = rd_be16(p + pos + 1);
				pos += 3;
				if (nlen > 0 && pos + nlen <= end) {
					uint16_t out_len = 0;
					for (uint32_t i = 0; i < nlen && (uint32_t)out_len + 1U < cap; i++) {
						uint8_t c = p[pos + i];
						if (!is_ascii_host_char(c))
							return 0;
						out[out_len++] = (char)ascii_lower(c);
					}
					out[out_len] = 0;
					return out_len;
				}
			}
		}
		off += elen;
	}
	return 0;
}

static uint16_t parse_http_host(const volatile uint8_t *p, uint32_t len,
				char *out, uint32_t cap)
{
	uint32_t w0;

	if (len < 16)
		return 0;
	w0 = rd_be32(p);
	/* GET , POST, HEAD, PUT , DELE, PATC, OPTI, CONN */
	if (w0 != 0x47455420U && w0 != 0x504f5354U && w0 != 0x48454144U &&
	    w0 != 0x50555420U && w0 != 0x44454c45U && w0 != 0x50415443U &&
	    w0 != 0x4f505449U && w0 != 0x434f4e4eU)
		return 0;

	uint32_t scan_lim = len > 512 ? 512 : len;
	for (uint32_t i = 4; i + 7 < scan_lim; i++) {
		if (p[i] == 0x0a &&
		    ascii_lower(p[i + 1]) == 'h' &&
		    ascii_lower(p[i + 2]) == 'o' &&
		    ascii_lower(p[i + 3]) == 's' &&
		    ascii_lower(p[i + 4]) == 't' &&
		    p[i + 5] == ':') {
			uint32_t pos = i + 6;
			while (pos < scan_lim && (p[pos] == ' ' || p[pos] == 0x09))
				pos++;
			uint16_t out_len = 0;
			while (pos < scan_lim && p[pos] != 0x0d && p[pos] != 0x0a &&
			       (uint32_t)out_len + 1U < cap) {
				uint8_t c = p[pos++];
				if (c == ' ' || c == 0x09)
					break;
				if (!is_ascii_host_char(c))
					return 0;
				out[out_len++] = (char)ascii_lower(c);
			}
			out[out_len] = 0;
			return out_len;
		}
		/* Stop at end of HTTP headers */
		if (p[i] == 0x0d && i + 3 < scan_lim &&
		    p[i + 1] == 0x0a && p[i + 2] == 0x0d && p[i + 3] == 0x0a)
			break;
	}
	return 0;
}

static uint16_t parse_dns_qname(const volatile uint8_t *p, uint32_t len,
				char *out, uint32_t cap, uint16_t *qtype_out)
{
	if (len < 17)
		return 0;
	/* QR=0 (query), OPCODE=0, QDCOUNT>=1 */
	if ((p[2] & 0xf8) != 0)
		return 0;
	uint16_t qdcount = rd_be16(p + 4);
	if (qdcount == 0 || qdcount > 8)
		return 0;

	uint32_t off = 12;
	uint16_t out_len = 0;
	for (uint32_t labels = 0; labels < 16 && off < len; labels++) {
		uint8_t llen = p[off++];
		if (llen == 0) {
			if (off + 2 <= len && qtype_out)
				*qtype_out = rd_be16(p + off);
			out[out_len] = 0;
			return out_len;
		}
		if ((llen & 0xc0) || llen > 63 || off + llen > len)
			return 0;
		if (out_len > 0 && (uint32_t)out_len + 1U < cap)
			out[out_len++] = '.';
		for (uint32_t i = 0; i < llen; i++) {
			uint8_t c = p[off++];
			if ((uint32_t)out_len + 1U < cap)
				out[out_len++] = is_ascii_host_char(c) ?
						 (char)ascii_lower(c) : '?';
		}
	}
	return 0;
}

static uint16_t parse_quic_init(const volatile uint8_t *p, uint32_t len,
				char *out, uint32_t cap, uint16_t *ver_out)
{
	/* QUIC v1/v2 Initial long header: Form=1 (0x80), Fixed=1 (0x40) */
	if (len < 20)
		return 0;
	if ((p[0] & 0xc0) != 0xc0)
		return 0;
	uint32_t ver = rd_be32(p + 1);
	if (ver != 0x00000001U && ver != 0x6b3343cfU && (ver & 0xffffff00U) != 0xff000000U)
		return 0;
	if (ver == 0x00000001U && ((p[0] & 0x30) != 0x00)) /* v1 Initial = type 0 */
		return 0;
	if (ver == 0x6b3343cfU && ((p[0] & 0x30) != 0x10)) /* v2 Initial = type 1 */
		return 0;
	uint8_t dcid_len = p[5];
	if (dcid_len > 20 || 6U + dcid_len + 1U > len)
		return 0;
	uint8_t scid_len = p[6U + dcid_len];
	if (scid_len > 20 || 7U + dcid_len + scid_len > len)
		return 0;

	if (ver_out)
		*ver_out = (uint16_t)(ver & 0xffffU);
	if (cap >= 12) {
		out[0] = 'q'; out[1] = 'u'; out[2] = 'i'; out[3] = 'c';
		out[4] = '-'; out[5] = 'v';
		out[6] = (ver == 0x6b3343cfU) ? '2' : '1';
		out[7] = 0;
		return 7;
	}
	return 0;
}

/* ---------- L2/L3/L4 + L7 Packet Decoder ---------- */

static int parse_packet(const volatile uint8_t *pkt, uint32_t len,
			struct parsed_pkt *out)
{
	uint32_t off = 12;
	uint16_t etype;

	out->ip_ver = 0;
	out->proto_l4 = 0;
	out->l7_type = NPU_AUDIT_L7_NONE;
	out->src_port = 0;
	out->dst_port = 0;
	out->aux_u16 = 0;
	out->host_len = 0;
	out->host[0] = 0;
	for (uint32_t i = 0; i < 4; i++) {
		out->src_ip[i] = 0;
		out->dst_ip[i] = 0;
	}

	if (len < 34)
		return 0;

	etype = rd_be16(pkt + off);
	/* Skip optional 4-byte MTK DSA special tag (eth0 switch port) */
	if (etype != 0x0800 && etype != 0x86dd &&
	    etype != 0x8100 && etype != 0x88a8 && etype != 0x8864) {
		if (off + 6 <= len) {
			uint16_t next_et = rd_be16(pkt + off + 4);
			if (next_et == 0x0800 || next_et == 0x86dd ||
			    next_et == 0x8100 || next_et == 0x88a8 ||
			    next_et == 0x8864) {
				off += 4;
				etype = next_et;
			}
		}
	}

	/* Skip up to 2 VLAN tags */
	for (uint32_t v = 0; v < 2 && (etype == 0x8100 || etype == 0x88a8); v++) {
		off += 4;
		if (off + 2 > len)
			return 0;
		etype = rd_be16(pkt + off);
	}
	off += 2;

	/* Skip PPPoE session header (8 bytes) */
	if (etype == 0x8864) {
		if (off + 8 > len)
			return 0;
		uint16_t ppp_proto = rd_be16(pkt + off + 6);
		off += 8;
		if (ppp_proto == 0x0021)
			etype = 0x0800;
		else if (ppp_proto == 0x0057)
			etype = 0x86dd;
		else
			return 0;
	}

	uint32_t l4_off = 0, l3_end = len;
	if (etype == 0x0800) {
		if (off + 20 > len)
			return 0;
		if ((pkt[off] >> 4) != 4)
			return 0;
		uint32_t ihl = (uint32_t)(pkt[off] & 0x0f) * 4U;
		if (ihl < 20 || off + ihl > len)
			return 0;
		uint32_t tot_len = rd_be16(pkt + off + 2);
		if (tot_len >= ihl && off + tot_len <= len)
			l3_end = off + tot_len;
		out->ip_ver = 4;
		out->proto_l4 = pkt[off + 9];
		out->src_ip[0] = rd_be32(pkt + off + 12);
		out->dst_ip[0] = rd_be32(pkt + off + 16);
		l4_off = off + ihl;
	} else if (etype == 0x86dd) {
		if (off + 40 > len)
			return 0;
		if ((pkt[off] >> 4) != 6)
			return 0;
		uint32_t plen = rd_be16(pkt + off + 4);
		if (off + 40 + plen <= len)
			l3_end = off + 40 + plen;
		out->ip_ver = 6;
		out->proto_l4 = pkt[off + 6];
		for (uint32_t i = 0; i < 4; i++) {
			out->src_ip[i] = rd_be32(pkt + off + 8 + i * 4);
			out->dst_ip[i] = rd_be32(pkt + off + 24 + i * 4);
		}
		l4_off = off + 40;
	} else {
		return 0;
	}

	uint32_t app_off = 0, app_len = 0;
	if (out->proto_l4 == 6) {
		if (l4_off + 20 > l3_end)
			return 1;
		out->src_port = rd_be16(pkt + l4_off);
		out->dst_port = rd_be16(pkt + l4_off + 2);
		uint32_t doff = (uint32_t)(pkt[l4_off + 12] >> 4) * 4U;
		if (doff < 20 || l4_off + doff > l3_end)
			return 1;
		app_off = l4_off + doff;
		app_len = l3_end - app_off;
		if (app_len > 0) {
			uint16_t n = parse_tls_sni(pkt + app_off, app_len,
						   out->host, sizeof(out->host));
			if (n > 0) {
				out->l7_type = NPU_AUDIT_L7_TLS_SNI;
				out->host_len = n;
				return 1;
			}
			n = parse_http_host(pkt + app_off, app_len,
					    out->host, sizeof(out->host));
			if (n > 0) {
				out->l7_type = NPU_AUDIT_L7_HTTP_HOST;
				out->host_len = n;
				return 1;
			}
		}
	} else if (out->proto_l4 == 17) {
		if (l4_off + 8 > l3_end)
			return 1;
		out->src_port = rd_be16(pkt + l4_off);
		out->dst_port = rd_be16(pkt + l4_off + 2);
		uint32_t ulen = rd_be16(pkt + l4_off + 4);
		if (ulen >= 8 && l4_off + ulen <= l3_end)
			app_len = ulen - 8;
		else
			app_len = l3_end - (l4_off + 8);
		app_off = l4_off + 8;
		if (app_len > 0) {
			if (out->dst_port == 53 || out->src_port == 53) {
				uint16_t qtype = 0;
				uint16_t n = parse_dns_qname(pkt + app_off, app_len,
							     out->host, sizeof(out->host),
							     &qtype);
				if (n > 0) {
					out->l7_type = NPU_AUDIT_L7_DNS_QUERY;
					out->aux_u16 = qtype;
					out->host_len = n;
					return 1;
				}
			}
			if (out->dst_port == 443 || out->dst_port == 8443) {
				uint16_t qver = 0;
				uint16_t n = parse_quic_init(pkt + app_off, app_len,
							     out->host, sizeof(out->host),
							     &qver);
				if (n > 0) {
					out->l7_type = NPU_AUDIT_L7_QUIC_INIT;
					out->aux_u16 = qver;
					out->host_len = n;
					return 1;
				}
			}
		}
	}

	return 1;
}

/* ---------- Core 5: PPE FOE DPI Auto-Clear with Peterson Lock ---------- */

#ifndef NPU_AUDIT_HOST_TEST
static int sram_lock_acquire(volatile struct npu_audit_sram_lock *lock)
{
	uint32_t start = rd_mcycle();

	lock->npu_want = 1;
	mem_fence();
	lock->turn = 0;
	mem_fence();

	while (lock->arm_want && lock->turn == 0) {
		if ((uint32_t)(rd_mcycle() - start) > 500U * NPU_CYCLES_PER_US) {
			lock->npu_want = 0;
			mem_fence();
			return 0;
		}
	}
	return 1;
}

static void sram_lock_release(volatile struct npu_audit_sram_lock *lock)
{
	mem_fence();
	lock->npu_want = 0;
	mem_fence();
}

static int ppe_ram_wait(uint32_t ctrl_reg)
{
	for (uint32_t i = 0; i < 4000; i++) {
		if (rd32(ctrl_reg) & 0x80000000U)
			return 1;
	}
	return 0;
}

static int clear_foe_dpi_bit(uint32_t foe_hash, uint32_t foe_dram_base,
			     volatile struct npu_audit_sram_lock *lock,
			     volatile struct npu_audit_stats *stats)
{
	if (foe_hash >= NPU_AUDIT_FOE_MAX)
		return 0;

	if (foe_hash >= NPU_AUDIT_FOE_SRAM_MAX) {
		/* DRAM FOE entry: directly clear word[10] bit 7 */
		if (!foe_dram_base)
			return 0;
		uint32_t entry_addr = phys_to_uncached(foe_dram_base + foe_hash * 80U);
		uint32_t ib1 = rd32(entry_addr);
		if (((ib1 >> 28) & 3U) != 2U)
			return 0;
		uint32_t w10 = rd32(entry_addr + 40U);
		if (!(w10 & AIROHA_FOE_DPI_BIT))
			return 1;
		wr32(entry_addr + 40U, w10 & ~AIROHA_FOE_DPI_BIT);
		mem_fence();
		stats->dpi_clears_ok++;
		stats->dpi_clears_dram++;
		return 1;
	}

	/* SRAM FOE entry: serialize against ARM64 ppe_lock via Peterson lock */
	if (!sram_lock_acquire(lock)) {
		stats->dpi_clear_busy++;
		return 0;
	}

	uint32_t ppe_base = foe_hash < 8192U ? PPE1_BASE : PPE2_BASE;
	uint32_t ctrl_reg = ppe_base + PPE_RAM_CTRL_OFF;
	uint32_t entry_reg = ppe_base + PPE_RAM_ENTRY_OFF;
	uint32_t words[20];
	int cleared = 0;

	wr32(ctrl_reg, (foe_hash << 8) | 1U);
	if (ppe_ram_wait(ctrl_reg)) {
		for (uint32_t i = 0; i < 20; i++)
			words[i] = rd32(entry_reg + i * 4U);
		if (((words[0] >> 28) & 3U) == 2U) {
			if (words[10] & AIROHA_FOE_DPI_BIT) {
				words[10] &= ~AIROHA_FOE_DPI_BIT;
				for (uint32_t i = 0; i < 20; i++)
					wr32(entry_reg + i * 4U, words[i]);
				mem_fence();
				wr32(ctrl_reg, (foe_hash << 8) | 3U);
				if (ppe_ram_wait(ctrl_reg)) {
					cleared = 1;
					/* Keep coherent DRAM shadow aligned */
					if (foe_dram_base) {
						uint32_t sh = phys_to_uncached(foe_dram_base + foe_hash * 80U);
						wr32(sh + 40U, words[10]);
					}
					stats->dpi_clears_ok++;
					stats->dpi_clears_sram++;
				}
			} else {
				cleared = 1;
			}
		}
	}

	sram_lock_release(lock);
	return cleared;
}

/* ---------- Core 5: Exclusive QDMA RX16 Polling & L7 DPI Engine ---------- */

static int init_rx16_ctx(struct rx16_ring_ctx *ctx, uint32_t qdma_base,
			 uint32_t expected_desc_phys, uint32_t expected_buf_phys,
			 uint32_t expected_ndesc)
{
	uint32_t base = rd32(qdma_base + RX16_RING_OFF);
	uint32_t size = rd32(qdma_base + RX16_RING_OFF + 4U) & 0xffffU;
	uint32_t cpu = rd32(qdma_base + RX16_RING_OFF + 8U) & 0xffffU;

	ctx->active = 0;
	if (base != expected_desc_phys || size != expected_ndesc || cpu >= expected_ndesc)
		return 0;

	/* Verify RX16 IRQ bits remain masked in all 4 IRQ banks */
	for (uint32_t bank = 0; bank < 4; bank++) {
		uint32_t irq_base = qdma_base + 0x740U + bank * 32U;
		uint32_t en2 = rd32(irq_base);
		uint32_t en3 = rd32(irq_base + 4U);
		if ((en2 & 0x00010001U) || (en3 & 0x00010000U))
			return 0;
	}

	ctx->qdma_base = qdma_base;
	ctx->desc_phys = expected_desc_phys;
	ctx->buf_phys = expected_buf_phys;
	ctx->ndesc = expected_ndesc;
	ctx->cpu_idx = cpu;
	ctx->tail_idx = (cpu + 1U) % expected_ndesc;
	ctx->active = 1;
	ctx->in_sg = 0;
	return 1;
}

static void emit_l7_event(volatile struct npu_audit_ring_meta *rings,
			  volatile struct npu_audit_l7_event *ev_ring,
			  uint32_t ts_ms, uint16_t qdma_id, uint16_t foe_hash,
			  uint8_t crsn, uint8_t sport, uint16_t pkt_len,
			  uint8_t dpi_cleared, const struct parsed_pkt *pkt)
{
	uint32_t widx = rings->l7_write_idx;
	uint32_t slot_idx = widx % NPU_AUDIT_L7_CAP;
	volatile struct npu_audit_l7_event *ev = &ev_ring[slot_idx];

	if ((uint32_t)(widx - rings->l7_read_idx) >= NPU_AUDIT_L7_CAP)
		rings->l7_overflow++;

	ev->seq = widx + 1U;
	ev->ts_ms = ts_ms;
	ev->qdma_id = qdma_id;
	ev->foe_hash = foe_hash;
	ev->crsn = crsn;
	ev->sport = sport;
	ev->proto_l4 = pkt->proto_l4;
	ev->l7_type = pkt->l7_type;
	ev->pkt_len = pkt_len;
	ev->ip_ver = pkt->ip_ver;
	ev->dpi_cleared = dpi_cleared;
	ev->flags = 0;
	for (uint32_t i = 0; i < 4; i++) {
		ev->src_ip[i] = pkt->src_ip[i];
		ev->dst_ip[i] = pkt->dst_ip[i];
	}
	ev->src_port = pkt->src_port;
	ev->dst_port = pkt->dst_port;
	ev->aux_u16 = pkt->aux_u16;
	ev->host_len = pkt->host_len;
	for (uint32_t i = 0; i < 96; i++)
		ev->host[i] = pkt->host[i];

	mem_fence();
	rings->l7_write_idx = widx + 1U;
	mem_fence();
}

static uint32_t poll_rx16_ring(struct rx16_ring_ctx *ctx, uint16_t qdma_id,
			       uint32_t ts_ms, uint32_t max_sample_pkts,
			       uint32_t foe_dram_base,
			       volatile struct npu_audit_sram_lock *lock,
			       volatile struct npu_audit_stats *stats,
			       volatile struct npu_audit_ring_meta *rings,
			       volatile struct npu_audit_l7_event *ev_ring,
			       volatile uint8_t *foe_pkt_cnt,
			       volatile uint16_t *foe_sig,
			       int draining)
{
	if (!ctx->active)
		return 0;

	volatile struct qdma_rx_desc *descs =
		(volatile struct qdma_rx_desc *)phys_to_uncached(ctx->desc_phys);
	uint32_t handled = 0;

	while (handled < 32U) {
		uint32_t tail = ctx->tail_idx;
		uint32_t ctrl = descs[tail].ctrl;
		if (!(ctrl & QDMA_DESC_DONE))
			break;

		uint32_t pkt_len = ctrl & 0xffffU;
		uint32_t msg1 = descs[tail].msg1;
		uint32_t addr = descs[tail].addr;
		uint32_t is_cont = ctx->in_sg;
		ctx->in_sg = (ctrl & QDMA_DESC_MORE) ? 1U : 0U;

		uint8_t crsn = (uint8_t)((msg1 >> 16) & 0x1fU);
		uint8_t sport = (uint8_t)((msg1 >> 21) & 0x1fU);
		uint16_t foe_hash = (uint16_t)(msg1 & 0xffffU);

		if (!is_cont)
			stats->rx16_pkts++;

		if (!draining && !is_cont && crsn == 0x1bU && addr >= ctx->buf_phys &&
		    addr < ctx->buf_phys + ctx->ndesc * NPU_AUDIT_RX_BUF_SIZE) {
			stats->rx16_crsn_dpi++;

			uint32_t scan_len = pkt_len;
			if (scan_len > NPU_AUDIT_RX_BUF_SIZE)
				scan_len = NPU_AUDIT_RX_BUF_SIZE;

			struct parsed_pkt pkt;
			const volatile uint8_t *buf =
				(const volatile uint8_t *)phys_to_uncached(addr);
			int parsed = parse_packet(buf, scan_len, &pkt);

			uint16_t sig = (uint16_t)((pkt.src_port ^ pkt.dst_port ^
						   (pkt.dst_ip[0] & 0xffffU)) | 1U);
			uint8_t state = 0;
			if (foe_hash < NPU_AUDIT_FOE_MAX) {
				if (foe_sig[foe_hash] != sig) {
					foe_sig[foe_hash] = sig;
					foe_pkt_cnt[foe_hash] = 0;
				}
				state = foe_pkt_cnt[foe_hash];
			}

			uint8_t cnt = state & 0x7fU;
			uint8_t emitted = state & 0x80U;
			if (cnt < 0x7fU)
				cnt++;

			uint8_t cleared = 0;
			int should_clear = (pkt.l7_type != NPU_AUDIT_L7_NONE) ||
					   (cnt >= max_sample_pkts);
			if (should_clear && foe_hash < NPU_AUDIT_FOE_MAX)
				cleared = (uint8_t)clear_foe_dpi_bit(foe_hash,
								     foe_dram_base,
								     lock, stats);

			if (pkt.l7_type != NPU_AUDIT_L7_NONE) {
				if (pkt.l7_type == NPU_AUDIT_L7_TLS_SNI)
					stats->l7_tls++;
				else if (pkt.l7_type == NPU_AUDIT_L7_HTTP_HOST)
					stats->l7_http++;
				else if (pkt.l7_type == NPU_AUDIT_L7_DNS_QUERY)
					stats->l7_dns++;
				else if (pkt.l7_type == NPU_AUDIT_L7_QUIC_INIT)
					stats->l7_quic++;
				if (!emitted) {
					emit_l7_event(rings, ev_ring, ts_ms, qdma_id,
						      foe_hash, crsn, sport,
						      (uint16_t)pkt_len, cleared, &pkt);
					emitted = 0x80U;
				}
			} else {
				stats->l7_other++;
				if (parsed && !emitted && cnt == 1U &&
				    (pkt.dst_port == 53 || pkt.dst_port == 80 ||
				     pkt.dst_port == 443 || pkt.dst_port == 8080 ||
				     pkt.dst_port == 8443)) {
					/* Keep waiting up to max_sample_pkts for L7 payload */
				} else if (parsed && !emitted && cleared) {
					pkt.l7_type = NPU_AUDIT_L7_SAMPLE;
					emit_l7_event(rings, ev_ring, ts_ms, qdma_id,
						      foe_hash, crsn, sport,
						      (uint16_t)pkt_len, cleared, &pkt);
					emitted = 0x80U;
				}
			}

			if (foe_hash < NPU_AUDIT_FOE_MAX)
				foe_pkt_cnt[foe_hash] = (uint8_t)(emitted | cnt);
		} else if (!is_cont) {
			stats->rx16_other++;
		}

		/* Sentinel-preserving recycle:
		 * - tail becomes the new empty sentinel
		 * - previous sentinel (cpu_idx) is re-armed for hardware DMA
		 * - RX_CPU_IDX advances to tail
		 */
		uint32_t old_cpu = ctx->cpu_idx;
		descs[tail].ctrl = 0;
		descs[tail].addr = 0;
		descs[tail].data = 0;
		descs[tail].msg0 = 0;
		descs[tail].msg1 = 0;
		descs[tail].msg2 = 0;
		descs[tail].msg3 = 0;

		descs[old_cpu].tcp_ts_reply = 0;
		descs[old_cpu].addr = ctx->buf_phys + old_cpu * NPU_AUDIT_RX_BUF_SIZE;
		descs[old_cpu].data = (old_cpu + 1U) % ctx->ndesc;
		descs[old_cpu].msg0 = 0;
		descs[old_cpu].msg1 = 0;
		descs[old_cpu].msg2 = 0;
		descs[old_cpu].msg3 = 0;
		mem_fence();
		descs[old_cpu].ctrl = NPU_AUDIT_RX_BUF_SIZE;
		mem_fence();

		wr32(ctx->qdma_base + RX16_RING_OFF + 8U, tail);
		ctx->cpu_idx = tail;
		ctx->tail_idx = (tail + 1U) % ctx->ndesc;
		handled++;
	}

	return handled;
}

static uint32_t run_core5(uint32_t arg, volatile struct airoha_npu_aux_slot *slot)
{
	volatile struct npu_audit_hdr *hdr =
		(volatile struct npu_audit_hdr *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_HDR);
	volatile struct npu_audit_sram_lock *lock =
		(volatile struct npu_audit_sram_lock *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SRAM_LOCK);
	volatile struct npu_audit_stats *stats =
		(volatile struct npu_audit_stats *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_STATS);
	volatile struct npu_audit_ring_meta *rings =
		(volatile struct npu_audit_ring_meta *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RINGS);
	volatile struct npu_audit_l7_event *ev_ring =
		(volatile struct npu_audit_l7_event *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_L7_EVENTS);
	volatile uint8_t *foe_pkt_cnt =
		(volatile uint8_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_FOE_PKT_CNT);
	volatile uint16_t *foe_sig =
		(volatile uint16_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_FOE_SIG);

	if (hdr->magic != NPU_AUDIT_MAGIC || (arg & 1U)) {
		zero_mem32((volatile uint32_t *)hdr, sizeof(*hdr) / 4U);
		zero_mem32((volatile uint32_t *)lock, sizeof(*lock) / 4U);
		zero_mem32((volatile uint32_t *)stats, sizeof(*stats) / 4U);
		zero_mem32((volatile uint32_t *)rings, sizeof(*rings) / 4U);
		hdr->magic = NPU_AUDIT_MAGIC;
		hdr->version = NPU_AUDIT_ABI_VERSION;
		hdr->max_sample_pkts = NPU_AUDIT_DEF_MAX_SAMPLE_PKTS;
		hdr->port_scan_thresh = NPU_AUDIT_DEF_PORT_SCAN_THRESH;
		hdr->fanout_thresh = NPU_AUDIT_DEF_FANOUT_THRESH;
		hdr->flow_flood_thresh = NPU_AUDIT_DEF_FLOW_FLOOD_THRESH;
		hdr->window_ms = NPU_AUDIT_DEF_WINDOW_MS;
		rings->l7_capacity = NPU_AUDIT_L7_CAP;
		rings->alert_capacity = NPU_AUDIT_ALERT_CAP;
		rings->client_capacity = NPU_AUDIT_MAX_CLIENTS;
	}

	/* Reset Core 5 per-FOE tracking arrays */
	zero_mem32((volatile uint32_t *)foe_pkt_cnt, NPU_AUDIT_FOE_MAX / 4U);
	zero_mem32((volatile uint32_t *)foe_sig, NPU_AUDIT_FOE_MAX / 2U);

	hdr->core5_state = NPU_AUDIT_STATE_INIT;
	hdr->core5_error = 0;

	struct rx16_ring_ctx q0, q1;
	int ok0 = init_rx16_ctx(&q0, QDMA0_BASE, NPU_AUDIT_RX16_Q0_DESC_PHYS,
				NPU_AUDIT_RX16_Q0_BUF_PHYS, NPU_AUDIT_RX16_Q0_NDESC);
	int ok1 = init_rx16_ctx(&q1, QDMA1_BASE, NPU_AUDIT_RX16_Q1_DESC_PHYS,
				NPU_AUDIT_RX16_Q1_BUF_PHYS, NPU_AUDIT_RX16_Q1_NDESC);
	if (!ok0) {
		hdr->core5_error = 1;
		hdr->core5_state = NPU_AUDIT_STATE_ERROR;
		mem_fence();
		return 0xdead0051U;
	}

	uint32_t tb_base = rd32(PPE1_BASE + PPE_TB_BASE_OFF);
	uint32_t foe_dram_base = 0;
	if (tb_base >= 0x80000000U + NPU_AUDIT_FOE_SRAM_MAX * 80U)
		foe_dram_base = tb_base - NPU_AUDIT_FOE_SRAM_MAX * 80U;
	stats->foe_tb_base = foe_dram_base;

	/* Arm Peterson lock for kernel SRAM synchronization */
	lock->npu_want = 0;
	mem_fence();
	lock->npu_active = 1;
	mem_fence();

	uint32_t prev_cyc = rd_mcycle();
	uint32_t rem_cyc = 0;
	uint32_t ts_ms = 0;
	uint32_t polls = 0;

	hdr->core5_state = NPU_AUDIT_STATE_RUNNING;
	mem_fence();

	while (slot->cmd != NPU_AUX_CMD_STOP) {
		uint32_t now_cyc = rd_mcycle();
		uint32_t delta = now_cyc - prev_cyc;
		prev_cyc = now_cyc;
		rem_cyc += delta;
		while (rem_cyc >= NPU_CYCLES_PER_MS) {
			rem_cyc -= NPU_CYCLES_PER_MS;
			ts_ms++;
		}

		uint32_t max_pkts = hdr->max_sample_pkts;
		if (max_pkts == 0 || max_pkts > 64U)
			max_pkts = NPU_AUDIT_DEF_MAX_SAMPLE_PKTS;

		poll_rx16_ring(&q0, 0, ts_ms, max_pkts, foe_dram_base, lock,
			       stats, rings, ev_ring, foe_pkt_cnt, foe_sig, 0);
		if (ok1)
			poll_rx16_ring(&q1, 1, ts_ms, max_pkts, foe_dram_base, lock,
				       stats, rings, ev_ring, foe_pkt_cnt, foe_sig, 0);

		polls++;
		if ((polls & 0x3ffU) == 0U) {
			hdr->core5_polls = polls;
			hdr->core5_heartbeat = ts_ms;
			stats->uptime_ms = ts_ms;
			stats->rx16_q0_dma = rd32(QDMA0_BASE + RX16_RING_OFF + 12U) & 0xffffU;
			stats->rx16_q0_cpu = q0.cpu_idx;
			if (ok1) {
				stats->rx16_q1_dma = rd32(QDMA1_BASE + RX16_RING_OFF + 12U) & 0xffffU;
				stats->rx16_q1_cpu = q1.cpu_idx;
			}
			mem_fence();
		}
	}

	/* Drain any already-completed descriptors cleanly before stopping */
	poll_rx16_ring(&q0, 0, ts_ms, 1, foe_dram_base, lock,
		       stats, rings, ev_ring, foe_pkt_cnt, foe_sig, 1);
	if (ok1)
		poll_rx16_ring(&q1, 1, ts_ms, 1, foe_dram_base, lock,
			       stats, rings, ev_ring, foe_pkt_cnt, foe_sig, 1);

	lock->npu_want = 0;
	lock->npu_active = 0;
	mem_fence();

	hdr->core5_polls = polls;
	hdr->core5_heartbeat = ts_ms;
	stats->rx16_q0_dma = rd32(QDMA0_BASE + RX16_RING_OFF + 12U) & 0xffffU;
	stats->rx16_q0_cpu = q0.cpu_idx;
	hdr->core5_state = NPU_AUDIT_STATE_STOPPED;
	mem_fence();
	return stats->rx16_crsn_dpi;
}

/* ---------- Core 4: FOE L3/L4 Behavior, Anomaly & GDM MIB Engine ---------- */

static int find_or_alloc_client(volatile struct npu_audit_client *clients,
				volatile struct npu_audit_client_set *sets,
				volatile struct npu_audit_ring_meta *rings,
				uint32_t ip_hbo, uint32_t now_ms)
{
	uint32_t count = rings->client_count;
	int oldest = -1;
	uint32_t oldest_age = 0;

	if (count > NPU_AUDIT_MAX_CLIENTS)
		count = NPU_AUDIT_MAX_CLIENTS;

	for (uint32_t i = 0; i < count; i++) {
		if (clients[i].ip_hbo == ip_hbo)
			return (int)i;
		uint32_t age = now_ms - clients[i].last_seen_ms;
		if (oldest < 0 || age > oldest_age) {
			oldest = (int)i;
			oldest_age = age;
		}
	}

	int idx;
	if (count < NPU_AUDIT_MAX_CLIENTS) {
		idx = (int)count;
		rings->client_count = count + 1U;
	} else {
		idx = oldest >= 0 ? oldest : 0;
	}

	zero_mem32((volatile uint32_t *)&clients[idx], sizeof(clients[idx]) / 4U);
	zero_mem32((volatile uint32_t *)&sets[idx], sizeof(sets[idx]) / 4U);
	clients[idx].ip_hbo = ip_hbo;
	clients[idx].window_start_ms = now_ms;
	clients[idx].last_seen_ms = now_ms;
	return idx;
}

#endif /* !NPU_AUDIT_HOST_TEST */

static void add_unique_u16(volatile uint16_t *arr, volatile uint32_t *cnt_ptr,
			   uint16_t val)
{
	uint32_t cnt = *cnt_ptr;
	uint32_t lim = cnt < NPU_AUDIT_CLIENT_SET_CAP ? cnt : NPU_AUDIT_CLIENT_SET_CAP;

	for (uint32_t i = 0; i < lim; i++) {
		if (arr[i] == val)
			return;
	}
	if (cnt < NPU_AUDIT_CLIENT_SET_CAP)
		arr[cnt] = val;
	*cnt_ptr = cnt + 1U;
}

static void add_unique_u32(volatile uint32_t *arr, volatile uint32_t *cnt_ptr,
			   uint32_t val)
{
	uint32_t cnt = *cnt_ptr;
	uint32_t lim = cnt < NPU_AUDIT_CLIENT_SET_CAP ? cnt : NPU_AUDIT_CLIENT_SET_CAP;

	for (uint32_t i = 0; i < lim; i++) {
		if (arr[i] == val)
			return;
	}
	if (cnt < NPU_AUDIT_CLIENT_SET_CAP)
		arr[cnt] = val;
	*cnt_ptr = cnt + 1U;
}

#ifndef NPU_AUDIT_HOST_TEST
static void emit_alert(volatile struct npu_audit_ring_meta *rings,
		       volatile struct npu_audit_alert *alert_ring,
		       volatile struct npu_audit_stats *stats,
		       uint32_t ts_ms, uint32_t alert_type, uint32_t client_ip,
		       uint32_t metric_val, uint32_t threshold,
		       uint32_t sample_dip, uint32_t sample_dport,
		       uint32_t active_flows)
{
	uint32_t widx = rings->alert_write_idx;
	uint32_t slot_idx = widx % NPU_AUDIT_ALERT_CAP;
	volatile struct npu_audit_alert *al = &alert_ring[slot_idx];

	if ((uint32_t)(widx - rings->alert_read_idx) >= NPU_AUDIT_ALERT_CAP)
		rings->alert_overflow++;

	al->seq = widx + 1U;
	al->ts_ms = ts_ms;
	al->alert_type = alert_type;
	al->proto = 0;
	al->client_ip = client_ip;
	al->metric_val = metric_val;
	al->threshold = threshold;
	al->sample_dst_ip = sample_dip;
	al->sample_dst_port = sample_dport;
	al->active_flows = active_flows;
	for (uint32_t i = 0; i < 6; i++)
		al->reserved[i] = 0;

	mem_fence();
	rings->alert_write_idx = widx + 1U;
	stats->alerts_total++;
	mem_fence();
}

static void sample_gdm_mib(volatile struct npu_audit_stats *stats)
{
	/* GDM1..4 RX/TX packet & byte counters (FE + 0x2400..0x2700) */
	uint32_t bases[4];
	bases[0] = FE_BASE + GDM_MIB_BASE_1;
	bases[1] = FE_BASE + GDM_MIB_BASE_2;
	bases[2] = FE_BASE + GDM_MIB_BASE_3;
	bases[3] = FE_BASE + GDM_MIB_BASE_4;

	for (uint32_t i = 0; i < 4; i++) {
		stats->gdm_tx_pkts[i] = rd32(bases[i] + 0x104U);
		stats->gdm_tx_bytes[i] = rd32(bases[i] + 0x10cU);
		stats->gdm_rx_pkts[i] = rd32(bases[i] + 0x148U);
		stats->gdm_rx_bytes[i] = rd32(bases[i] + 0x15cU);
	}
}

static uint32_t run_core4(uint32_t arg, volatile struct airoha_npu_aux_slot *slot)
{
	volatile struct npu_audit_hdr *hdr =
		(volatile struct npu_audit_hdr *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_HDR);
	volatile struct npu_audit_stats *stats =
		(volatile struct npu_audit_stats *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_STATS);
	volatile struct npu_audit_ring_meta *rings =
		(volatile struct npu_audit_ring_meta *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_RINGS);
	volatile struct npu_audit_client *clients =
		(volatile struct npu_audit_client *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CLIENTS);
	volatile struct npu_audit_alert *alert_ring =
		(volatile struct npu_audit_alert *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_ALERTS);
	volatile uint16_t *seen_sig =
		(volatile uint16_t *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_SEEN_SIG);
	volatile struct npu_audit_client_set *sets =
		(volatile struct npu_audit_client_set *)(NPU_AUDIT_SHM_UNCACHED + NPU_AUDIT_OFF_CLIENT_SETS);

	if (hdr->magic != NPU_AUDIT_MAGIC) {
		zero_mem32((volatile uint32_t *)hdr, sizeof(*hdr) / 4U);
		hdr->magic = NPU_AUDIT_MAGIC;
		hdr->version = NPU_AUDIT_ABI_VERSION;
		hdr->max_sample_pkts = NPU_AUDIT_DEF_MAX_SAMPLE_PKTS;
		hdr->port_scan_thresh = NPU_AUDIT_DEF_PORT_SCAN_THRESH;
		hdr->fanout_thresh = NPU_AUDIT_DEF_FANOUT_THRESH;
		hdr->flow_flood_thresh = NPU_AUDIT_DEF_FLOW_FLOOD_THRESH;
		hdr->window_ms = NPU_AUDIT_DEF_WINDOW_MS;
		rings->l7_capacity = NPU_AUDIT_L7_CAP;
		rings->alert_capacity = NPU_AUDIT_ALERT_CAP;
		rings->client_capacity = NPU_AUDIT_MAX_CLIENTS;
	}

	/* Clear Core 4 private tables */
	zero_mem32((volatile uint32_t *)seen_sig, NPU_AUDIT_FOE_MAX / 2U);
	zero_mem32((volatile uint32_t *)clients,
		   (NPU_AUDIT_MAX_CLIENTS * sizeof(struct npu_audit_client)) / 4U);
	zero_mem32((volatile uint32_t *)sets,
		   (NPU_AUDIT_MAX_CLIENTS * sizeof(struct npu_audit_client_set)) / 4U);
	rings->client_count = 0;

	/* Optional arg overrides: bits[7:0] port_scan_thresh, bits[15:8] fanout_thresh */
	if (arg & 0xffU)
		hdr->port_scan_thresh = arg & 0xffU;
	if ((arg >> 8) & 0xffU)
		hdr->fanout_thresh = (arg >> 8) & 0xffU;

	hdr->core4_state = NPU_AUDIT_STATE_INIT;
	hdr->core4_error = 0;

	uint32_t tb_base = rd32(PPE1_BASE + PPE_TB_BASE_OFF);
	if (tb_base < 0x80000000U + NPU_AUDIT_FOE_SRAM_MAX * 80U) {
		hdr->core4_error = 1;
		hdr->core4_state = NPU_AUDIT_STATE_ERROR;
		mem_fence();
		return 0xdead0041U;
	}
	uint32_t foe_dram_base = tb_base - NPU_AUDIT_FOE_SRAM_MAX * 80U;
	uint32_t foe_uncached = phys_to_uncached(foe_dram_base);
	stats->foe_tb_base = foe_dram_base;

	uint32_t prev_cyc = rd_mcycle();
	uint32_t rem_cyc = 0;
	uint32_t ts_ms = 0;
	uint32_t last_mib_ms = 0;
	uint32_t cursor = 0;
	uint32_t scans = 0;

	uint32_t acc_bound = 0, acc_v4 = 0, acc_v6 = 0, acc_dpi = 0;

	hdr->core4_state = NPU_AUDIT_STATE_RUNNING;
	mem_fence();

	while (slot->cmd != NPU_AUX_CMD_STOP) {
		uint32_t now_cyc = rd_mcycle();
		uint32_t delta = now_cyc - prev_cyc;
		prev_cyc = now_cyc;
		rem_cyc += delta;
		while (rem_cyc >= NPU_CYCLES_PER_MS) {
			rem_cyc -= NPU_CYCLES_PER_MS;
			ts_ms++;
		}

		uint32_t win_ms = hdr->window_ms;
		if (win_ms < 500U || win_ms > 60000U)
			win_ms = NPU_AUDIT_DEF_WINDOW_MS;

		/* Incremental scan: 256 FOE entries per tick from coherent DRAM */
		uint32_t end = cursor + 256U;
		for (uint32_t idx = cursor; idx < end; idx++) {
			uint32_t ea = foe_uncached + idx * 80U;
			uint32_t ib1 = rd32(ea);
			uint32_t state = (ib1 >> 28) & 3U;
			if (state != 2U) {
				seen_sig[idx] = 0;
				continue;
			}
			acc_bound++;
			uint32_t ptype = (ib1 >> 25) & 7U;
			uint32_t data = rd32(ea + 40U);
			if (data & AIROHA_FOE_DPI_BIT)
				acc_dpi++;

			if (ptype == 0U || ptype == 1U || ptype == 3U) {
				acc_v4++;
				uint32_t sip = rd32(ea + 4U);
				uint32_t dip = rd32(ea + 8U);
				uint32_t ports = rd32(ea + 12U);
				uint16_t dport = (uint16_t)(ports & 0xffffU);
				uint16_t sport = (uint16_t)(ports >> 16);

				/* Track private LAN client sources (10/8, 172.16/12, 192.168/16) */
				uint32_t b0 = sip >> 24;
				uint32_t b1 = (sip >> 16) & 0xffU;
				int is_lan = (b0 == 10U) ||
					     (b0 == 192U && b1 == 168U) ||
					     (b0 == 172U && b1 >= 16U && b1 <= 31U);
				if (!is_lan)
					continue;

				int cidx = find_or_alloc_client(clients, sets, rings,
								sip, ts_ms);
				clients[cidx].last_seen_ms = ts_ms;
				sets[cidx].active_acc++;

				/* Slide window if expired */
				if ((uint32_t)(ts_ms - clients[cidx].window_start_ms) >= win_ms) {
					clients[cidx].window_start_ms = ts_ms;
					clients[cidx].new_flows_win = 0;
					clients[cidx].uniq_dports = 0;
					clients[cidx].uniq_dips = 0;
				}

				uint16_t sig = (uint16_t)(((sip ^ dip ^
							    ((uint32_t)sport << 1) ^ dport) & 0xffffU) | 1U);
				if (seen_sig[idx] != sig) {
					seen_sig[idx] = sig;
					clients[cidx].new_flows_win++;
					if (ptype == 0U || ptype == 3U)
						add_unique_u16(sets[cidx].dports,
							       &clients[cidx].uniq_dports,
							       dport);
					add_unique_u32(sets[cidx].dips,
						       &clients[cidx].uniq_dips,
						       dip);
					sets[cidx].sample_dip = dip;
					sets[cidx].sample_dport = dport;
				}
			} else if (ptype == 4U || ptype == 5U || ptype == 7U) {
				acc_v6++;
			}
		}

		cursor = end;
		if (cursor >= NPU_AUDIT_FOE_MAX) {
			cursor = 0;
			scans++;

			stats->foe_bound_total = acc_bound;
			stats->foe_v4_bound = acc_v4;
			stats->foe_v6_bound = acc_v6;
			stats->foe_dpi_marked = acc_dpi;

			uint32_t ps_th = hdr->port_scan_thresh;
			uint32_t fo_th = hdr->fanout_thresh;
			uint32_t fl_th = hdr->flow_flood_thresh;
			if (!ps_th) ps_th = NPU_AUDIT_DEF_PORT_SCAN_THRESH;
			if (!fo_th) fo_th = NPU_AUDIT_DEF_FANOUT_THRESH;
			if (!fl_th) fl_th = NPU_AUDIT_DEF_FLOW_FLOOD_THRESH;

			uint32_t ccount = rings->client_count;
			if (ccount > NPU_AUDIT_MAX_CLIENTS)
				ccount = NPU_AUDIT_MAX_CLIENTS;

			uint32_t live_clients = 0;
			for (uint32_t i = 0; i < ccount; i++) {
				uint32_t af = sets[i].active_acc;
				clients[i].active_flows = af;
				sets[i].active_acc = 0;
				if (af > 0U || (uint32_t)(ts_ms - clients[i].last_seen_ms) < win_ms)
					live_clients++;

				if (clients[i].uniq_dports >= ps_th &&
				    (clients[i].cooldown_ms[0] == 0U ||
				     (uint32_t)(ts_ms - clients[i].cooldown_ms[0]) >= NPU_AUDIT_DEF_COOLDOWN_MS)) {
					clients[i].cooldown_ms[0] = ts_ms ? ts_ms : 1U;
					clients[i].alert_mask |= (1U << NPU_AUDIT_ALERT_PORT_SCAN);
					emit_alert(rings, alert_ring, stats, ts_ms,
						   NPU_AUDIT_ALERT_PORT_SCAN,
						   clients[i].ip_hbo,
						   clients[i].uniq_dports, ps_th,
						   sets[i].sample_dip, sets[i].sample_dport, af);
				}
				if (clients[i].uniq_dips >= fo_th &&
				    (clients[i].cooldown_ms[1] == 0U ||
				     (uint32_t)(ts_ms - clients[i].cooldown_ms[1]) >= NPU_AUDIT_DEF_COOLDOWN_MS)) {
					clients[i].cooldown_ms[1] = ts_ms ? ts_ms : 1U;
					clients[i].alert_mask |= (1U << NPU_AUDIT_ALERT_HIGH_FANOUT);
					emit_alert(rings, alert_ring, stats, ts_ms,
						   NPU_AUDIT_ALERT_HIGH_FANOUT,
						   clients[i].ip_hbo,
						   clients[i].uniq_dips, fo_th,
						   sets[i].sample_dip, sets[i].sample_dport, af);
				}
				if (af >= fl_th &&
				    (clients[i].cooldown_ms[2] == 0U ||
				     (uint32_t)(ts_ms - clients[i].cooldown_ms[2]) >= NPU_AUDIT_DEF_COOLDOWN_MS)) {
					clients[i].cooldown_ms[2] = ts_ms ? ts_ms : 1U;
					clients[i].alert_mask |= (1U << NPU_AUDIT_ALERT_FLOW_FLOOD);
					emit_alert(rings, alert_ring, stats, ts_ms,
						   NPU_AUDIT_ALERT_FLOW_FLOOD,
						   clients[i].ip_hbo,
						   af, fl_th,
						   sets[i].sample_dip, sets[i].sample_dport, af);
				}
			}

			stats->active_clients = live_clients;
			rings->client_generation++;
			hdr->core4_scans = scans;
			hdr->core4_heartbeat = ts_ms;

			acc_bound = 0;
			acc_v4 = 0;
			acc_v6 = 0;
			acc_dpi = 0;
			mem_fence();
		}

		if ((uint32_t)(ts_ms - last_mib_ms) >= 200U) {
			sample_gdm_mib(stats);
			last_mib_ms = ts_ms;
			mem_fence();
		}
	}

	sample_gdm_mib(stats);
	hdr->core4_scans = scans;
	hdr->core4_heartbeat = ts_ms;
	hdr->core4_state = NPU_AUDIT_STATE_STOPPED;
	mem_fence();
	return scans;
}

__attribute__((section(".text.entry")))
uint32_t _start(uint32_t hart_id, uint32_t arg, volatile struct airoha_npu_aux_slot *slot)
{
	if (hart_id == 4U)
		return run_core4(arg, slot);
	if (hart_id == 5U)
		return run_core5(arg, slot);
	return 0xdead0004U;
}
#endif /* !NPU_AUDIT_HOST_TEST */
