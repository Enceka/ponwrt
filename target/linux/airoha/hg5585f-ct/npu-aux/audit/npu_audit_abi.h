#ifndef NPU_AUDIT_ABI_H
#define NPU_AUDIT_ABI_H

#ifdef NPU_AUX_H
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
#else
#include <stdint.h>
#endif

#define NPU_AUDIT_MAGIC			0x4e505541U /* "NPUA" */
#define NPU_AUDIT_ABI_VERSION		1U

#define NPU_AUDIT_SHM_PHYS		0x84520000U
#define NPU_AUDIT_SHM_UNCACHED		0x44520000U

#define NPU_AUDIT_RX16_Q0_DESC_PHYS	0x84620000U
#define NPU_AUDIT_RX16_Q0_BUF_PHYS	0x84628000U
#define NPU_AUDIT_RX16_Q0_NDESC		256U

#define NPU_AUDIT_RX16_Q1_DESC_PHYS	0x846a8000U
#define NPU_AUDIT_RX16_Q1_BUF_PHYS	0x846b0000U
#define NPU_AUDIT_RX16_Q1_NDESC		128U

#define NPU_AUDIT_RX_BUF_SIZE		2048U

/* SHM layout offsets (within 1 MiB at 0x84520000 / 0x44520000) */
#define NPU_AUDIT_OFF_HDR		0x00000U
#define NPU_AUDIT_OFF_SRAM_LOCK		0x00040U /* matches kernel 0x520040 */
#define NPU_AUDIT_OFF_STATS		0x00050U
#define NPU_AUDIT_OFF_RINGS		0x00100U
#define NPU_AUDIT_OFF_CLIENTS		0x00200U
#define NPU_AUDIT_OFF_ALERTS		0x01000U
#define NPU_AUDIT_OFF_L7_EVENTS		0x04000U
#define NPU_AUDIT_OFF_FOE_PKT_CNT	0x18000U /* 32768 bytes (Core 5) */
#define NPU_AUDIT_OFF_FOE_SIG		0x20000U /* 32768 * 2 bytes (Core 5) */
#define NPU_AUDIT_OFF_SEEN_SIG		0x30000U /* 32768 * 2 bytes (Core 4) */
#define NPU_AUDIT_OFF_CLIENT_SETS	0x40000U /* Core 4 per-client port/ip sets */

#define NPU_AUDIT_MAX_CLIENTS		64U
#define NPU_AUDIT_ALERT_CAP		128U
#define NPU_AUDIT_L7_CAP		512U
#define NPU_AUDIT_FOE_MAX		32768U
#define NPU_AUDIT_FOE_SRAM_MAX		16384U

#define NPU_AUDIT_CLIENT_SET_CAP	32U

/* L7 event types */
#define NPU_AUDIT_L7_NONE		0U
#define NPU_AUDIT_L7_TLS_SNI		1U
#define NPU_AUDIT_L7_HTTP_HOST		2U
#define NPU_AUDIT_L7_DNS_QUERY		3U
#define NPU_AUDIT_L7_QUIC_INIT		4U
#define NPU_AUDIT_L7_SAMPLE		5U

/* Anomaly alert types */
#define NPU_AUDIT_ALERT_PORT_SCAN	1U
#define NPU_AUDIT_ALERT_HIGH_FANOUT	2U
#define NPU_AUDIT_ALERT_FLOW_FLOOD	3U

/* Core runtime states */
#define NPU_AUDIT_STATE_OFF		0U
#define NPU_AUDIT_STATE_INIT		1U
#define NPU_AUDIT_STATE_RUNNING		2U
#define NPU_AUDIT_STATE_STOPPED		3U
#define NPU_AUDIT_STATE_ERROR		4U

/* Default thresholds */
#define NPU_AUDIT_DEF_MAX_SAMPLE_PKTS	8U
#define NPU_AUDIT_DEF_PORT_SCAN_THRESH	20U
#define NPU_AUDIT_DEF_FANOUT_THRESH	30U
#define NPU_AUDIT_DEF_FLOW_FLOOD_THRESH	128U
#define NPU_AUDIT_DEF_WINDOW_MS		5000U
#define NPU_AUDIT_DEF_COOLDOWN_MS	10000U

/* Offset 0x00000 (64 bytes) */
struct npu_audit_hdr {
	uint32_t magic;
	uint32_t version;
	uint32_t ctrl_flags;
	uint32_t max_sample_pkts;
	uint32_t port_scan_thresh;
	uint32_t fanout_thresh;
	uint32_t flow_flood_thresh;
	uint32_t window_ms;
	uint32_t core4_state;
	uint32_t core5_state;
	uint32_t core4_heartbeat;
	uint32_t core5_heartbeat;
	uint32_t core4_scans;
	uint32_t core5_polls;
	uint32_t core4_error;
	uint32_t core5_error;
};

/* Offset 0x00040 (16 bytes) - shared Peterson lock with kernel airoha_ppe.c */
struct npu_audit_sram_lock {
	uint32_t arm_want;
	uint32_t npu_want;
	uint32_t turn;
	uint32_t npu_active;
};

/* Offset 0x00050 (176 bytes) */
struct npu_audit_stats {
	uint32_t rx16_pkts;
	uint32_t rx16_crsn_dpi;
	uint32_t rx16_other;
	uint32_t rx16_drops;
	uint32_t dpi_clears_ok;
	uint32_t dpi_clears_sram;
	uint32_t dpi_clears_dram;
	uint32_t dpi_clear_busy;
	uint32_t l7_tls;
	uint32_t l7_http;
	uint32_t l7_dns;
	uint32_t l7_quic;
	uint32_t l7_other;
	uint32_t rx16_q0_dma;
	uint32_t rx16_q0_cpu;
	uint32_t rx16_q1_dma;
	uint32_t rx16_q1_cpu;
	uint32_t foe_bound_total;
	uint32_t foe_v4_bound;
	uint32_t foe_v6_bound;
	uint32_t foe_dpi_marked;
	uint32_t active_clients;
	uint32_t alerts_total;
	uint32_t foe_tb_base;
	uint32_t gdm_rx_pkts[4];
	uint32_t gdm_tx_pkts[4];
	uint32_t gdm_rx_bytes[4];
	uint32_t gdm_tx_bytes[4];
	uint32_t uptime_ms;
	uint32_t reserved[3];
};

/* Offset 0x00100 (64 bytes) */
struct npu_audit_ring_meta {
	uint32_t l7_write_idx;
	uint32_t l7_read_idx;
	uint32_t l7_capacity;
	uint32_t l7_overflow;
	uint32_t alert_write_idx;
	uint32_t alert_read_idx;
	uint32_t alert_capacity;
	uint32_t alert_overflow;
	uint32_t client_count;
	uint32_t client_capacity;
	uint32_t client_generation;
	uint32_t reserved[5];
};

/* Offset 0x00200 (64 * 48 = 3072 bytes) */
struct npu_audit_client {
	uint32_t ip_hbo; /* IPv4 host byte order (matches PPE orig_tuple.src_ip) */
	uint32_t active_flows;
	uint32_t new_flows_win;
	uint32_t uniq_dports;
	uint32_t uniq_dips;
	uint32_t last_seen_ms;
	uint32_t window_start_ms;
	uint32_t alert_mask;
	uint32_t cooldown_ms[3];
	uint32_t reserved;
};

/* Offset 0x01000 (128 * 64 = 8192 bytes) */
struct npu_audit_alert {
	uint32_t seq;
	uint32_t ts_ms;
	uint32_t alert_type;
	uint32_t proto;
	uint32_t client_ip;
	uint32_t metric_val;
	uint32_t threshold;
	uint32_t sample_dst_ip;
	uint32_t sample_dst_port;
	uint32_t active_flows;
	uint32_t reserved[6];
};

/* Offset 0x04000 (512 * 160 = 81920 bytes) */
struct npu_audit_l7_event {
	uint32_t seq;
	uint32_t ts_ms;
	uint16_t qdma_id;
	uint16_t foe_hash;
	uint8_t crsn;
	uint8_t sport;
	uint8_t proto_l4;
	uint8_t l7_type;
	uint16_t pkt_len;
	uint8_t ip_ver;
	uint8_t dpi_cleared;
	uint32_t flags;
	uint32_t src_ip[4];
	uint32_t dst_ip[4];
	uint16_t src_port;
	uint16_t dst_port;
	uint16_t aux_u16;
	uint16_t host_len;
	char host[96];
};

/* Core 4 per-client fixed-size unique sets in uncached SHM at 0x40000 */
struct npu_audit_client_set {
	uint16_t dports[NPU_AUDIT_CLIENT_SET_CAP];
	uint32_t dips[NPU_AUDIT_CLIENT_SET_CAP];
	uint32_t active_acc;
	uint32_t sample_dip;
	uint32_t sample_dport;
	uint32_t reserved;
};

#ifdef __STDC_VERSION__
_Static_assert(sizeof(struct npu_audit_hdr) == 64, "hdr size");
_Static_assert(sizeof(struct npu_audit_sram_lock) == 16, "lock size");
_Static_assert(sizeof(struct npu_audit_stats) == 176, "stats size");
_Static_assert(sizeof(struct npu_audit_ring_meta) == 64, "ring meta size");
_Static_assert(sizeof(struct npu_audit_client) == 48, "client size");
_Static_assert(sizeof(struct npu_audit_alert) == 64, "alert size");
_Static_assert(sizeof(struct npu_audit_l7_event) == 160, "l7 event size");
#endif

#endif /* NPU_AUDIT_ABI_H */
