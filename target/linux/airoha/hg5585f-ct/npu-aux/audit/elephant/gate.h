/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef AN7581_IFC_GATE_H
#define AN7581_IFC_GATE_H

/* Both legs must pass the policy scan. The kernel verifies each live
 * binding and its peer in SRAM before assigning a counter. */
static inline int ifc_candidate(uint32_t ib1, uint32_t ib2, uint32_t data,
		uint32_t wan, int policy, uint8_t baseline)
{
	uint32_t pse = (ib2 >> 5) & 15U;
	return !policy && baseline == NPU_SQM_CLASS_INHERIT && wan == 1U &&
	       (pse == 1U || pse == 9U) && !(ib2 >> 24) && !(data & 128U) &&
	       ((ib1 >> 25) & 31U) == 16U && !(ib1 & 0x004f0000U);
}

/* A duplicated slot must never inherit a different counter's decision. */
static inline int ifc_owner(volatile const struct npu_ifc_observer *a,
		volatile const struct npu_ifc_observer *b, uint32_t slot)
{
	int first = a->direction && a->slot == slot;
	int second = b->direction && b->slot == slot;
	return first && second ? -2 : first ? 0 : second ? 1 : -1;
}

/* Check both the scan snapshot and the SRAM row held under the PPE lock. */
static inline int ifc_key_valid(volatile const struct npu_ifc_observer *b,
		uint32_t idx, uint32_t ib1, uint32_t sip, uint32_t dip,
		uint32_t ports, uint32_t data, uint32_t pse, uint32_t wan)
{
	uint32_t dir = b->direction, magic = b->magic;
	return idx < NPU_AUDIT_FOE_SRAM_MAX && b->slot == idx &&
	       (b->gen_lo || b->gen_hi) && (dir == 1U || dir == 2U) &&
	       (magic == NPU_IFC_UDP || magic == NPU_IFC_TCP) &&
	       ((ib1 >> 25) & 63U) == (magic == NPU_IFC_TCP ? 16U : 48U) && !(ib1 & (1U << 22)) &&
	       !(data & 0x80U) && wan && pse != 3U && (pse == wan) == (dir == 1U) &&
	       b->sip == sip && b->dip == dip && b->ports == ports;
}

static inline int ifc_pressure(uint32_t direction, volatile const struct npu_sqm_cfg *cfg,
		volatile const struct npu_sqm_stats *stats, uint32_t drain_kbps)
{
	uint32_t cap = direction == 1U ? cfg->ul_kbps : cfg->dl_kbps;
	uint32_t rate = direction == 1U ? stats->wan_tx_kbps : stats->wan_rx_kbps;
	return (direction == 1U || direction == 2U) && cfg->enabled && stats->active &&
	       cfg->gen == stats->active_gen && !stats->meter_pending && cap &&
	       (stats->game_active || rate >= cap - cap / 4U ||
	        (direction == 2U && drain_kbps >= cap - cap / 4U));
}

/* CT wired GDM1/GDM4 use QDMA0. Only replace the loss policer when
 * the final FOE channel (including WAN remap) has its own shaper. */
static inline int ifc_tcp_shaped(volatile const struct npu_sqm_cfg *cfg,
		uint32_t seq, uint32_t ib1, uint32_t cls, uint32_t pse, uint32_t chan)
{
	if (!seq || cls != NPU_SQM_CLASS_BULK || ((ib1 >> 25) & 63U) != 16U ||
	    !cfg->enabled || cfg->wan_pse_port != 1U || cfg->wan_bank != 0U)
		return 0;
	if (pse == 1U)
		return cfg->ul_kbps && cfg->wan_chan == chan;
	return pse == 9U && cfg->dl_kbps && cfg->lan_qdma0_chan == chan + 1U &&
	       cfg->wan_chan != chan;
}

/* WAN ingress can slow before the wired egress drains. Only retain an
 * existing Q1/127 TCP lease. LAN traffic alone must never trigger Q1. */
static inline uint32_t ifc_drain_rate(volatile const struct npu_sqm_cfg *cfg,
		uint32_t ib1, uint32_t pse, uint32_t chan, uint32_t qid, uint32_t meter,
		uint32_t lan_tx_kbps)
{
	return pse == 9U && qid == NPU_SQM_CLASS_BULK && meter == NPU_SQM_METER_NONE &&
	       ifc_tcp_shaped(cfg, 1U, ib1, qid, pse, chan) ? lan_tx_kbps : 0U;
}
#endif
