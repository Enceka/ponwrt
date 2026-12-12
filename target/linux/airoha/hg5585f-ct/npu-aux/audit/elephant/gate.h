/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef AN7581_IFC_GATE_H
#define AN7581_IFC_GATE_H

/* Check both the scan snapshot and the SRAM row held under the PPE lock. */
static inline int ifc_key_valid(volatile const struct npu_ifc_observer *b,
		uint32_t idx, uint32_t ib1, uint32_t sip, uint32_t dip,
		uint32_t ports, uint32_t data, uint32_t pse, uint32_t wan)
{
	uint32_t dir = b->direction;
	return idx < NPU_AUDIT_FOE_SRAM_MAX && b->slot == idx &&
	       (b->gen_lo || b->gen_hi) && (dir == 1U || dir == 2U) &&
	       ((ib1 >> 25) & 63U) == 48U && !(ib1 & (1U << 22)) &&
	       !(data & 0x80U) && wan && pse != 3U && (pse == wan) == (dir == 1U) &&
	       b->sip == sip && b->dip == dip && b->ports == ports;
}

static inline int ifc_pressure(uint32_t direction, volatile const struct npu_sqm_cfg *cfg,
		volatile const struct npu_sqm_stats *stats)
{
	uint32_t cap = direction == 1U ? cfg->ul_kbps : cfg->dl_kbps;
	uint32_t rate = direction == 1U ? stats->wan_tx_kbps : stats->wan_rx_kbps;
	return (direction == 1U || direction == 2U) && cfg->enabled && stats->active &&
	       cfg->gen == stats->active_gen && !stats->meter_pending && cap &&
	       (stats->game_active || rate >= cap - cap / 4U);
}
#endif
