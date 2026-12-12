// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <stdio.h>
#include "../npu_audit_abi.h"
#include "gate.h"

int main(void)
{
	struct npu_ifc_observer b = { .direction = 1, .slot = 17, .sip = 1,
		.dip = 2, .ports = 3, .gen_hi = 1 };
	struct npu_sqm_cfg cfg = { .enabled = 1, .gen = 7, .ul_kbps = 20000, .dl_kbps = 300000 };
	struct npu_sqm_stats st = { .active = 1, .active_gen = 7, .wan_tx_kbps = 15000 };
#define VALID() ifc_key_valid(&b, 17, 0x60000000, 1, 2, 3, 0, 1, 1)
	assert(VALID());
	b.gen_hi = 0;
	assert(!VALID());
	b.gen_lo = 1;
	b.slot++;
	assert(!VALID());
	b.slot--;
	b.ports++;
	assert(!VALID());
	b.ports--;
	assert(!ifc_key_valid(&b, 17, 0x60000000, 1, 2, 3, 128, 1, 1));
	assert(!ifc_key_valid(&b, 17, 0x20000000, 1, 2, 3, 0, 1, 1));
	assert(!ifc_key_valid(&b, 17, 0x60400000, 1, 2, 3, 0, 1, 1));
	b.direction = 2;
	assert(!VALID());
	assert(ifc_key_valid(&b, 17, 0x60000000, 1, 2, 3, 0, 2, 1));
	assert(!ifc_key_valid(&b, 17, 0x60000000, 1, 2, 3, 0, 3, 1));
	assert(ifc_pressure(1, &cfg, &st) && !ifc_pressure(2, &cfg, &st));
	st.wan_tx_kbps--;
	assert(!ifc_pressure(1, &cfg, &st));
	st.game_active = 1;
	assert(ifc_pressure(2, &cfg, &st));
	st.meter_pending = 1;
	assert(!ifc_pressure(2, &cfg, &st));
	st.meter_pending = 0;
	cfg.gen++;
	assert(!ifc_pressure(1, &cfg, &st));
	puts("PASS IFC identity, DPI, topology, directional pressure and policy changes");
}
