// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <stdio.h>
#include "../npu_audit_abi.h"
#include "gate.h"

static void test_game_directions(void)
{
	struct npu_sqm_cfg cfg = { .enabled = 1, .gen = 7, .ul_kbps = 100000, .dl_kbps = 300000 };
	struct npu_sqm_stats stats = { .active = 1, .active_gen = 7, .game_active = 1,
		.wan_tx_kbps = 10560, .wan_rx_kbps = 272000 };
	assert(!ifc_game_demand(132000, 2000, 100, 0));
	assert(!ifc_game_demand(132000, 2000, 100, 1));
	assert(ifc_game_demand(3400000, 2384, 100, 0));
	assert(!ifc_game_demand(167000 - 1, 1000, 100, 0));
	assert(ifc_game_demand(167000, 1000, 100, 0));
	assert(ifc_game_demand(104500, 1000, 100, 1));
	assert(!ifc_game_demand(104499, 1000, 100, 1));
	assert(!ifc_game_demand(3400000, 2384, 300, 1));
	assert(!ifc_game_demand(3400000, 2384, 0, 0));
	assert(!ifc_game_demand(3400000, 0xffffffffU, 100, 0));
	assert(!ifc_direction_pressure(1, &cfg, &stats, 0, 2));
	assert(ifc_direction_pressure(2, &cfg, &stats, 0, 0));
	stats.wan_rx_kbps = 12000;
	for (uint32_t mask = 0; mask <= 3; mask++) {
		assert(ifc_direction_pressure(1, &cfg, &stats, 0, mask) == !!(mask & 1));
		assert(ifc_direction_pressure(2, &cfg, &stats, 0, mask) == !!(mask & 2));
	}
	assert(ifc_pressure(1, &cfg, &stats, 0) && ifc_pressure(2, &cfg, &stats, 0));
	stats.game_active = 0;
	assert(!ifc_direction_pressure(2, &cfg, &stats, 0, 3));
	assert(ifc_direction_pressure(2, &cfg, &stats, 2, 0));
	stats.game_active = 1;
	stats.meter_pending = 1;
	assert(!ifc_direction_pressure(1, &cfg, &stats, 1, 3));
	stats.meter_pending = 0;
	cfg.gen++;
	assert(!ifc_direction_pressure(2, &cfg, &stats, 2, 3));
}

int main(void)
{
	test_game_directions();
	struct npu_ifc_observer b = { .magic = NPU_IFC_UDP, .direction = 1, .slot = 17, .sip = 1,
		.dip = 2, .ports = 3, .gen_hi = 1 };
	struct npu_sqm_cfg cfg = { .enabled = 1, .gen = 7, .ul_kbps = 20000, .dl_kbps = 300000 };
	struct npu_sqm_stats st = { .active = 1, .active_gen = 7, .wan_tx_kbps = 15000 };
	struct npu_ifc_observer other = b;
#define CAND(ib1, ib2, data, policy, base) ifc_candidate(ib1, ib2, data, 1, policy, base)
	assert(CAND(0x6100011e, 0x3e224, 0x7f1300, 0, 255));
	assert(CAND(0x6100011e, 0x3e320, 0x7f0300, 0, 255));
	assert(!CAND(0x6100011e, 0x3e224, 0x7f1300, 1, 255));
	assert(!CAND(0x6100011e, 0x3e224, 0x7f1300, 0, 6));
	assert(!CAND(0x6100011e, 0x3e224, 0x7f1380, 0, 255));
	assert(!CAND(0x6100011e, 3 << 5, 0, 0, 255));
	assert(!CAND(0x6101011e, 32, 0, 0, 255));
	assert(!CAND(0x6140011e, 32, 0, 0, 255));
	assert(CAND(0x2100011e, 32, 0, 0, 255));
	assert(CAND(0x2100011e, 9 << 5, 0, 0, 255));
	assert(!CAND(0x2100011e, 32, 0, 1, 255));
	assert(!CAND(0x2100011e, 32, 0, 0, 7));
	assert(!CAND(0x2100011e, 3 << 5, 0, 0, 255));
	assert(!CAND(0x2140011e, 32, 0, 0, 255));
	assert(!CAND(0x2101011e, 32, 0, 0, 255));
	assert(!CAND(0x2300011e, 32, 0, 0, 255));
	assert(!CAND(0x1100011e, 32, 0, 0, 255));
	assert(!CAND(0x6100011e, 0x01000020, 0, 0, 255));
	assert(ifc_owner(&b, &other, 17) == -2);
	other.slot = 18;
	assert(ifc_owner(&b, &other, 17) == 0);
	assert(ifc_owner(&b, &other, 18) == 1);
	other.direction = 0;
	assert(ifc_owner(&b, &other, 18) == -1);
	b.epoch = 5;
	b.seq = b.ack = 8;
	assert(ifc_sample_current(&b, 8, 5, 3));
	for (b.seq = 9; b.seq <= 10; b.seq++) {
		assert(ifc_sample_current(&b, 8, 5, 1));
		assert(!ifc_sample_current(&b, 8, 5, 3));
		assert(!ifc_sample_current(&b, 8, 6, 1));
		assert(!ifc_sample_current(&b, 6, 5, 1));
	}
	assert(!ifc_sample_current(&b, 8, 5, 1));
	b.ack = 0xfffffffeU;
	b.seq = 1;
	assert(ifc_sample_current(&b, b.ack, 5, 1));
	b.seq = 2;
	assert(ifc_sample_current(&b, b.ack, 5, 1));
	b.ack = 0;
	assert(!ifc_sample_current(&b, 0xfffffffeU, 5, 1));
	assert(!ifc_sample_current(&b, 0, 5, 1));
#define KEY(ib1, ib2, data) ifc_key_valid(&b, 17, ib1, 1, 2, 3, data, ib2, 1)
#define VALID() KEY(0x60000000, 0x3e224, 0)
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
	assert(!KEY(0x60000000, 0x3e224, 128));
	assert(!KEY(0x20000000, 0x3e224, 0));
	assert(!KEY(0x60400000, 0x3e224, 0));
	assert(!KEY(0x60010000, 0x3e224, 0));
	assert(!KEY(0x60000000, 0x2003e224, 0));
	b.magic = NPU_IFC_TCP;
	assert(!VALID());
	assert(KEY(0x20000000, 0x3e224, 0));
	assert(!KEY(0x20400000, 0x3e224, 0));
	assert(!KEY(0x20020000, 0x3e224, 0));
	assert(!KEY(0x20000000, 0x2003e224, 0));
	b.magic = 0;
	assert(!VALID());
	assert(!KEY(0x20000000, 0x3e224, 0));
	b.magic = NPU_IFC_UDP;
	b.direction = 2;
	assert(!VALID());
	assert(KEY(0x60000000, 2 << 5, 0));
	assert(KEY(0x60000000, 0x3e320, 0));
	assert(!KEY(0x60000000, 3 << 5, 0));
	assert(ifc_pressure(1, &cfg, &st, 0) && !ifc_pressure(2, &cfg, &st, 0));
	st.wan_tx_kbps--;
	assert(!ifc_pressure(1, &cfg, &st, 0));
	st.game_active = 1;
	assert(ifc_pressure(2, &cfg, &st, 0));
	st.meter_pending = 1;
	assert(!ifc_pressure(2, &cfg, &st, 0));
	st.meter_pending = 0;
	cfg.gen++;
	assert(!ifc_pressure(1, &cfg, &st, 0));
	_Static_assert(sizeof(struct npu_sqm_cfg) == 128, "SQM ABI");
	cfg.wan_pse_port = 1;
	cfg.wan_chan = 2;
#define SHAPED(pse, chan) sqm_tcp_shaped(&cfg, 1, 0x20000000, NPU_SQM_CLASS_BULK, pse, chan)
	assert(SHAPED(1, 2) && !SHAPED(1, 0) && !SHAPED(9, 0));
	cfg.lan_qdma0_chan = 1;
	assert(SHAPED(9, 0) && !SHAPED(9, 1) && !SHAPED(3, 0));
	assert(!sqm_tcp_shaped(&cfg, 0, 0x20000000, NPU_SQM_CLASS_BULK, 1, 2));
	assert(!sqm_tcp_shaped(&cfg, 0, 0x20000000, NPU_SQM_CLASS_BULK, 9, 0));
	assert(!sqm_tcp_shaped(&cfg, 1, 0x60000000, NPU_SQM_CLASS_BULK, 1, 2));
	assert(!sqm_tcp_shaped(&cfg, 1, 0x20000000, NPU_SQM_CLASS_BT, 1, 2));
	assert(!sqm_tcp_shaped(&cfg, 1, 0x2a000000, NPU_SQM_CLASS_BULK, 9, 0));
	cfg.wan_bank = 1;
	assert(!SHAPED(1, 2) && !SHAPED(9, 0));
	cfg.wan_bank = 0;
	st.active_gen = cfg.gen;
	st.game_active = 0;
	cfg.dl_kbps = 20000;
#define DRAIN(ib1, pse, ch, qid, m) ifc_tcp_retained(&cfg, ib1, pse, ch, qid, m, 15000, 0)
	assert(DRAIN(0x20000000, 9, 0, 1, 127) == 2);
	assert(!DRAIN(0x20000000, 9, 0, 3, 127));
	assert(!DRAIN(0x20000000, 9, 0, 1, 64));
	assert(!DRAIN(0x20000000, 9, 1, 1, 127));
	assert(!DRAIN(0x20000000, 1, 2, 1, 127));
	assert(!DRAIN(0x60000000, 9, 0, 1, 127));
	assert(ifc_pressure(2, &cfg, &st, DRAIN(0x20000000, 9, 0, 1, 127)));
	assert(!ifc_pressure(2, &cfg, &st, DRAIN(0x20000000, 9, 0, 3, 127)));
	assert(!ifc_pressure(2, &cfg, &st, DRAIN(0x60000000, 9, 0, 1, 127)));
	assert(!ifc_tcp_retained(&cfg, 0x20000000, 9, 0, 1, 127, 14999, 0));
	assert(!ifc_pressure(1, &cfg, &st, 2));
	struct ifc_load_history history = {0};
	st.wan_tx_kbps = 17995;
	assert(!ifc_sample_load(&history, &cfg, &st, 100));
	st.wan_tx_kbps = 14456;
	for (uint32_t dip = 1; dip <= 3; dip++) {
		uint32_t recent = ifc_sample_load(&history, &cfg, &st, 100);
		uint32_t retained = ifc_tcp_retained(&cfg, 0x20000000, 1, 2, 1, 127, 0, recent);
		assert(!ifc_pressure(1, &cfg, &st, 0));
		assert(ifc_pressure(1, &cfg, &st, retained) == (dip < 3));
		assert(!ifc_pressure(2, &cfg, &st, retained));
		assert(!ifc_tcp_retained(&cfg, 0x20000000, 9, 0, 1, 127, 0, recent));
		assert(!ifc_tcp_retained(&cfg, 0x20000000, 1, 2, 3, 127, 0, recent));
		assert(!ifc_tcp_retained(&cfg, 0x20000000, 1, 2, 1, 66, 0, recent));
		assert(!ifc_tcp_retained(&cfg, 0x60000000, 1, 2, 1, 127, 0, recent));
	}
	st.wan_rx_kbps = 15000;
	assert(!ifc_sample_load(&history, &cfg, &st, 100));
	st.wan_rx_kbps = 0;
	uint32_t recent = ifc_sample_load(&history, &cfg, &st, 100);
	assert(ifc_tcp_retained(&cfg, 0x20000000, 9, 0, 1, 127, 0, recent) == 2);
	assert(!ifc_tcp_retained(&cfg, 0x20000000, 1, 2, 1, 127, 0, recent));
	st.game_active = 1;
	assert(!ifc_sample_load(&history, &cfg, &st, 100));
	st.game_active = 0;
	st.wan_tx_kbps = st.wan_rx_kbps = 15000;
	assert(!ifc_sample_load(&history, &cfg, &st, 100));
	assert(ifc_sample_load(&history, &cfg, &st, 100) == 3);
	assert(!ifc_sample_load(&history, &cfg, &st, 300));
	assert(!ifc_sample_load(&history, &cfg, &st, 100));
	cfg.gen++;
	assert(!ifc_sample_load(&history, &cfg, &st, 100));
	st.active_gen = cfg.gen;
	assert(!ifc_sample_load(&history, &cfg, &st, 100));
	st.meter_pending = 1;
	assert(!ifc_sample_load(&history, &cfg, &st, 100));
	assert(!ifc_pressure(2, &cfg, &st, 2));
	cfg.wan_bank = 1;
	assert(!SHAPED(1, 2) && !SHAPED(9, 0));
	cfg.wan_bank = 0;
	cfg.ul_kbps = cfg.dl_kbps = 0;
	assert(!SHAPED(1, 2) && !SHAPED(9, 0));
	puts("PASS IFC identity, DPI, topology, directional pressure and policy changes");
}
