#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include "../../audit/npu_audit_abi.h"

typedef uint32_t u32;
typedef uint8_t u8;
#define __iomem
#define ETH_ALEN 6
#define BIT(bit) (1U << (bit))
#define readl(ptr) (*(const u32 *)(ptr))
#define min(left, right) ((left) < (right) ? (left) : (right))
#define max(left, right) ((left) > (right) ? (left) : (right))
#define clamp(value, low, high) min(max(value, low), high)
#define DIV_ROUND_UP(value, divisor) (((value) + (divisor) - 1) / (divisor))

struct list_head { void *next, *prev; };
struct airoha_npu {
	void *binary_base;
	u32 binary_size, aux_mask;
};
#include "wifi_window.h"

static void check_sqm(void)
{
	static u32 memory[0x620000 / sizeof(u32)];
	struct airoha_npu npu = { memory, sizeof(memory), BIT(4) };
	void *shm = npu.binary_base + 0x520000;
	struct npu_audit_hdr *header = shm;
	struct npu_sqm_cfg *cfg = shm + NPU_AUDIT_OFF_SQM_CFG;
	struct npu_sqm_stats *stats = shm + NPU_AUDIT_OFF_SQM_STATS;
	u32 rate = 1;

	header->magic = NPU_AUDIT_MAGIC;
	header->version = NPU_AUDIT_ABI_VERSION;
	cfg->gen = cfg->enabled = stats->active = stats->active_gen = 1;
	cfg->dl_kbps = 1000000;
	stats->wifi_download_gen = 1;
	assert(!airoha_npu_wifi_sqm(NULL, &rate) && !rate);
	assert(!airoha_npu_wifi_sqm(&npu, &rate) && !rate);
	memory[0x401008 / sizeof(u32)] = 2;
	assert(airoha_npu_wifi_sqm(&npu, &rate) && rate == 1000000);
	stats->game_active = 1;
	assert(airoha_npu_wifi_sqm(&npu, &rate) && !rate);
	stats->game_active = 0;
	stats->meter_pending = 1;
	assert(airoha_npu_wifi_sqm(&npu, &rate) && !rate);
	stats->meter_pending = 0;
	cfg->gen++;
	assert(airoha_npu_wifi_sqm(&npu, &rate) && !rate);
	stats->active_gen = cfg->gen;
	assert(airoha_npu_wifi_sqm(&npu, &rate) && !rate);
	cfg->enabled = 0;
	assert(!airoha_npu_wifi_sqm(&npu, &rate) && !rate);
}

static void check_slow_start(void)
{
	struct nf_wifi_sta station = { .band5 = true };
	struct nf_wifi_rate *down = &station.rate[1];
	u32 now = UINT32_MAX - 3 * WF_SAMPLE_MS;

	wf_sample(down, now, 0);
	for (unsigned int sample = 1; sample <= 2 * WF_BW_WIN; sample++) {
		now += WF_SAMPLE_MS;
		wf_sample(down, now, 2049 * WF_SAMPLE_MS);
		assert(wf_air(&station, 1, now, 144, false) == 15367);
		if (sample % WF_BW_WIN) {
			assert(wf_air(&station, 1, now, 240, true) == 15367);
			continue;
		}
		assert(wf_air(&station, 1, now, 240, true) == 48 * 1024);
		assert(wf_air(&station, 1, now, 16, true) == 16 * 1024);
		assert(wf_air(&station, 1, now + WF_SAMPLE_MS / 2, 240, true) == 15367);
	}
	wf_sample(down, now + WF_SAMPLE_MS, 35000 * WF_SAMPLE_MS);
	assert(wf_air(&station, 1, now + WF_SAMPLE_MS, 240, true) == 240 * 1024);
}

int main(void)
{
	struct nf_wifi_sta station = { .band5 = true };
	struct nf_wifi_flow flow = { .sta = &station, .rtt = 40 };
	u32 air;

	check_sqm();
	check_slow_start();
	assert(wf_idle_limit(300000, 240) == 240);
	assert(wf_idle_limit(1000000, 240) == 800);
	assert(wf_idle_limit(2500000, 240) == 2000);
	assert(wf_idle_limit(UINT32_MAX, UINT32_MAX) == 2048);
	wf_sample(&station.rate[1], 0, 0);
	wf_sample(&station.rate[1], 32, 4000000);
	wf_sample(&station.rate[1], 64, 4000000);
	assert(station.rate[1].estimate == 125000);
	air = wf_air(&station, 1, 64, wf_idle_limit(1000000, 240), true);
	assert(air == 800 * 1024);
	assert(wf_air(&station, 1, 64, 144, false) == 144 * 1024);
	flow.leg[1].rate.estimate = 125000;
	assert(wf_credit(&flow, 1, air, 4, 2000, 1000000) == (air + 5000000) / 4);
	assert(wf_credit(&flow, 1, air, 4, 2000, 0) == (air + WF_WAN_CAP) / 4);
	return 0;
}
