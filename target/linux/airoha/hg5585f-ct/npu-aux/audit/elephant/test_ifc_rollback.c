// SPDX-License-Identifier: GPL-2.0-only
/* Compiled by test_ifc_rollback.py. Each page can time out after a write. */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint32_t u32;
typedef uint64_t u64;
struct airoha_foe_ipv4_tuple {
	u32 src_ip, dest_ip;
	union {
		u32 ports;
		struct { uint16_t dest_port, src_port; };
	};
};
struct airoha_eth { u32 cfg; };
struct airoha_npu { void *binary_base; size_t binary_size; };
struct airoha_ppe {
	struct airoha_eth *eth;
	u32 audit_dpi_epoch;
	struct airoha_npu *audit_npu;
	bool hw_initialized;
};
#define rcu_dereference_protected(p, condition) (p)
#define readl(p) (*(p))
struct delayed_work { unsigned int pending; };
#define DECLARE_BITMAP(name, bits) u64 name[(bits)/64]
#define __iomem
#define BIT(x) (1U << (x))
#define U32_MAX UINT32_MAX
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define HZ 1000
#define REG_FE_CSR_IFC_CFG 0x200
#define FE_IFC_EN_MASK 1
#define READ_ONCE(x) (x)
#define writel(v, p) (*(p) = (v))
#define wmb() ((void)0)
#define mutex_lock(x) ((void)0)
#define mutex_unlock(x) ((void)0)
#define spin_lock_bh(x) ((void)0)
#define spin_unlock_bh(x) ((void)0)
#define dev_err(...) ((void)0)
#define lower_32_bits(x) ((u32)(x))
#define upper_32_bits(x) ((u32)((x) >> 32))
#define ktime_get() jiffies
#define ktime_to_ms(x) (x)
#define time_after_eq(now, until) ((long)((now) - (until)) >= 0)
#define time_before(now, until) (!time_after_eq(now, until))
#define msecs_to_jiffies(ms) (ms)
#define ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))
#define min(left, right) ((left) < (right) ? (left) : (right))
#define max(left, right) ((left) > (right) ? (left) : (right))
#define schedule_delayed_work(work, delay) ((work)->pending = (delay))
#define mod_delayed_work(q, work, delay) ((work)->pending++)
#define airoha_ppe_use_cpu_init(eth) true
#define ifc_find_pairs(ifc, pair) (-ENOENT)
#include "ifc_types.h"

#define CFG 0x00ffbb1eU
static struct airoha_eth hw;
static u32 memory[0x620000 / 4];
static struct airoha_npu npu = { memory, sizeof(memory) };
static struct airoha_ppe ppe = { &hw, 42, &npu, true };
static struct ifc_pool pool;
static struct airoha_ifc groups[IFC_CAPACITY];
static struct ifc_row rows[2], original[2];
static u32 boxes[2][IFC_STRIDE / 4], gen, calls, timeout_at, corrupt_at;
static unsigned long jiffies = 5;
static bool fail_enable, fail_disable, changed;
static int candidate_result;

static int ifc_candidates(struct airoha_ifc *head, struct ifc_pool *state)
{
	if (candidate_result)
		return candidate_result;
	state->eligible = 2;
	for (u32 index = 0; index < state->eligible; index++) {
		struct ifc_choice *choice = &state->choices[index];
		choice->used = false;
		for (u32 side = 0; side < 2; side++) {
			struct ifc_binding *binding = &choice->pair[side];
			binding->slot = 2 * index + side;
			binding->generation = 1;
			binding->orig.ports = 42 + index;
			binding->qid = 3;
			binding->stamp++;
		}
	}
	return 0;
}

static bool ifc_current(struct airoha_ifc *group)
{
	return group->pair[0].generation == 1 && group->pair[1].generation == 1;
}

static u32 *ifc_box(struct airoha_ifc *g) { return boxes[g->index]; }
static u32 ifc_policy_gen(u32 *box) { return box ? gen : 0; }
static u32 airoha_fe_rr(struct airoha_eth *eth, u32 reg)
{
	assert(reg == 0x70 || reg == REG_FE_CSR_IFC_CFG);
	return reg == 0x70 ? 4 : eth->cfg;
}

static void airoha_fe_wr(struct airoha_eth *eth, u32 reg, u32 val)
{
	assert(reg == REG_FE_CSR_IFC_CFG);
	if (val & 1) {
		if (changed) gen++;
		if (fail_enable) return;
	} else {
		for (int i = 0; i < 2; i++)
			assert(!groups[i].permit && !boxes[i][8] && !boxes[i][2]);
		if (fail_disable) return;
	}
	eth->cfg = val;
}

static int ifc_page(struct airoha_eth *eth, u32 bank, u32 id, u32 page,
		    bool write, u32 *words, int count)
{
	static const int sizes[] = { 2, 3, 1 };
	assert(eth == &hw && id < 64 && bank <= 2);
	assert(bank < 2 ? page < 9 && count == 2 : page < 3 && count == sizes[page]);
	calls++;
	if (id < IFC_ROW || id > IFC_ROW + 1) {
		assert(!write && bank == 2 && page == 2);
		*words = 0;
	} else {
		struct ifc_row *row = rows + (id - IFC_ROW);
		u32 *data = bank == 2 ? row->action[page] : row->tcam[bank][page];
		if (write) memcpy(data, words, count * sizeof(u32));
		else memcpy(words, data, count * sizeof(u32));
	}
	if (calls == corrupt_at) {
		assert(!write);
		words[0] ^= 1;
	}
	return calls == timeout_at ? -ETIMEDOUT : 0;
}

#include "ifc_functions.h"

static void reset(void)
{
	memset(groups, 0, sizeof(groups));
	memset(boxes, 0, sizeof(boxes));
	memset(&pool, 0, sizeof(pool));
	memset(rows, 0, sizeof(rows));
	calls = timeout_at = corrupt_at = 0;
	fail_enable = fail_disable = changed = false;
	hw.cfg = CFG;
	groups->pool = &pool;
	groups->count = 2;
	pool.mask = 3;
	gen = pool.gen = 3;
	for (int i = 0; i < 2; i++) {
		struct airoha_ifc *g = groups + i;
		g->index = i;
		g->ppe = &ppe;
		g->automatic = true;
		g->pair[0].orig.ports = 42 + i;
		memset(rows[i].tcam, 0x11 + i, sizeof(rows[i].tcam));
		rows[i].action[1][2] = 0x4321 + i;
		rows[i].action[2][0] = 0x1234 + i;
	}
	memcpy(original, rows, sizeof(original));
}

static void verify_stop(bool isolated)
{
	assert(!groups->active && groups->isolated == isolated);
	for (int i = 0; i < 2; i++)
		assert(!groups[i].permit && !boxes[i][8] && !boxes[i][2]);
	if (!isolated) {
		assert(hw.cfg == CFG && !memcmp(original, rows, sizeof(rows)));
	} else {
		u32 before = calls;
		assert(groups->failures && ifc_set(groups, 15) == -EIO);
		assert(ifc_set(groups, 1) == -EIO && calls == before);
		assert(ifc_auto_set(groups, 1) == -EIO && calls == before);
	}
}

static void begin(void)
{
	u32 w[4] = { 1, 2, 3, 4 };
	reset();
	assert(!ifc_start(groups, false));
	assert(groups->active && hw.cfg == (CFG | 1));
	for (int i = 0; i < 2; i++) {
		assert(rows[i].action[2][0] & BIT(31));
		ifc_publish(groups + i, boxes[i], 100 + i, w);
		assert(groups[i].permit && boxes[i][8] == 1);
	}
	calls = 0;
}

static void ownership(void)
{
	u32 *cfg = memory + 0x5e6010 / 4;
	u32 *stats = memory + 0x5e7000 / 4;
	u32 *map = memory + 0x61e000 / 4;
	u64 state;

	reset();
	pool.mask = 0;
	assert(ifc_auto_set(groups, 2) == -EINVAL);
	assert(ifc_auto_set(groups, 1) == -EAGAIN);
	map[0] = 0x49464d31;
	map[1] = cfg[1] = cfg[12] = stats[0] = 1;
	map[2] = stats[1] = gen;
	cfg[9] = 1;
	assert(ifc_auto_set(groups, 1) == -EAGAIN);
	cfg[9] = 0;
	assert(!ifc_auto_set(groups, 1));
	assert(!ifc_auto_get(groups, &state) && state && pool.mask == 3);
	assert(ifc_set(groups, 0) == -EBUSY && ifc_set(groups, 13) == -EBUSY);
	assert(!ifc_auto_set(groups, 0));
	assert(!ifc_auto_get(groups, &state) && !state && !groups->arming);
	assert(!ifc_set(groups, 15));
	assert(ifc_auto_set(groups, 1) == -EBUSY);
	assert(!ifc_auto_set(groups, 0) && groups->arming && pool.mask == 3);
	assert(!ifc_set(groups, 0));
	puts("PASS persistent profile validation and exclusive ownership");
}

static void mixed_leases(void)
{
	struct ifc_choice udp = { .pair = {
		{ .orig = { .src_ip = 1, .dest_ip = 2, .ports = 0x12345678 },
		  .nat = { .src_ip = 3, .dest_ip = 2, .ports = 0x43215678 }, .generation = 1 },
		{ .orig = { .src_ip = 2, .dest_ip = 3, .ports = 0x56784321 },
		  .nat = { .src_ip = 2, .dest_ip = 1, .ports = 0x56781234 }, .generation = 1 },
	} };
	struct ifc_choice tcp = udp;
	u32 counts[4] = { 1, 0, 1, 0 };

	reset();
	tcp.pair[0].tcp = tcp.pair[1].tcp = true;
	assert(ifc_nat_pair(udp.pair, udp.pair + 1));
	assert(ifc_nat_pair(tcp.pair, tcp.pair + 1));
	assert(!ifc_nat_pair(tcp.pair, udp.pair + 1));
	assert(!ifc_same(udp.pair, tcp.pair));
	assert(!ifc_same_key(udp.pair, tcp.pair));
	assert(!ifc_tuple_pair(udp.pair, tcp.pair));
	pool.backoff[0].key = udp.pair[0];
	pool.backoff[0].until = jiffies + HZ;
	assert(ifc_deferred(&pool, &udp) && !ifc_deferred(&pool, &tcp));
	tcp.pair[0].slot = 2;
	tcp.pair[1].slot = 3;
	udp.pair[1].slot = 1;
	ifc_assign(groups, &tcp, jiffies);
	ifc_assign(groups + 1, &udp, jiffies);
	assert(!ifc_start(groups, false));
	for (unsigned int round = 0; round < 2; round++) {
		for (unsigned int index = 0; index < 2; index++) {
			struct airoha_ifc *group = groups + index;
			bool bounded = index == round;

			assert(group->tcp == bounded && group->bounded == bounded);
			assert(rows[index].tcam[0][1][0] == (bounded ? IPPROTO_TCP : IPPROTO_UDP));
			ifc_publish(group, boxes[index], group->lease, counts);
			assert(boxes[index][1] == (bounded ? IFC_TCP : IFC_UDP));
			assert(boxes[index][8] && boxes[index][9] == group->pair[0].slot);
		}
		if (!round) {
			assert(!ifc_disable_group(groups + 1));
			assert(!ifc_replace(groups, &udp, jiffies));
			assert(!ifc_replace(groups + 1, &tcp, jiffies));
		}
	}
	assert(!ifc_stop(groups));
	verify_stop(false);
	puts("PASS TCP/UDP tuple collisions, protocol-specific backoff, TCAM and mailbox rotation");
}

static void scheduler(void)
{
	static const u32 delays[] = { 5000, 10000, 20000, 30000, 30000 };
	begin();
	pool.persistent = true;
	pool.until = jiffies + 60 * HZ;
	pool.previous = pool.eligible = pool.measured = 2;
	candidate_result = -ENOSPC;
	for (u32 index = 0; index < ARRAY_SIZE(delays); index++) {
		groups->work.pending = 0;
		ifc_schedule(groups);
		verify_stop(false);
		assert(pool.persistent && pool.mask == 3 && groups->arming);
		assert(!pool.previous && !pool.eligible && !pool.waiting && !pool.measured);
		assert(!groups->failures && !groups->rejected && pool.overflow == index + 1);
		assert(pool.retry_ms == delays[index] && groups->work.pending == delays[index]);
		jiffies += groups->work.pending;
	}
	assert(jiffies > pool.until);
	candidate_result = 0;
	ifc_schedule(groups);
	assert(!pool.retry_ms && groups->arming && !groups->active && pool.waiting == 2);
	assert(groups->work.pending == 510);
	jiffies += 1020;
	ifc_schedule(groups);
	assert(groups->active && !groups->arming && !pool.waiting && groups->epoch == 2);
	assert(pool.persistent && pool.mask == 3 && groups->count == 2 && hw.cfg == (CFG | 1));
	candidate_result = -ENOSPC;
	ifc_schedule(groups);
	assert(pool.retry_ms == 5000 && pool.overflow == 6);
	assert(!ifc_auto_set(groups, 0) && !pool.persistent && !pool.mask && !pool.retry_ms);
	verify_stop(false);
	begin();
	pool.persistent = true;
	fail_disable = true;
	ifc_schedule(groups);
	verify_stop(true);
	assert(!pool.persistent && !pool.mask && !pool.retry_ms && !groups->arming);
	begin();
	pool.until = jiffies + 60 * HZ;
	ifc_schedule(groups);
	verify_stop(false);
	assert(!pool.mask && !pool.retry_ms && pool.overflow == 1 && groups->rejected == 1);
	puts("PASS persistent overflow delays 5/10/20/30/30 s, restart after 95 s, "
	     "backoff reset, cancellation, isolation and timed overflow");
}

int main(void)
{
	ownership();
	mixed_leases();
	scheduler();
	/* 64 action checks, 2 saves, then 2 installs with readback. */
	const int setup = 64 + 2 * 21, install = 12 + 21;
	for (int n = 1; n <= setup + 2 * install; n++) {
		reset();
		timeout_at = n;
		assert(ifc_start(groups, false) < 0);
		assert(!groups->work.pending && groups->failures == (n > setup));
		verify_stop(false);
	}
	for (int i = 0; i < 2; i++) {
		reset();
		corrupt_at = setup + (i + 1) * install;
		assert(ifc_start(groups, false) == -EIO);
		verify_stop(false);
		begin();
		assert(!ifc_disable_group(groups + i));
		assert(!boxes[i][8] && !boxes[i][2] && !groups[i].permit);
		assert(groups[!i].permit && boxes[!i][8] && boxes[!i][2] == 100U + !i);
		assert(!ifc_set(groups, 0));
		verify_stop(false);
	}
	for (int n = 1; n <= 84; n++) {
		begin();
		timeout_at = n;
		assert(ifc_set(groups, 0) == -EIO);
		verify_stop(true);
		assert(!memcmp(&rows[n <= 42], &original[n <= 42], sizeof(rows[0])));
		if ((n - 1) % 42 < 21) continue;
		begin();
		corrupt_at = n;
		assert(ifc_set(groups, 0) == -EIO);
		verify_stop(true);
	}
	reset();
	changed = true;
	assert(ifc_start(groups, false) == -EIO);
	verify_stop(false);
	reset();
	fail_enable = true;
	assert(ifc_start(groups, false) == -EIO);
	verify_stop(false);
	begin();
	fail_disable = true;
	assert(ifc_set(groups, 0) == -EIO && !calls);
	verify_stop(true);
	puts("PASS 172 start timeouts, 2 action mismatches, 2 independent releases, "
	     "84 restore timeouts, 42 restore mismatches, generation and CFG failures");
}
