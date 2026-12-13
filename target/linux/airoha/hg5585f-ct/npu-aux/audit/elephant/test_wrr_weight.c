#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t u32;
typedef uint16_t u16;
enum tx_sched_mode { TC_SCH_SP };
struct airoha_qdma {
	void *regs;
	u16 weights[32][8];
	u32 counters[32], prob, cngst;
};
struct net_device { int reg_state; const char *name; };
struct airoha_gdm_dev { struct net_device dev; struct airoha_qdma *qdma; };
struct airoha_gdm_port { int id; struct airoha_gdm_dev *devs[1]; };
struct airoha_eth {
	struct airoha_qdma qdma[2];
	struct airoha_gdm_port *ports[1];
};
struct airoha_ppe {
	struct airoha_eth *eth;
	u32 sqm_chan_mask[2], sqm_chan_rate[2][32], sqm_chan_bucket[2][32];
	u32 sqm_chan_mode[2][32], sqm_cntr_chan[2];
	bool sqm_wred_saved[2], sqm_cntr_armed[2];
};
struct seq_file { char text[2048]; size_t used; };

static int flow_offload_mutex, rcu, commands, writes, timeout_at, mismatch_at;
static u32 status, trace[32];

#define AIROHA_MAX_NUM_QDMA 2
#define AIROHA_NUM_QOS_QUEUES 8
#define AIROHA_NUM_QOS_CHANNELS 4
#define AIROHA_SQM_CNTR_TX_BASE 16
#define AIROHA_SQM_CNTR_DROP_BASE 24
#define NETREG_REGISTERED 1
#define BIT(bit) (1U << (bit))
#define ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))
#define FIELD_PREP(mask, value) (((u32)(value) << __builtin_ctz(mask)) & (mask))
#define FIELD_GET(mask, value) (((value) & (mask)) >> __builtin_ctz(mask))
#define REG_TXWRR_WEIGHT_CFG 0x1024
#define TWRR_RW_CMD_MASK BIT(31)
#define TWRR_RW_CMD_DONE BIT(30)
#define TWRR_CHAN_IDX_MASK 0xf80000U
#define TWRR_QUEUE_IDX_MASK 0x070000U
#define TWRR_VALUE_MASK 0xffffU
#define REG_TXQ_WRED_NORM_PROB 32
#define REG_TXQ_CNGST_CFG 33
#define TXQ_CNGST_WRED_EN BIT(28)
#define REG_CNTR_VAL(index) (index)
#define USEC_PER_MSEC 1000
#define mutex_lock(ptr) assert(!rcu && !(*(ptr))++)
#define mutex_unlock(ptr) assert((*(ptr))-- == 1)
#define rcu_read_lock() assert(!rcu++)
#define rcu_read_unlock() assert(rcu-- == 1)
#define rcu_dereference(ptr) (assert(rcu), (ptr))
#define netdev_from_priv(priv) (&(priv)->dev)
#define min_t(type, left, right) ((left) < (right) ? (left) : (right))
#define seq_printf(out, ...) do { \
	(out)->used += snprintf((out)->text + (out)->used, sizeof((out)->text) - (out)->used, \
				__VA_ARGS__); \
	assert((out)->used < sizeof((out)->text)); \
} while (0)
#define seq_putc(out, ch) seq_printf(out, "%c", ch)
#define airoha_npu_sqm_disable_meters(...) unexpected()
#define airoha_qdma_set_tx_rate_limit_raw(...) unexpected()
#define airoha_qdma_set_chan_tx_sched_raw(dev, ch, mode, values, count) ((void)(values), unexpected())
#define airoha_npu_sqm_cntr_disarm(...) abort()
#define airoha_npu_sqm_cntr_arm(...) abort()
#define airoha_npu_sqm_set_wred(...) unexpected()
#define airoha_npu_sqm_parse_mode(...) unexpected()
#define read_poll_timeout(op, value, done, delay, timeout, sleep_first, dev, reg) ({ \
	assert((delay) == 10 && (timeout) == 10000 && !(sleep_first)); \
	(value) = op(dev, reg); \
	(done) ? 0 : -ETIMEDOUT; \
})

static int unexpected(void)
{
	abort();
}

static int kstrtouint(const char *text, unsigned int base, u32 *result)
{
	char *end;
	unsigned long value = strtoul(text, &end, base);

	if (end == text || *end || *text == '-' || value > UINT32_MAX)
		return -EINVAL;
	*result = value;
	return 0;
}

static void airoha_qdma_wr(struct airoha_qdma *qdma, u32 reg, u32 cmd)
{
	u16 *weight = &qdma->weights[(cmd >> 19) & 31][(cmd >> 16) & 7];

	assert(flow_offload_mutex && qdma->regs && reg == REG_TXWRR_WEIGHT_CFG);
	assert(commands < ARRAY_SIZE(trace));
	trace[commands++] = cmd;
	if (cmd & BIT(31)) {
		writes++;
		*weight = cmd & 0xffff;
	} else {
		assert(!(cmd & 0xffff));
	}
	status = *weight ^ (commands == mismatch_at);
	if (commands != timeout_at)
		status |= BIT(30);
}

static u32 airoha_qdma_rr(struct airoha_qdma *qdma, u32 reg)
{
	assert(flow_offload_mutex && qdma->regs);
	if (reg == REG_TXWRR_WEIGHT_CFG)
		return status;
	if (reg == REG_TXQ_WRED_NORM_PROB)
		return qdma->prob;
	if (reg == REG_TXQ_CNGST_CFG)
		return qdma->cngst;
	assert(reg >= 16 && reg < 32);
	return qdma->counters[reg];
}

#include "weight_functions.h"

static void update(struct airoha_ppe *ppe, const char *cmd, int result,
		   int expected_commands, int expected_writes, u16 weight)
{
	struct airoha_eth expected = *ppe->eth;
	struct airoha_ppe metadata = *ppe;

	commands = writes = 0;
	assert(airoha_npu_sqm_qos_write(ppe, cmd) == result);
	assert(!flow_offload_mutex && commands == expected_commands && writes == expected_writes);
	assert(!memcmp(&metadata, ppe, sizeof(metadata)));
	if (commands)
		assert(trace[0] == BIT(16));
	if (writes)
		assert(trace[1] == (BIT(31) | BIT(16) | weight));
	if (commands > 2 && timeout_at != 2)
		assert(trace[2] == BIT(16));
	if (writes == 2)
		assert(trace[commands - 1] == (BIT(31) | BIT(16) | expected.qdma[0].weights[0][1]));
	if (!result)
		expected.qdma[0].weights[0][1] = weight;
	assert(!memcmp(&expected, ppe->eth, sizeof(expected)));
}

static void show(struct airoha_ppe *ppe, int failure)
{
	struct seq_file output = {};
	char expected[2048], error[32];

	commands = writes = 0;
	timeout_at = failure;
	airoha_npu_sqm_qos_show(&output, ppe);
	assert(!flow_offload_mutex && !rcu && !writes && commands == (failure ? failure + 8 : 16));
	snprintf(error, sizeof(error), "err=%d", -ETIMEDOUT);
	snprintf(expected, sizeof(expected),
		 "port lan1 gdm=4 qdma=0 chan=0\n"
		 "wred qdma=0 enabled=1 prob=260d0502 cngst=f00700fa\n"
		 "chan qdma=0 ch=0 rate_kbps=300000 bucket_kib=256 mode=3\n"
		 "weights qdma=0 ch=0 %s\n"
		 "chan qdma=0 ch=2 rate_kbps=100000 bucket_kib=256 mode=3\n"
		 "weights qdma=0 ch=2 16 17 18 19 20 21 22 23\n"
		 "queue_tx qdma=0 ch=0 16 17 18 19 20 21 22 23\n"
		 "queue_drop qdma=0 ch=0 24 25 26 27 28 29 30 31\n",
		 failure ? error : "0 4 2 3 4 5 6 7");
	assert(!strcmp(output.text, expected));
}

int main(void)
{
	struct airoha_eth eth = {};
	struct airoha_gdm_dev dev = { { NETREG_REGISTERED, "lan1" }, &eth.qdma[0] };
	struct airoha_gdm_port port = { 4, { &dev } };
	struct airoha_ppe ppe = {
		.eth = &eth, .sqm_chan_mask = { 5 }, .sqm_cntr_armed = { true },
		.sqm_chan_rate = { { 300000, 0, 100000 } },
		.sqm_chan_bucket = { { 256, 0, 256 } }, .sqm_chan_mode = { { 3, 0, 3 } },
	};
	const char *invalid[] = {
		"weight 2 0 1 4", "weight 0 32 1 4", "weight 0 0 8 1", "weight 0 0 1 256",
		"weight", "weight 0 0 1", "weight 0 0 1 4 junk", "weight 0 0 1 4x",
		"weight 0 0 1 -1", "weight 0 0 1 4294967296", "weight 000000000000 1 4",
	};

	eth.ports[0] = &port;
	eth.qdma[0].regs = &eth;
	eth.qdma[0].prob = 0x260d0502;
	eth.qdma[0].cngst = 0xf00700fa;
	for (int channel = 0; channel < 32; channel++) {
		eth.qdma[0].counters[channel] = channel;
		for (int queue = 0; queue < 8; queue++)
			eth.qdma[0].weights[channel][queue] = channel * 8 + queue;
	}
	update(&ppe, "weight 0 0 1 0", 0, 3, 1, 0);
	update(&ppe, "weight 0 0 1 255", 0, 3, 1, 255);
	update(&ppe, "weight 0 0 1 4\n", 0, 3, 1, 4);
	puts("PASS isolated WRR updates, hardware readback and preserved state");
	for (int index = 0; index < ARRAY_SIZE(invalid); index++)
		update(&ppe, invalid[index], -EINVAL, 0, 0, 0);
	update(&ppe, "weight 1 0 1 4", -ENODEV, 0, 0, 0);
	puts("PASS invalid and unavailable targets issue no commands");
	timeout_at = 1;
	update(&ppe, "weight 0 0 1 0", -ETIMEDOUT, 1, 0, 0);
	timeout_at = 2;
	update(&ppe, "weight 0 0 1 0", -ETIMEDOUT, 3, 2, 0);
	timeout_at = 3;
	update(&ppe, "weight 0 0 1 0", -ETIMEDOUT, 4, 2, 0);
	timeout_at = 0;
	mismatch_at = 3;
	update(&ppe, "weight 0 0 1 0", -EIO, 4, 2, 0);
	puts("PASS initial timeout, write timeout, verify timeout and mismatch rollback");
	mismatch_at = 0;
	show(&ppe, 0);
	show(&ppe, 5);
	puts("PASS complete SQM output and per-channel read error recovery");
	return 0;
}
