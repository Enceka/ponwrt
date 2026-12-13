#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint32_t u32;
typedef uint64_t u64;
#define __iomem
#define DECLARE_BITMAP(name, bits) u64 name[(bits) / 64]
struct delayed_work { unsigned int pending; };
struct airoha_foe_ipv4_tuple { u32 src_ip, dest_ip, ports; };
#include "ifc_types.h"

#define FIELD_GET(mask, value) (((value) & (mask)) >> __builtin_ctz(mask))
#define AIROHA_FOE_IB1_BIND_STATE (3U << 28)
#define AIROHA_FOE_IB1_BIND_PACKET_TYPE (7U << 25)
#define AIROHA_FOE_IB1_BIND_UDP (1U << 30)
#define AIROHA_FOE_IB1_BIND_PPPOE (1U << 22)
#define AIROHA_FOE_IB1_BIND_VLAN_LAYER (15U << 16)
#define AIROHA_FOE_IB2_PSE_PORT (15U << 5)
#define AIROHA_FOE_DPI (1U << 7)
#define AIROHA_FOE_QID (7U << 8)
#define AIROHA_FOE_SHAPER_ID (255U << 16)
#define REG_FE_CSR_IFC_CFG 0x200
#define CFG 0x00ffbb1eU
#define LIVE_DATA ((127U << 16) | (3U << 8) | 5U)
enum { AIROHA_FOE_STATE_INVALID, AIROHA_FOE_STATE_BIND = 2 };
enum { AIROHA_PPE_SLOT_OWNER_NONE, AIROHA_PPE_SLOT_OWNER_NF };
enum { PPE_PKT_TYPE_IPV4_HNAPT, FLOW_TYPE_L4 };
enum { HOME = 1, UP, DOWN, LIMIT };

struct airoha_foe_entry {
	u32 ib1;
	struct {
		struct airoha_foe_ipv4_tuple orig_tuple, new_tuple;
		u32 ib2, data;
	} ipv4;
};
struct airoha_flow_table_entry {
	struct airoha_flow_table_entry *next;
	struct airoha_foe_entry data;
	u32 type, hash, dpi_epoch;
	u64 slot_gen;
};
struct airoha_ppe_slot {
	u32 owner;
	u64 generation;
	void *intra;
};
struct airoha_eth { u32 cfg; };
struct airoha_ppe {
	struct airoha_eth *eth;
	u32 audit_dpi_epoch;
	struct airoha_ppe_slot slots[LIMIT];
	struct airoha_foe_entry entries[LIMIT];
	struct airoha_flow_table_entry *foe_flow[LIMIT];
};

static struct airoha_eth hw;
static struct airoha_ppe device;
static struct airoha_ifc groups[2];
static struct airoha_flow_table_entry candidate;
static u32 policy, writes, cfg_writes, verifies, revoked, timeout_slot;
static bool locked, cfg_fault, stale, entering;
static u32 up_reads;

#define spin_lock_bh(lock) do { assert(!locked); locked = true; } while (0)
#define spin_unlock_bh(lock) do { assert(locked); locked = false; } while (0)
#define lockdep_assert_held(lock) assert(locked)
#define hlist_for_each_entry(item, head, member) \
	for ((item) = *(head); (item); (item) = (item)->next)
#define airoha_ppe_get_total_sram_num_entries(ppe) LIMIT
#define airoha_ppe_foe_get_entry_hash(ppe, entry) HOME
#define airoha_ppe_l4_data(entry) (&(entry)->ipv4.data)
#define airoha_intra_evict(ppe, slot) assert((slot) == (entering ? UP : HOME))
#define ifc_revoke_slot(ppe, slot) do { assert((slot) == (entering ? HOME : UP)); revoked++; } while (0)
#define ifc_box(head) (&policy)
#define ifc_policy_gen(box) (*(box))

static u32 airoha_fe_rr(struct airoha_eth *eth, u32 reg)
{
	assert(locked && reg == REG_FE_CSR_IFC_CFG);
	return eth->cfg;
}

static void airoha_fe_wr(struct airoha_eth *eth, u32 reg, u32 value)
{
	assert(locked && reg == REG_FE_CSR_IFC_CFG && value == (CFG | entering));
	cfg_writes++;
	if (!cfg_fault)
		eth->cfg = value;
}

static struct airoha_foe_entry *airoha_ppe_foe_get_entry_locked(struct airoha_ppe *ppe, u32 slot)
{
	assert(locked && slot < LIMIT);
	if (slot == UP && ++up_reads == 2 && stale)
		ppe->entries[slot].ib1 &= ~AIROHA_FOE_IB1_BIND_STATE;
	return &ppe->entries[slot];
}

static bool airoha_ppe_foe_compare_entry(struct airoha_flow_table_entry *flow,
					struct airoha_foe_entry *entry)
{
	return !memcmp(&flow->data.ipv4.orig_tuple, &entry->ipv4.orig_tuple,
		       sizeof(entry->ipv4.orig_tuple));
}

static int airoha_ppe_foe_write_entry(struct airoha_ppe *ppe, struct airoha_foe_entry *entry,
				      u32 slot, bool wlan, bool sampled)
{
	assert(locked && !wlan && !cfg_writes && hw.cfg == (CFG | !entering));
	if (!writes) {
		assert(slot == (entering ? HOME : UP) && !sampled && !revoked);
		assert(!(entry->ib1 & AIROHA_FOE_IB1_BIND_STATE));
	} else {
		assert(writes == 1 && slot == (entering ? UP : HOME) && sampled && revoked == 1);
		assert(entry->ipv4.data == LIVE_DATA);
		entry->ib1 |= 17;
	}
	writes++;
	ppe->entries[slot] = *entry;
	return slot == timeout_slot ? -ETIMEDOUT : 0;
}

static void airoha_ppe_verify_migration(struct airoha_ppe *ppe, struct airoha_flow_table_entry *flow)
{
	assert(locked && cfg_writes == 1 && ppe->eth->cfg == (CFG | entering));
	assert(flow == &candidate && flow->hash == (entering ? UP : HOME) && writes == 2);
	verifies++;
}

#include "ifc_home.h"

static void reset(void)
{
	up_reads = writes = cfg_writes = verifies = revoked = timeout_slot = 0;
	cfg_fault = stale = entering = false;
	policy = 9;
	hw.cfg = CFG | 1;
	device = (struct airoha_ppe) {
		.eth = &hw, .audit_dpi_epoch = 42,
		.slots = {
			[HOME] = { AIROHA_PPE_SLOT_OWNER_NONE, 11 },
			[UP] = { AIROHA_PPE_SLOT_OWNER_NF, 20 },
			[DOWN] = { AIROHA_PPE_SLOT_OWNER_NF, 30 },
		},
		.foe_flow[HOME] = &candidate,
	};
	groups[0] = (struct airoha_ifc) {
		.ppe = &device, .count = 2, .cfg = CFG, .policy_gen = policy, .dpi_epoch = 42,
		.automatic = true, .tcp = true, .migrated = true, .drained = true,
		.home_slot = HOME, .home_gen = 10,
		.pair = {
			{ .slot = UP, .generation = 20, .orig = { 1, 2, 3 }, .nat = { 4, 2, 5 } },
			{ .slot = DOWN, .generation = 30 },
		},
	};
	groups[1] = groups[0];
	groups[1].direction = 1;
	device.entries[HOME].ipv4.orig_tuple = groups[0].pair[0].orig;
	device.entries[HOME].ipv4.new_tuple = groups[0].pair[0].nat;
	device.entries[UP] = device.entries[HOME];
	device.entries[UP].ib1 = AIROHA_FOE_STATE_BIND << 28;
	device.entries[UP].ipv4.ib2 = 1U << 5;
	device.entries[UP].ipv4.data = LIVE_DATA;
	candidate = (struct airoha_flow_table_entry) {
		.type = FLOW_TYPE_L4, .hash = UP, .slot_gen = 20, .dpi_epoch = 42,
		.data = device.entries[UP],
	};
	candidate.data.ipv4.data = 0;
}

static void restore(int expected)
{
	assert(ifc_switch_hash(groups, false) == expected);
	assert(!locked && cfg_writes == 1 && hw.cfg == (CFG | cfg_fault));
	assert(groups[0].home_ok == verifies);
}

static void skipped(bool eligible)
{
	struct airoha_ppe before = device;
	struct airoha_flow_table_entry original = candidate;

	spin_lock_bh(&ppe_lock);
	assert(ifc_home_flow(groups, false) == (eligible ? &candidate : NULL));
	spin_unlock_bh(&ppe_lock);
	restore(0);
	assert(!writes && !revoked && !verifies);
	assert(!memcmp(&before, &device, sizeof(device)));
	assert(!memcmp(&original, &candidate, sizeof(candidate)));
}

static void conflicts(void)
{
	for (u32 slot = HOME; slot < LIMIT; slot++) {
		reset();
		device.slots[slot].generation++;
		skipped(false);
		reset();
		device.slots[slot].owner = slot == HOME ? AIROHA_PPE_SLOT_OWNER_NF :
							 AIROHA_PPE_SLOT_OWNER_NONE;
		skipped(false);
	}
	reset();
	candidate.slot_gen++;
	skipped(false);
	reset();
	device.entries[HOME].ipv4.new_tuple.ports++;
	skipped(false);
	reset();
	device.entries[UP].ipv4.new_tuple.src_ip++;
	skipped(false);
	reset();
	candidate.data.ipv4.new_tuple.ports++;
	skipped(false);
	reset();
	groups[0].drained = false;
	skipped(true);
	reset();
	policy++;
	skipped(true);
	reset();
	hw.cfg ^= 2;
	skipped(true);
}

static void committed(int expected)
{
	restore(expected);
	assert(writes == 2 && revoked == 1 && verifies == (expected == 0));
	assert(device.slots[UP].owner == AIROHA_PPE_SLOT_OWNER_NONE);
	assert(device.slots[UP].generation == 21);
	assert(device.slots[HOME].owner == AIROHA_PPE_SLOT_OWNER_NF);
	assert(device.slots[HOME].generation == 12);
	assert(candidate.hash == HOME && candidate.slot_gen == 12);
	assert(candidate.data.ib1 == device.entries[HOME].ib1);
	assert(device.entries[HOME].ipv4.data == LIVE_DATA);
}

static void resume_test(void)
{
	for (int scenario = 0; scenario < 9; scenario++) {
		reset();
		committed(0);
		entering = true;
		writes = cfg_writes = verifies = revoked = 0;
		groups->pair[0].slot = HOME;
		groups->pair[0].generation = candidate.slot_gen;
		groups->migrated = groups->drained = false;
		groups->home_slot = DOWN;
		switch (scenario) {
		case 1: device.slots[UP].generation++; break;
		case 2: groups->resume_gen++; break;
		case 3: groups->resume_policy++; break;
		case 4: groups->resume_epoch++; break;
		case 5: groups->pair[0].orig.ports++; break;
		case 6: device.slots[UP].owner = AIROHA_PPE_SLOT_OWNER_NF; break;
		case 7: timeout_slot = UP; break;
		case 8: timeout_slot = HOME; break;
		}
		assert(ifc_switch_hash(groups, true) == (timeout_slot ? -ETIMEDOUT : 0));
		assert(!locked && hw.cfg == (CFG | !timeout_slot));
		assert(groups->resume_ok == (scenario == 0));
		assert(writes == (scenario == 0 || scenario == 7 ? 2 : scenario == 8));
		assert(candidate.hash == (writes == 2 ? UP : HOME));
	}
}

int main(void)
{
	resume_test();
	reset();
	committed(0);
	conflicts();
	reset();
	stale = true;
	restore(0);
	assert(up_reads == 2 && !writes && !revoked && !verifies);
	assert(candidate.hash == UP && candidate.slot_gen == 20);
	reset();
	timeout_slot = UP;
	restore(-ETIMEDOUT);
	assert(writes == 1 && !revoked && !verifies);
	assert(candidate.hash == UP && candidate.slot_gen == 20);
	assert(device.slots[UP].generation == 20 && device.slots[HOME].generation == 11);
	reset();
	timeout_slot = HOME;
	committed(-ETIMEDOUT);
	reset();
	cfg_fault = true;
	committed(-EIO);
	reset();
	timeout_slot = HOME;
	cfg_fault = true;
	committed(-EIO);
	puts("IFC home tests passed");
	return 0;
}
