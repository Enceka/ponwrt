"""Compile the production meter allocator against a fault-injected QDMA model."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


HEADER = (Path(__file__).resolve().parents[2] /
          'files-6.18/drivers/net/ethernet/airoha/airoha_ppe_meter.h')

SHIM = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#define BIT(index) (1U << (index))
#define FIELD_GET(mask, value) (((value) & (mask)) >> __builtin_ctz(mask))
#define FIELD_PREP(mask, value) (((value) << __builtin_ctz(mask)) & (mask))
#define AIROHA_NUM_RX_RING 32
#define AIROHA_FOE_SHAPER_ID 0x00ff0000U
#define AIROHA_FOE_IB1_BIND_PACKET_TYPE (7U << 25)
#define AIROHA_FOE_IB2_PSE_QOS BIT(9)
#define AIROHA_FOE_IB2_PSE_PORT (15U << 5)
#define PPE_PKT_TYPE_IPV4_HNAPT 0
#define PPE_PKT_TYPE_IPV6_ROUTE_5T 5
#define FE_PSE_PORT_GDM3 3
#define REG_INGRESS_TRTCM_CFG 0x70
#define INGRESS_TRTCM_EN_MASK BIT(31)
#define INGRESS_TRTCM_MODE_MASK BIT(30)
#define USEC_PER_SEC 1000000U
#define U32_MAX UINT32_MAX
#define GFP_KERNEL 0
#define check_mul_overflow(first, second, result) __builtin_mul_overflow(first, second, result)
#define div_u64(value, divisor) ((value) / (divisor))
#define fls(value) (32 - __builtin_clz((unsigned int)(value)))
#define lockdep_assert_held(lock) ((void)(lock))
static int flow_offload_mutex;
static unsigned int allocations, writes, reads, failure_write, failure_read;
static bool allocation_failure, persistent_failure, partial_write;
static unsigned int warnings;
static void *test_allocate(size_t size)
{
    if (allocation_failure)
        return NULL;
    void *memory = calloc(1, size);
    if (memory)
        allocations++;
    return memory;
}
static void test_free(void *memory) { allocations--; free(memory); }
#define kzalloc(size, flags) test_allocate(size)
#define kfree(memory) test_free(memory)
#define dev_warn(...) ((void)warnings++)
struct list_head { struct list_head *next, *prev; };
static void INIT_LIST_HEAD(struct list_head *head) { head->next = head->prev = head; }
static void list_add_tail(struct list_head *node, struct list_head *head)
{
    node->prev = head->prev;
    node->next = head;
    head->prev->next = node;
    head->prev = node;
}
static void list_del(struct list_head *node)
{
    node->next->prev = node->prev;
    node->prev->next = node->next;
}
#define CONTAINER(node, type, member) ((type *)((char *)(node) - offsetof(type, member)))
#define list_for_each_entry(entry, head, member) \
    for (struct list_head *cursor = (head)->next; \
         cursor != (head) && ((entry) = CONTAINER(cursor, __typeof__(*(entry)), member), 1); \
         cursor = cursor->next)
#define list_for_each_entry_safe(entry, temporary, head, member) \
    for (struct list_head *cursor = (head)->next, *following = cursor->next; \
         cursor != (head) && ((entry) = CONTAINER(cursor, __typeof__(*(entry)), member), \
         (temporary) = following == (head) ? NULL : CONTAINER(following, __typeof__(*(entry)), member), 1); \
         cursor = following, following = cursor->next)
struct airoha_qdma { u64 parameters[128][4]; u32 configuration; };
struct airoha_eth { struct airoha_qdma qdma[2]; bool supported; void *dev; };
struct airoha_gdm_dev { struct airoha_qdma *qdma; };
struct airoha_ppe { struct airoha_eth *eth; struct list_head meters; };
struct airoha_foe_entry {
    u32 ib1;
    struct { u32 data, ib2; } ipv4;
    struct { u32 data, ib2; } ipv6;
};
struct airoha_ppe_meter;
struct airoha_flow_table_entry {
    struct airoha_foe_entry data;
    struct airoha_gdm_dev *egress_dev;
    struct airoha_ppe_meter *meter;
};
enum { FLOW_ACTION_DROP, FLOW_ACTION_PIPE, FLOW_ACTION_ACCEPT };
struct flow_action_police {
    u32 burst;
    u64 rate_bytes_ps, peakrate_bytes_ps;
    u32 avrate;
    uint16_t overhead;
    u64 burst_pkt, rate_pkt_ps;
    u32 mtu;
    struct { int act_id; u32 extval; } exceed, notexceed;
};
struct flow_action_entry { u32 hw_index; struct flow_action_police police; };
static bool airoha_is_7581(struct airoha_eth *eth) { return eth->supported; }
static struct airoha_qdma *airoha_qdma_deref(struct airoha_gdm_dev *dev) { return dev->qdma; }
static u32 airoha_qdma_rr(struct airoha_qdma *qdma, u32 address)
{
    assert(address == REG_INGRESS_TRTCM_CFG);
    return qdma->configuration;
}
static int airoha_qdma_meter_read(struct airoha_qdma *qdma, unsigned int id,
                                  unsigned int type, u64 *value)
{
    assert(id >= 32 && id < 127 && type < 4);
    reads++;
    if (reads == failure_read)
        return -EIO;
    *value = qdma->parameters[id][type];
    return 0;
}
static int airoha_qdma_meter_write(struct airoha_qdma *qdma, unsigned int id,
                                   unsigned int type, u64 value)
{
    assert(id >= 32 && id < 127 && type < 4);
    writes++;
    bool failed = writes == failure_write || (persistent_failure && writes >= failure_write);
    if (!failed || partial_write)
        qdma->parameters[id][type] = value;
    return failed ? -EIO : 0;
}
'''

CASES = r'''
static struct airoha_eth ethernet;
static struct airoha_ppe ppe;
static struct airoha_gdm_dev ports[2];
static struct flow_action_entry action;
static u64 protected_parameters[2][33][4];

static void initialize(void)
{
    assert(!allocations);
    memset(&ethernet, 0, sizeof(ethernet));
    ethernet.supported = true;
    ppe.eth = &ethernet;
    INIT_LIST_HEAD(&ppe.meters);
    writes = reads = failure_write = failure_read = warnings = 0;
    allocation_failure = persistent_failure = partial_write = false;
    for (unsigned int bank = 0; bank < 2; bank++) {
        ethernet.qdma[bank].configuration = 0x8008007d;
        ports[bank].qdma = &ethernet.qdma[bank];
        for (unsigned int id = 0; id < 33; id++) {
            for (unsigned int type = 0; type < 4; type++) {
                u64 value = 0xabcdef0000000000ULL | (bank << 20) | (id << 8) | type;
                protected_parameters[bank][id][type] = value;
                ethernet.qdma[bank].parameters[id == 32 ? 127 : id][type] = value;
            }
        }
    }
    memset(&action, 0, sizeof(action));
    action.hw_index = 0x53520010;
    action.police.rate_bytes_ps = 12500000;
    action.police.burst = 131072;
    action.police.exceed.act_id = FLOW_ACTION_DROP;
    action.police.notexceed.act_id = FLOW_ACTION_PIPE;
}

static struct airoha_flow_table_entry flow(unsigned int bank, bool ipv6, bool wed)
{
    struct airoha_flow_table_entry entry = {0};
    entry.data.ib1 = (ipv6 ? PPE_PKT_TYPE_IPV6_ROUTE_5T : PPE_PKT_TYPE_IPV4_HNAPT) << 25;
    entry.data.ipv4.data = entry.data.ipv6.data = 0x007f4800;
    if (wed) {
        if (ipv6)
            entry.data.ipv6.ib2 = BIT(9) | (FE_PSE_PORT_GDM3 << 5);
        else
            entry.data.ipv4.ib2 = BIT(9) | (FE_PSE_PORT_GDM3 << 5);
    } else {
        entry.egress_dev = &ports[bank];
    }
    return entry;
}

static unsigned int meter_count(void)
{
    struct airoha_ppe_meter *meter;
    unsigned int count = 0;
    list_for_each_entry(meter, &ppe.meters, list)
        count++;
    return count;
}

static void protected_unchanged(void)
{
    for (unsigned int bank = 0; bank < 2; bank++)
        for (unsigned int id = 0; id < 33; id++)
            assert(!memcmp(protected_parameters[bank][id],
                           ethernet.qdma[bank].parameters[id == 32 ? 127 : id],
                           sizeof(protected_parameters[bank][id])));
}

static void shared_and_banks(void)
{
    initialize();
    struct airoha_flow_table_entry first = flow(0, false, false);
    struct airoha_flow_table_entry second = flow(0, true, true);
    struct airoha_flow_table_entry third = flow(1, false, false);
    assert(!airoha_ppe_meter_get(&ppe, &first, &action));
    unsigned int programmed = writes;
    assert(!airoha_ppe_meter_get(&ppe, &second, &action));
    assert(writes == programmed && first.meter == second.meter && first.meter->users == 2);
    assert(!airoha_ppe_meter_get(&ppe, &third, &action));
    assert(meter_count() == 2 && third.meter != first.meter);
    assert(FIELD_GET(AIROHA_FOE_SHAPER_ID, first.data.ipv4.data) == 32);
    assert(FIELD_GET(AIROHA_FOE_SHAPER_ID, second.data.ipv6.data) == 32);
    assert(ethernet.qdma[0].parameters[32][0] == 4);
    assert(ethernet.qdma[0].parameters[32][1] == 100000);
    assert(ethernet.qdma[0].parameters[32][2] == 7);
    programmed = writes;
    airoha_ppe_meter_put(&first);
    assert(writes == programmed && second.meter->users == 1);
    airoha_ppe_meter_put(&second);
    airoha_ppe_meter_put(&third);
    assert(!meter_count() && !allocations);
    protected_unchanged();
}

static void profiles_and_modes(void)
{
    initialize();
    struct airoha_flow_table_entry first = flow(0, false, false);
    struct airoha_flow_table_entry other = flow(0, false, false);
    assert(!airoha_ppe_meter_get(&ppe, &first, &action));
    action.police.rate_bytes_ps++;
    assert(airoha_ppe_meter_get(&ppe, &other, &action) == -EBUSY);
    assert(first.meter->users == 1 && !other.meter);
    action.police.rate_bytes_ps--;
    action.police.burst++;
    assert(airoha_ppe_meter_get(&ppe, &other, &action) == -EBUSY);
    action.police.burst--;
    ethernet.qdma[0].configuration |= INGRESS_TRTCM_MODE_MASK;
    assert(airoha_ppe_meter_get(&ppe, &other, &action) == -EOPNOTSUPP);
    ethernet.qdma[0].configuration = 0x8008007e;
    assert(airoha_ppe_meter_get(&ppe, &other, &action) == -EBUSY);
    ethernet.qdma[0].configuration = 0x8008007d;
    airoha_ppe_meter_put(&first);
    assert(!allocations);
}

static void failure_rollback(void)
{
    for (unsigned int point = 1; point <= 5; point++) {
        for (unsigned int partial = 0; partial <= 1; partial++) {
            initialize();
            struct airoha_flow_table_entry entry = flow(0, false, false);
            u64 original[4] = {0x10, 0x1234, 8, 0xfedcba9876543210ULL};
            memcpy(ethernet.qdma[0].parameters[32], original, sizeof(original));
            failure_write = point;
            partial_write = partial;
            assert(airoha_ppe_meter_get(&ppe, &entry, &action) == -EIO);
            assert(!entry.meter && !allocations && !meter_count());
            assert(!memcmp(ethernet.qdma[0].parameters[32], original, sizeof(original)));
            protected_unchanged();
        }
    }
}

static void quarantines(void)
{
    initialize();
    struct airoha_flow_table_entry first = flow(0, false, false);
    struct airoha_flow_table_entry second = flow(0, false, false);
    failure_write = 2;
    persistent_failure = true;
    assert(airoha_ppe_meter_get(&ppe, &first, &action) == -EIO);
    assert(meter_count() == 1 && !first.meter);
    persistent_failure = false;
    assert(airoha_ppe_meter_get(&ppe, &first, &action) == -EIO);
    action.hw_index++;
    assert(!airoha_ppe_meter_get(&ppe, &second, &action));
    assert(second.meter->id == 33);
    second.meter->quarantined = true;
    airoha_ppe_meter_put(&second);
    assert(meter_count() == 2);
    airoha_ppe_meter_cleanup(&ppe);
    assert(!allocations && !meter_count());
    protected_unchanged();
}

static void exhausted_and_reused(void)
{
    initialize();
    struct airoha_flow_table_entry entries[96];
    for (unsigned int index = 0; index < 95; index++) {
        entries[index] = flow(0, false, false);
        action.hw_index++;
        assert(!airoha_ppe_meter_get(&ppe, &entries[index], &action));
        assert(entries[index].meter->id == index + 32);
    }
    entries[95] = flow(0, false, false);
    action.hw_index++;
    assert(airoha_ppe_meter_get(&ppe, &entries[95], &action) == -ENOSPC);
    airoha_ppe_meter_put(&entries[40]);
    assert(!airoha_ppe_meter_get(&ppe, &entries[95], &action));
    assert(entries[95].meter->id == 72);
    for (unsigned int index = 0; index < 96; index++)
        airoha_ppe_meter_put(&entries[index]);
    assert(!allocations && !meter_count());
    protected_unchanged();
}

static void busy_hardware_and_read_failures(void)
{
    initialize();
    struct airoha_flow_table_entry entry = flow(0, false, false);
    ethernet.qdma[0].parameters[32][0] = 4;
    assert(!airoha_ppe_meter_get(&ppe, &entry, &action));
    assert(entry.meter->id == 33);
    airoha_ppe_meter_put(&entry);
    assert(ethernet.qdma[0].parameters[32][0] == 4);
    for (unsigned int point = 1; point <= 4; point++) {
        initialize();
        entry = flow(0, false, false);
        failure_read = point;
        assert(airoha_ppe_meter_get(&ppe, &entry, &action) == -EIO);
        assert(!allocations && !writes && !entry.meter);
    }
    initialize();
    entry = flow(0, false, false);
    allocation_failure = true;
    assert(airoha_ppe_meter_get(&ppe, &entry, &action) == -ENOMEM);
    assert(!writes && !entry.meter);
}

static void validation_and_encoding(void)
{
    initialize();
    assert(!airoha_ppe_meter_validate(&action));
    struct flow_action_entry changed;
    for (unsigned int field = 0; field < 12; field++) {
        changed = action;
        switch (field) {
        case 0: changed.hw_index = 0; break;
        case 1: changed.police.rate_bytes_ps = 0; break;
        case 2: changed.police.burst = 2047; break;
        case 3: changed.police.peakrate_bytes_ps = 1; break;
        case 4: changed.police.avrate = 1; break;
        case 5: changed.police.overhead = 1; break;
        case 6: changed.police.rate_pkt_ps = 1; break;
        case 7: changed.police.burst_pkt = 1; break;
        case 8: changed.police.mtu = 1; break;
        case 9: changed.police.exceed.act_id = FLOW_ACTION_ACCEPT; break;
        case 10: changed.police.notexceed.act_id = FLOW_ACTION_ACCEPT; break;
        case 11: changed.police.notexceed.extval = 1; break;
        }
        assert(airoha_ppe_meter_validate(&changed) == -EOPNOTSUPP);
    }
    u64 tokens;
    u32 shift;
    assert(!airoha_ppe_meter_encode(12500000, 131072, 0x8008007d, &tokens, &shift));
    assert(tokens == 100000 && shift == 7);
    assert(!airoha_ppe_meter_encode(12500000, 131073, 0x8008007d, &tokens, &shift));
    assert(tokens == 100000 && shift == 8);
    assert(airoha_ppe_meter_encode(UINT64_MAX, 131072, 0x8008007d, &tokens, &shift) == -ERANGE);
    assert(airoha_ppe_meter_encode(1, 131072, 0x8008007d, &tokens, &shift) == -ERANGE);
    assert(airoha_ppe_meter_encode(12500000, 131072, 0xc008007d, &tokens, &shift) == -EOPNOTSUPP);
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    const char *name = argv[1];
    if (!strcmp(name, "shared")) shared_and_banks();
    else if (!strcmp(name, "profiles")) profiles_and_modes();
    else if (!strcmp(name, "rollback")) failure_rollback();
    else if (!strcmp(name, "quarantines")) quarantines();
    else if (!strcmp(name, "exhaustion")) exhausted_and_reused();
    else if (!strcmp(name, "reads")) busy_hardware_and_read_failures();
    else if (!strcmp(name, "validation")) validation_and_encoding();
    else return 2;
    assert(!allocations);
    return 0;
}
'''


class NativePoliceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix='native-police-test-')
        directory = Path(cls.directory.name)
        header = '\n'.join(line for line in HEADER.read_text().splitlines()
                           if not line.startswith('#include'))
        main_part = header.split('static int airoha_ppe_meters_show', 1)[0]
        cleanup = header.split('static void airoha_ppe_meter_cleanup', 1)[1]
        source = directory / 'native-police.c'
        source.write_text(SHIM + main_part + 'static void airoha_ppe_meter_cleanup' + cleanup + CASES)
        cls.program = directory / 'native-police'
        command = shlex.split(os.environ.get('CC', 'cc'))
        subprocess.run(command + ['-std=gnu11', '-Wall', '-Wextra', '-Werror',
                                  '-Wno-unused-but-set-variable', str(source),
                                  '-o', str(cls.program)], check=True)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def run_case(self, name):
        subprocess.run([str(self.program), name], check=True)

    def test_shared_action_banks_and_ipv6_wed(self):
        self.run_case('shared')

    def test_profile_and_global_mode_conflicts(self):
        self.run_case('profiles')

    def test_all_programming_steps_rollback_partial_writes(self):
        self.run_case('rollback')

    def test_failed_restore_and_invalidation_quarantine(self):
        self.run_case('quarantines')

    def test_exhaustion_and_last_reference_reuse(self):
        self.run_case('exhaustion')

    def test_busy_foreign_meter_read_and_allocation_failures(self):
        self.run_case('reads')

    def test_action_semantics_and_64bit_encoding(self):
        self.run_case('validation')


if __name__ == '__main__':
    unittest.main()
