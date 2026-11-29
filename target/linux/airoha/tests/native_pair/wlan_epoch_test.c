#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define U32_MAX UINT32_MAX
#define BIT(bit) (UINT32_C(1) << (bit))
#define GENMASK(high, low) ((UINT32_MAX >> (31 - (high))) & (UINT32_MAX << (low)))
#define FIELD_GET(mask, value) (((value) & (mask)) >> __builtin_ctz(mask))
#define FIELD_PREP(mask, value) (((u32)(value) << __builtin_ctz(mask)) & (mask))
#define DECLARE_FLEX_ARRAY(type, name) type name[0]
#define PPE_ENTRY_SIZE 80
#define FE_PSE_PORT_GDM3 3
#undef static_assert
#define static_assert(expression) _Static_assert(expression, #expression)
#include "wlan_epoch_types.inc"

enum { FLOW_TYPE_L4, FLOW_TYPE_L2, FLOW_TYPE_L2_SUBFLOW };
struct airoha_ct_bridge_peer { u32 epoch; };
struct hlist_node { bool linked; };
struct airoha_flow_table_entry {
    struct hlist_node list;
    struct airoha_flow_table_entry *next;
    void *egress_dev;
    struct airoha_ct_bridge_peer ct_dest;
    struct airoha_foe_entry data;
    int type, ct_bridge_node;
    u32 hash;
    u64 ct_bridge_generation;
    bool ct_bridge;
};
struct airoha_ppe {
    void *eth;
    bool ct_host_ppe, ct_stopping, ct_native_pairs, ct_bridge_failed;
    u32 ct_wlan_epoch[2][151];
    bool ct_wlan_blocked[2][151];
    struct airoha_flow_table_entry *foe_flow[1];
    int l2_flows, ct_bridge_flows;
};
struct sk_buff { int unused; };
static int ppe_lock, airoha_l2_flow_table_params;
static struct airoha_foe_entry learned;
static unsigned commits, links, cases;
#define lockdep_assert_held(lock) assert(*(lock))
static void spin_lock_bh(int *lock) { assert(!*lock); *lock = 1; }
static void spin_unlock_bh(int *lock) { assert(*lock); *lock = 0; }
#define hlist_for_each_entry(entry, head, member) \
    for ((entry) = *(head); (entry); (entry) = (entry)->next)
#define hlist_for_each_entry_safe(entry, cursor, head, member) \
    for ((entry) = *(head), (cursor) = NULL; (entry); (entry) = (entry)->next)
static void hlist_add_head(struct hlist_node *node, struct airoha_flow_table_entry **head)
{
    struct airoha_flow_table_entry *entry;
    assert(ppe_lock);
    entry = (void *)((char *)node - offsetof(struct airoha_flow_table_entry, list));
    entry->next = *head;
    *head = entry;
    node->linked = true;
    links++;
}
static void list_add_tail(int *node, int *head) { assert(ppe_lock); }
static u64 br_flow_offload_generation(void) { return 3; }
static bool airoha_ppe_ct_pon_flow(struct airoha_flow_table_entry *entry) { return false; }
static bool airoha_ppe_ct_pon_flow_current(struct airoha_ppe *ppe,
                                         struct airoha_flow_table_entry *entry,
                                         struct sk_buff *skb) { return true; }
static bool airoha_ppe_ct_bridge_current(struct airoha_ppe *ppe,
                                        struct airoha_flow_table_entry *entry,
                                        const struct airoha_ct_bridge_peer *peer,
                                        struct sk_buff *skb) { return true; }
static struct airoha_foe_entry *airoha_ppe_foe_get_entry_locked(struct airoha_ppe *ppe,
                                                             u32 hash)
{
    assert(ppe_lock && hash == 5);
    return &learned;
}
static bool airoha_is_7581(void *eth) { return true; }
static void airoha_ct_native_pair_bind(struct airoha_ppe *ppe, struct sk_buff *skb,
                                      u32 hash, const struct airoha_ct_bridge_peer *peer)
{ assert(false); }
static u32 airoha_ppe_foe_get_entry_hash(struct airoha_ppe *ppe,
                                       const struct airoha_foe_entry *entry) { return 0; }
static void airoha_ppe_foe_remove_flow(struct airoha_ppe *ppe,
                                     struct airoha_flow_table_entry *entry) { assert(false); }
static int airoha_ppe_foe_commit_entry(struct airoha_ppe *ppe,
                                     struct airoha_foe_entry *entry, u32 hash, bool wlan)
{
    assert(ppe_lock && hash == 5);
    learned = *entry;
    commits++;
    return 0;
}
static void *eth_hdr(struct sk_buff *skb) { return skb; }
static void airoha_ppe_foe_set_bridge_addrs(struct airoha_foe_bridge *bridge, void *header) {}
static struct airoha_flow_table_entry *rhashtable_lookup_fast(int *table,
                                                            struct airoha_foe_bridge *key,
                                                            int params) { return NULL; }
static void airoha_ppe_foe_commit_subflow_entry(struct airoha_ppe *ppe,
                                              struct airoha_flow_table_entry *entry,
                                              u32 hash, bool wlan) { assert(false); }
static int airoha_ppe_foe_l2_flow_commit_entry(struct airoha_ppe *ppe,
                                             struct airoha_flow_table_entry *entry)
{ assert(false); return 0; }
#include "wlan_epoch_production.inc"

static struct airoha_flow_table_entry flow_make(bool ipv6, bool udp, u8 band, u16 wcid)
{
    struct airoha_flow_table_entry entry = {};
    u32 destination = FIELD_PREP(AIROHA_FOE_IB2_PSE_PORT, FE_PSE_PORT_GDM3) |
                      FIELD_PREP(AIROHA_FOE_IB2_NBQ, 2 + band);
    u32 channel = FIELD_PREP(AIROHA_FOE_CHANNEL, 8 + band);
    u16 station = (wcid << 6) | 63;
    entry.data.ib1 = FIELD_PREP(AIROHA_FOE_IB1_BIND_PACKET_TYPE,
                               ipv6 ? PPE_PKT_TYPE_IPV6_ROUTE_5T : PPE_PKT_TYPE_IPV4_HNAPT) |
                     FIELD_PREP(AIROHA_FOE_IB1_BIND_STATE, AIROHA_FOE_STATE_BIND) |
                     (udp ? AIROHA_FOE_IB1_BIND_UDP : 0);
    if (ipv6) {
        entry.data.ipv6.ib2 = destination;
        entry.data.ipv6.data = channel;
        entry.data.ipv6.l2.etype = station;
        entry.data.ipv6.src_ip[0] = 0x20010db8;
        entry.data.ipv6.ports = 0x12345678;
    } else {
        entry.data.ipv4.ib2 = destination;
        entry.data.ipv4.data = channel;
        entry.data.ipv4.l2.common.etype = station;
        entry.data.ipv4.orig_tuple.src_ip = 0xc0a80178;
        entry.data.ipv4.orig_tuple.ports = 0x12345678;
    }
    return entry;
}

static void publish_check(struct airoha_ppe *ppe, struct airoha_flow_table_entry *entry,
                          int expected)
{
    unsigned previous = links;
    ppe->foe_flow[0] = NULL;
    entry->next = NULL;
    entry->list.linked = false;
    assert(airoha_ppe_foe_flow_commit_entry(ppe, entry) == expected);
    assert(!ppe_lock && links == previous + (expected == 0));
    assert(entry->list.linked == (expected == 0));
    assert(ppe->foe_flow[0] == (expected == 0 ? entry : NULL));
    cases++;
}

static void bind_check(struct airoha_ppe *ppe, struct airoha_flow_table_entry *entry,
                       bool expected)
{
    struct sk_buff skb = {};
    u32 old_hash = entry->hash;
    ppe->foe_flow[0] = entry;
    entry->next = NULL;
    learned = entry->data;
    learned.ib1 &= ~AIROHA_FOE_IB1_BIND_STATE;
    learned.ib1 |= FIELD_PREP(AIROHA_FOE_IB1_BIND_STATE, AIROHA_FOE_STATE_UNBIND);
    commits = 0;
    airoha_ppe_foe_insert_entry(ppe, &skb, 5, false, NULL);
    assert(!ppe_lock && commits == expected);
    assert(entry->hash == (expected ? 5 : old_hash));
    assert(FIELD_GET(AIROHA_FOE_IB1_BIND_STATE, learned.ib1) ==
           (expected ? AIROHA_FOE_STATE_BIND : AIROHA_FOE_STATE_UNBIND));
    cases++;
}

int main(void)
{
    static const u16 stations[] = { 1, 127, 128, 150 };
    for (unsigned ipv6 = 0; ipv6 < 2; ipv6++)
        for (unsigned udp = 0; udp < 2; udp++)
            for (u8 band = 0; band < 2; band++)
                for (unsigned index = 0; index < sizeof(stations) / sizeof(stations[0]); index++) {
                    u16 wcid = stations[index];
                    struct airoha_ppe ppe = { .ct_host_ppe = true };
                    struct airoha_flow_table_entry entry = flow_make(ipv6, udp, band, wcid);
                    ppe.ct_wlan_epoch[band][wcid] = 37;
                    ppe.ct_wlan_epoch[!band][wcid] = 91;
                    ppe.ct_wlan_blocked[band][wcid] = true;
                    publish_check(&ppe, &entry, -ESTALE);
                    ppe.ct_wlan_blocked[band][wcid] = false;
                    publish_check(&ppe, &entry, 0);
                    assert(entry.ct_dest.epoch == 38);
                    bind_check(&ppe, &entry, true);
                    entry.hash = 0xffff;
                    entry.ct_dest.epoch = 0;
                    ppe.ct_wlan_epoch[band][wcid] = U32_MAX;
                    bind_check(&ppe, &entry, false);
                    ppe.ct_wlan_epoch[band][wcid] = 37;
                    entry.ct_dest.epoch = 38;
                    ppe.ct_wlan_blocked[!band][wcid] = true;
                    bind_check(&ppe, &entry, true);
                    ppe.ct_wlan_blocked[band][wcid] = true;
                    bind_check(&ppe, &entry, false);
                    publish_check(&ppe, &entry, -ESTALE);
                    ppe.ct_wlan_blocked[band][wcid] = false;
                    entry.ct_dest.epoch = 38;
                    ppe.ct_wlan_epoch[band][wcid]++;
                    bind_check(&ppe, &entry, false);
                    publish_check(&ppe, &entry, 0);
                    assert(entry.ct_dest.epoch == 39);
                    bind_check(&ppe, &entry, true);
                    ppe.ct_wlan_epoch[band][wcid] = U32_MAX - 1;
                    publish_check(&ppe, &entry, 0);
                    assert(entry.ct_dest.epoch == U32_MAX);
                    bind_check(&ppe, &entry, true);
                    ppe.ct_wlan_epoch[band][wcid] = U32_MAX;
                    bind_check(&ppe, &entry, false);
                    publish_check(&ppe, &entry, -ESTALE);
                    ppe.ct_stopping = true;
                    bind_check(&ppe, &entry, false);
                }
    for (unsigned ipv6 = 0; ipv6 < 2; ipv6++) {
        struct airoha_ppe ppe = { .ct_host_ppe = true };
        for (unsigned invalid = 0; invalid < 5; invalid++) {
            struct airoha_flow_table_entry entry = flow_make(ipv6, false, 0, 1);
            if (invalid < 2) {
                u16 station = invalid ? (151 << 6) : 0;
                if (ipv6)
                    entry.data.ipv6.l2.etype = station;
                else
                    entry.data.ipv4.l2.common.etype = station;
            } else {
                u32 *destination = ipv6 ? &entry.data.ipv6.ib2 : &entry.data.ipv4.ib2;
                u32 *channel = ipv6 ? &entry.data.ipv6.data : &entry.data.ipv4.data;
                if (invalid == 2)
                    *destination = FIELD_PREP(AIROHA_FOE_IB2_PSE_PORT, 9);
                if (invalid == 3)
                    *destination = FIELD_PREP(AIROHA_FOE_IB2_PSE_PORT, FE_PSE_PORT_GDM3) |
                                   FIELD_PREP(AIROHA_FOE_IB2_NBQ, 4);
                if (invalid == 4)
                    *channel = FIELD_PREP(AIROHA_FOE_CHANNEL, 9);
            }
            publish_check(&ppe, &entry, -ESTALE);
        }
        struct airoha_flow_table_entry wired = flow_make(ipv6, false, 0, 1);
        wired.egress_dev = &wired;
        publish_check(&ppe, &wired, 0);
        bind_check(&ppe, &wired, true);
        struct airoha_flow_table_entry bridge = flow_make(ipv6, false, 0, 1);
        bridge.ct_bridge = true;
        bridge.ct_bridge_generation = 3;
        publish_check(&ppe, &bridge, 0);
        bind_check(&ppe, &bridge, true);
        struct airoha_flow_table_entry legacy = flow_make(ipv6, false, 0, 1);
        ppe.ct_host_ppe = false;
        publish_check(&ppe, &legacy, 0);
        bind_check(&ppe, &legacy, true);
    }
    printf("PASS %u routed WLAN epoch cases\n", cases);
    return 0;
}
