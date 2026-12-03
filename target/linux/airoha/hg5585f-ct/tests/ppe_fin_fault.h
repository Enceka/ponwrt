#include <linux/capability.h>
#include <linux/debugfs.h>
#include <linux/uaccess.h>

static bool airoha_ppe_test_fin_ram_only(struct airoha_ppe *ppe)
{
	struct device_node *node;
	unsigned int nand_nodes = 0;

	if (!airoha_is_7581(ppe->eth) ||
	    !of_machine_is_compatible("fiberhome,hg5585f-ct"))
		return false;
	for_each_of_allnodes(node) {
		if (!of_node_name_eq(node, "nand-controller"))
			continue;
		nand_nodes++;
		if (of_device_is_available(node)) {
			of_node_put(node);
			return false;
		}
	}
	return nand_nodes == 1;
}

static ssize_t airoha_ppe_test_fin_write(struct file *file,
					 const char __user *user, size_t count,
					 loff_t *position)
{
	struct airoha_ppe *ppe = file->private_data;
	struct airoha_flow_table_entry *flow;
	struct airoha_foe_entry *hwe, injected;
	unsigned int hash, source_port, destination_port;
	u32 type, index;
	char input[64], extra;
	int error = -ENOENT;

	if (!capable(CAP_NET_ADMIN) || !airoha_ppe_test_fin_ram_only(ppe))
		return -EPERM;
	if (!count || count >= sizeof(input))
		return -EINVAL;
	if (copy_from_user(input, user, count))
		return -EFAULT;
	input[count] = 0;
	if (sscanf(input, "%x %u %u %c", &hash, &source_port,
		   &destination_port, &extra) != 3 ||
	    !source_port || source_port > 65535 ||
	    !destination_port || destination_port > 65535 ||
	    hash >= airoha_ppe_get_total_num_entries(ppe))
		return -EINVAL;

	spin_lock_bh(&ppe_lock);
	hwe = airoha_ppe_foe_get_entry_locked(ppe, hash);
	if (!hwe || !READ_ONCE(ppe->hw_initialized))
		goto unlock;
	type = FIELD_GET(AIROHA_FOE_IB1_BIND_PACKET_TYPE, hwe->ib1);
	if (FIELD_GET(AIROHA_FOE_IB1_BIND_STATE, hwe->ib1) != AIROHA_FOE_STATE_BIND ||
	    hwe->ib1 & AIROHA_FOE_IB1_BIND_UDP)
		goto unlock;
	if (type == PPE_PKT_TYPE_IPV4_HNAPT) {
		if (source_port != hwe->ipv4.orig_tuple.src_port ||
		    destination_port != hwe->ipv4.orig_tuple.dest_port)
			goto unlock;
	} else if (type == PPE_PKT_TYPE_IPV6_ROUTE_5T) {
		if (source_port != hwe->ipv6.src_port ||
		    destination_port != hwe->ipv6.dest_port)
			goto unlock;
	} else {
		goto unlock;
	}
	index = airoha_ppe_foe_get_entry_hash(ppe, hwe);
	hlist_for_each_entry(flow, &ppe->foe_flow[index], list) {
		if (flow->type != FLOW_TYPE_L4 || flow->hash != hash ||
		    (flow->data.ib1 ^ hwe->ib1) & AIROHA_FOE_IB1_BIND_PACKET_TYPE ||
		    !airoha_ppe_foe_compare_entry(flow, hwe))
			continue;
		memcpy(&injected, hwe, sizeof(injected));
		injected.ib1 &= ~AIROHA_FOE_IB1_BIND_STATE;
		injected.ib1 |= FIELD_PREP(AIROHA_FOE_IB1_BIND_STATE, AIROHA_FOE_STATE_FIN);
		error = airoha_ppe_foe_commit_entry(ppe, &injected, hash, true);
		if (!error)
			flow->data.ib1 = injected.ib1;
		break;
	}
unlock:
	spin_unlock_bh(&ppe_lock);
	return error ? error : count;
}

static const struct file_operations airoha_ppe_test_fin_fops = {
	.owner = THIS_MODULE,
	.open = simple_open,
	.write = airoha_ppe_test_fin_write,
};

static int airoha_ppe_test_fin_count(void *data, u64 *value)
{
	*value = atomic64_read(&airoha_ppe_test_fin_rebind);
	return 0;
}
DEFINE_DEBUGFS_ATTRIBUTE(airoha_ppe_test_fin_count_fops,
			 airoha_ppe_test_fin_count, NULL, "%llu\n");

#ifdef AIROHA_PPE_METER_TEST
#include "ppe_native_meter.h"
#endif

static void airoha_ppe_test_fin_create(struct airoha_ppe *ppe)
{
	if (airoha_ppe_test_fin_ram_only(ppe)) {
		debugfs_create_file("test_fin", 0200, ppe->debugfs_dir, ppe,
				    &airoha_ppe_test_fin_fops);
		debugfs_create_file("test_fin_rebind", 0400, ppe->debugfs_dir, ppe,
				    &airoha_ppe_test_fin_count_fops);
#ifdef AIROHA_PPE_METER_TEST
		debugfs_create_file("test_meter", 0600, ppe->debugfs_dir, ppe,
				    &airoha_test_meter_fops);
#endif
	}
}
