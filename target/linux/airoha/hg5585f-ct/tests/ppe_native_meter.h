#include <linux/inet.h>
#include <linux/seq_file.h>

#define PPE_TEST_METER_ID 126
#define PPE_TEST_METER_FLOWS 8

static struct {
	u64 parameters[4];
	u32 configuration;
	unsigned int bank;
	bool saved;
	struct {
		unsigned long cookie;
		struct airoha_foe_entry entry;
	} flows[PPE_TEST_METER_FLOWS];
	unsigned int count;
} airoha_test_meter;

static int airoha_test_meter_parameter(struct airoha_ppe *ppe, u32 type,
				       bool write, u64 *value)
{
	struct airoha_qdma *qdma = &ppe->eth->qdma[airoha_test_meter.bank];
	u32 base = REG_INGRESS_TRTCM_CFG;
	u32 command = FIELD_PREP(RATE_LIMIT_PARAM_INDEX_MASK, PPE_TEST_METER_ID) |
		      FIELD_PREP(RATE_LIMIT_PARAM_TYPE_MASK, type);
	u32 status;
	int error;

	if (write) {
		airoha_qdma_wr(qdma, REG_TRTCM_DATA_LOW(base), lower_32_bits(*value));
		airoha_qdma_wr(qdma, REG_TRTCM_DATA_HIGH(base), upper_32_bits(*value));
		wmb();
		command |= RATE_LIMIT_PARAM_RW_MASK;
	}
	airoha_qdma_wr(qdma, REG_TRTCM_CFG_PARAM(base), command);
	error = read_poll_timeout(airoha_qdma_rr, status,
				  status & RATE_LIMIT_PARAM_RW_DONE_MASK, 1, 10000,
				  false, qdma, REG_TRTCM_CFG_PARAM(base));
	if (error)
		return error;
	*value = airoha_qdma_rr(qdma, REG_TRTCM_DATA_LOW(base));
	*value |= (u64)airoha_qdma_rr(qdma, REG_TRTCM_DATA_HIGH(base)) << 32;
	return 0;
}

static int airoha_test_meter_set(struct airoha_ppe *ppe, u32 type, u64 value)
{
	u64 readback = value;
	int error;

	error = airoha_test_meter_parameter(ppe, type, true, &readback);
	if (error)
		return error;
	error = airoha_test_meter_parameter(ppe, type, false, &readback);
	if (error)
		return error;
	return readback == value ? 0 : -EIO;
}

static int airoha_test_meter_restore_flows(struct airoha_ppe *ppe)
{
	unsigned int index;
	int error = 0;

	spin_lock_bh(&ppe_lock);
	for (index = 0; index < airoha_test_meter.count; index++) {
		struct airoha_flow_table_entry *flow;
		struct airoha_foe_entry *hwe, updated;

		flow = rhashtable_lookup(&ppe->eth->flow_table,
					 &airoha_test_meter.flows[index].cookie,
					 airoha_flow_table_params);
		if (!flow || flow->type != FLOW_TYPE_L4 ||
		    FIELD_GET(AIROHA_FOE_IB1_BIND_PACKET_TYPE, flow->data.ib1) !=
		    PPE_PKT_TYPE_IPV4_HNAPT ||
		    !airoha_ppe_foe_compare_entry(flow, &airoha_test_meter.flows[index].entry))
			continue;
		flow->data.ipv4.data &= ~AIROHA_FOE_SHAPER_ID;
		flow->data.ipv4.data |= FIELD_PREP(AIROHA_FOE_SHAPER_ID, 0x7f);
		if (flow->hash == 0xffff)
			continue;
		hwe = airoha_ppe_foe_get_entry_locked(ppe, flow->hash);
		if (!hwe || !airoha_ppe_foe_compare_entry(flow, hwe) ||
		    FIELD_GET(AIROHA_FOE_IB1_BIND_PACKET_TYPE, hwe->ib1) !=
		    PPE_PKT_TYPE_IPV4_HNAPT)
			continue;
		memcpy(&updated, hwe, sizeof(updated));
		updated.ipv4.data &= ~AIROHA_FOE_SHAPER_ID;
		updated.ipv4.data |= FIELD_PREP(AIROHA_FOE_SHAPER_ID, 0x7f);
		error = airoha_ppe_foe_commit_entry(ppe, &updated, flow->hash, true);
		if (error)
			break;
	}
	spin_unlock_bh(&ppe_lock);
	if (!error)
		airoha_test_meter.count = 0;
	return error;
}

static int airoha_test_meter_restore(struct airoha_ppe *ppe)
{
	unsigned int type;
	int error;

	if (!airoha_test_meter.saved)
		return 0;
	if (airoha_qdma_rr(&ppe->eth->qdma[airoha_test_meter.bank], REG_INGRESS_TRTCM_CFG) !=
	    airoha_test_meter.configuration)
		return -EBUSY;
	error = airoha_test_meter_restore_flows(ppe);
	if (error)
		return error;
	error = airoha_test_meter_set(ppe, 0, airoha_test_meter.parameters[0] & ~BIT(2));
	for (type = 1; !error && type < 4; type++)
		error = airoha_test_meter_set(ppe, type, airoha_test_meter.parameters[type]);
	if (!error)
		error = airoha_test_meter_set(ppe, 0, airoha_test_meter.parameters[0]);
	if (!error)
		airoha_test_meter.saved = false;
	return error;
}

static int airoha_test_meter_rate(struct airoha_ppe *ppe, u32 rate, u32 burst)
{
	u32 configuration = airoha_qdma_rr(&ppe->eth->qdma[airoha_test_meter.bank],
					   REG_INGRESS_TRTCM_CFG);
	u32 tick = configuration & 0xffff;
	u64 token, parameters[4];
	unsigned int type;
	int error;

	if (!(configuration & INGRESS_TRTCM_EN_MASK) ||
	    configuration & INGRESS_TRTCM_MODE_MASK || !tick ||
	    rate < 64 || rate > 1000000 || burst < 2048 || burst > 0x8000000)
		return -EINVAL;
	if (airoha_test_meter.saved && configuration != airoha_test_meter.configuration)
		return -EBUSY;
	token = div_u64((u64)rate * tick * 64, 8000);
	if (!token || token > 0xffffff)
		return -ERANGE;
	if (!airoha_test_meter.saved) {
		for (type = 0; type < 4; type++) {
			error = airoha_test_meter_parameter(ppe, type, false, &parameters[type]);
			if (error)
				return error;
		}
		if (parameters[0] & BIT(2))
			return -EBUSY;
		memcpy(airoha_test_meter.parameters, parameters, sizeof(parameters));
		airoha_test_meter.configuration = configuration;
		airoha_test_meter.saved = true;
	}
	error = airoha_test_meter_set(ppe, 0, airoha_test_meter.parameters[0] & ~7ULL);
	if (!error)
		error = airoha_test_meter_set(ppe, 1, token);
	if (!error)
		error = airoha_test_meter_set(ppe, 2, fls(burst - 1) - 10);
	if (!error)
		error = airoha_test_meter_set(ppe, 3, 0);
	if (!error)
		error = airoha_test_meter_set(ppe, 0,
					      (airoha_test_meter.parameters[0] & ~7ULL) | BIT(2));
	return error;
}

static int airoha_test_meter_attach(struct airoha_ppe *ppe, unsigned int hash,
				    const char *source, const char *destination,
				    unsigned int sport, unsigned int dport)
{
	struct airoha_flow_table_entry *flow;
	struct airoha_foe_entry *hwe, updated;
	__be32 source_ip, destination_ip;
	u32 index;
	int error = -ENOENT;

	if (!airoha_test_meter.saved || airoha_test_meter.count >= PPE_TEST_METER_FLOWS ||
	    hash >= airoha_ppe_get_total_num_entries(ppe) ||
	    !sport || sport > 65535 || !dport || dport > 65535 ||
	    !in4_pton(source, -1, (u8 *)&source_ip, -1, NULL) ||
	    !in4_pton(destination, -1, (u8 *)&destination_ip, -1, NULL))
		return -EINVAL;
	if (airoha_qdma_rr(&ppe->eth->qdma[airoha_test_meter.bank], REG_INGRESS_TRTCM_CFG) !=
	    airoha_test_meter.configuration)
		return -EBUSY;
	spin_lock_bh(&ppe_lock);
	hwe = airoha_ppe_foe_get_entry_locked(ppe, hash);
	if (!hwe || !READ_ONCE(ppe->hw_initialized) ||
	    FIELD_GET(AIROHA_FOE_IB1_BIND_STATE, hwe->ib1) != AIROHA_FOE_STATE_BIND ||
	    FIELD_GET(AIROHA_FOE_IB1_BIND_PACKET_TYPE, hwe->ib1) != PPE_PKT_TYPE_IPV4_HNAPT ||
	    hwe->ib1 & AIROHA_FOE_IB1_BIND_UDP ||
	    hwe->ipv4.orig_tuple.src_ip != ntohl(source_ip) ||
	    hwe->ipv4.orig_tuple.dest_ip != ntohl(destination_ip) ||
	    hwe->ipv4.orig_tuple.src_port != sport || hwe->ipv4.orig_tuple.dest_port != dport ||
	    FIELD_GET(AIROHA_FOE_SHAPER_ID, hwe->ipv4.data) != 0x7f)
		goto unlock;
	index = airoha_ppe_foe_get_entry_hash(ppe, hwe);
	hlist_for_each_entry(flow, &ppe->foe_flow[index], list) {
		if (flow->type != FLOW_TYPE_L4 || flow->hash != hash ||
		    FIELD_GET(AIROHA_FOE_IB1_BIND_PACKET_TYPE, flow->data.ib1) !=
		    PPE_PKT_TYPE_IPV4_HNAPT || !airoha_ppe_foe_compare_entry(flow, hwe) ||
		    FIELD_GET(AIROHA_FOE_SHAPER_ID, flow->data.ipv4.data) != 0x7f)
			continue;
		memcpy(&updated, hwe, sizeof(updated));
		updated.ipv4.data &= ~AIROHA_FOE_SHAPER_ID;
		updated.ipv4.data |= FIELD_PREP(AIROHA_FOE_SHAPER_ID, PPE_TEST_METER_ID);
		index = airoha_test_meter.count++;
		airoha_test_meter.flows[index].cookie = flow->cookie;
		airoha_test_meter.flows[index].entry = updated;
		flow->data.ipv4.data = updated.ipv4.data;
		error = airoha_ppe_foe_commit_entry(ppe, &updated, hash, true);
		break;
	}
unlock:
	spin_unlock_bh(&ppe_lock);
	return error;
}

static int airoha_test_meter_show(struct seq_file *seq, void *unused)
{
	struct airoha_ppe *ppe = seq->private;
	unsigned int type;
	u64 value;
	int error = 0;

	mutex_lock(&flow_offload_mutex);
	seq_printf(seq, "id=%u saved=%u flows=%u bank=%u config=%08x\n", PPE_TEST_METER_ID,
		   airoha_test_meter.saved, airoha_test_meter.count,
		   airoha_test_meter.bank,
		   airoha_qdma_rr(&ppe->eth->qdma[airoha_test_meter.bank], REG_INGRESS_TRTCM_CFG));
	for (type = 0; type < 4; type++) {
		error = airoha_test_meter_parameter(ppe, type, false, &value);
		if (error)
			break;
		seq_printf(seq, "parameter%u=%016llx\n", type, value);
	}
	mutex_unlock(&flow_offload_mutex);
	return error;
}

static int airoha_test_meter_open(struct inode *inode, struct file *file)
{
	return single_open(file, airoha_test_meter_show, inode->i_private);
}

static ssize_t airoha_test_meter_write(struct file *file, const char __user *user,
				       size_t count, loff_t *position)
{
	struct airoha_ppe *ppe = ((struct seq_file *)file->private_data)->private;
	unsigned int rate, burst, hash, sport, dport, bank;
	char input[128], source[16], destination[16], extra;
	int error;

	if (!capable(CAP_NET_ADMIN) || !airoha_ppe_test_fin_ram_only(ppe))
		return -EPERM;
	if (!count || count >= sizeof(input))
		return -EINVAL;
	if (copy_from_user(input, user, count))
		return -EFAULT;
	input[count] = 0;
	mutex_lock(&flow_offload_mutex);
	if (sscanf(input, "bank %u %c", &bank, &extra) == 1) {
		if (bank > 1 || airoha_test_meter.saved) {
			error = -EBUSY;
		} else {
			airoha_test_meter.bank = bank;
			error = 0;
		}
	} else if (sscanf(input, "rate %u %u %c", &rate, &burst, &extra) == 2) {
		error = airoha_test_meter_rate(ppe, rate, burst);
	} else if (sscanf(input, "flow %x %15s %15s %u %u %c", &hash, source,
			  destination, &sport, &dport, &extra) == 5) {
		error = airoha_test_meter_attach(ppe, hash, source, destination, sport, dport);
	} else if (sysfs_streq(input, "restore")) {
		error = airoha_test_meter_restore(ppe);
	} else {
		error = -EINVAL;
	}
	mutex_unlock(&flow_offload_mutex);
	return error ? error : count;
}

static const struct file_operations airoha_test_meter_fops = {
	.owner = THIS_MODULE,
	.open = airoha_test_meter_open,
	.read = seq_read,
	.write = airoha_test_meter_write,
	.llseek = seq_lseek,
	.release = single_release,
};
