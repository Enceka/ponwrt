#include <linux/debugfs.h>
#include <linux/overflow.h>
#include <linux/seq_file.h>

#define AIROHA_PPE_METER_NONE 127

struct airoha_ppe_meter {
	struct list_head list;
	struct airoha_qdma *qdma;
	u64 saved[4];
	u64 rate;
	u32 burst;
	u32 index;
	u32 configuration;
	u32 users;
	u8 id;
	bool quarantined;
};

static int airoha_ppe_meter_validate(const struct flow_action_entry *action)
{
	const struct flow_action_police *police = &action->police;

	if (!action->hw_index || !police->rate_bytes_ps ||
	    police->burst < 2048 || police->burst > 0x8000000 ||
	    police->peakrate_bytes_ps || police->avrate || police->overhead ||
	    police->rate_pkt_ps || police->burst_pkt || police->mtu ||
	    police->exceed.act_id != FLOW_ACTION_DROP || police->exceed.extval ||
	    police->notexceed.act_id != FLOW_ACTION_PIPE || police->notexceed.extval)
		return -EOPNOTSUPP;
	return 0;
}

static int airoha_ppe_meter_encode(u64 rate, u32 burst, u32 configuration,
				   u64 *tokens, u32 *shift)
{
	u32 tick = configuration & 0xffff;
	u64 scaled;

	if (!(configuration & INGRESS_TRTCM_EN_MASK) ||
	    configuration & INGRESS_TRTCM_MODE_MASK || !tick)
		return -EOPNOTSUPP;
	if (check_mul_overflow(rate, (u64)tick * 64, &scaled))
		return -ERANGE;
	*tokens = div_u64(scaled, USEC_PER_SEC);
	if (!*tokens || *tokens > 0xffffff)
		return -ERANGE;
	*shift = fls(burst - 1) - 10;
	return 0;
}

static int airoha_ppe_meter_restore(struct airoha_ppe_meter *meter)
{
	unsigned int type;
	int error;

	if (airoha_qdma_rr(meter->qdma, REG_INGRESS_TRTCM_CFG) != meter->configuration)
		return -EBUSY;
	error = airoha_qdma_meter_write(meter->qdma, meter->id, 0,
					meter->saved[0] & ~BIT(2));
	for (type = 1; !error && type < 4; type++)
		error = airoha_qdma_meter_write(meter->qdma, meter->id, type,
						meter->saved[type]);
	if (!error)
		error = airoha_qdma_meter_write(meter->qdma, meter->id, 0, meter->saved[0]);
	return error;
}

static void airoha_ppe_meter_put(struct airoha_flow_table_entry *entry)
{
	struct airoha_ppe_meter *meter = entry->meter;
	int error;

	lockdep_assert_held(&flow_offload_mutex);
	if (!meter)
		return;
	entry->meter = NULL;
	if (--meter->users || meter->quarantined)
		return;
	error = airoha_ppe_meter_restore(meter);
	if (error) {
		meter->quarantined = true;
		return;
	}
	list_del(&meter->list);
	kfree(meter);
}

static int airoha_ppe_meter_program(struct airoha_ppe_meter *meter, u64 tokens,
				    u32 shift)
{
	int error;

	error = airoha_qdma_meter_write(meter->qdma, meter->id, 0, meter->saved[0] & ~7ULL);
	if (!error)
		error = airoha_qdma_meter_write(meter->qdma, meter->id, 1, tokens);
	if (!error)
		error = airoha_qdma_meter_write(meter->qdma, meter->id, 2, shift);
	if (!error)
		error = airoha_qdma_meter_write(meter->qdma, meter->id, 3, 0);
	if (!error)
		error = airoha_qdma_meter_write(meter->qdma, meter->id, 0,
						(meter->saved[0] & ~7ULL) | BIT(2));
	return error;
}

static int airoha_ppe_meter_get(struct airoha_ppe *ppe,
				struct airoha_flow_table_entry *entry,
				const struct flow_action_entry *action)
{
	struct airoha_foe_entry *hwe = &entry->data;
	struct airoha_ppe_meter *meter, *existing;
	struct airoha_qdma *qdma;
	u64 parameters[4], tokens;
	u32 configuration, shift, type, ib2;
	unsigned int id;
	int error;

	lockdep_assert_held(&flow_offload_mutex);
	if (!airoha_is_7581(ppe->eth))
		return -EOPNOTSUPP;
	type = FIELD_GET(AIROHA_FOE_IB1_BIND_PACKET_TYPE, hwe->ib1);
	if (type != PPE_PKT_TYPE_IPV4_HNAPT && type != PPE_PKT_TYPE_IPV6_ROUTE_5T)
		return -EOPNOTSUPP;
	ib2 = type == PPE_PKT_TYPE_IPV4_HNAPT ? hwe->ipv4.ib2 : hwe->ipv6.ib2;
	if (entry->egress_dev) {
		qdma = airoha_qdma_deref(entry->egress_dev);
	} else {
		if (!(ib2 & AIROHA_FOE_IB2_PSE_QOS) ||
		    FIELD_GET(AIROHA_FOE_IB2_PSE_PORT, ib2) != FE_PSE_PORT_GDM3)
			return -EOPNOTSUPP;
		qdma = &ppe->eth->qdma[0];
	}
	if (qdma != &ppe->eth->qdma[0] && qdma != &ppe->eth->qdma[1])
		return -ENODEV;
	configuration = airoha_qdma_rr(qdma, REG_INGRESS_TRTCM_CFG);
	error = airoha_ppe_meter_encode(action->police.rate_bytes_ps, action->police.burst,
					configuration, &tokens, &shift);
	if (error)
		return error;
	list_for_each_entry(meter, &ppe->meters, list) {
		if (meter->qdma != qdma || meter->index != action->hw_index)
			continue;
		if (meter->quarantined)
			return -EIO;
		if (meter->configuration != configuration ||
		    meter->rate != action->police.rate_bytes_ps ||
		    meter->burst != action->police.burst)
			return -EBUSY;
		if (meter->users == U32_MAX)
			return -EOVERFLOW;
		goto attach;
	}
	for (id = AIROHA_NUM_RX_RING; id < AIROHA_PPE_METER_NONE; id++) {
		bool reserved = false;

		list_for_each_entry(existing, &ppe->meters, list) {
			if (existing->qdma == qdma && existing->id == id) {
				reserved = true;
				break;
			}
		}
		if (reserved)
			continue;
		error = airoha_qdma_meter_read(qdma, id, 0, &parameters[0]);
		if (error)
			return error;
		if (!(parameters[0] & BIT(2)))
			break;
	}
	if (id == AIROHA_PPE_METER_NONE)
		return -ENOSPC;
	for (type = 1; type < 4; type++) {
		error = airoha_qdma_meter_read(qdma, id, type, &parameters[type]);
		if (error)
			return error;
	}
	meter = kzalloc(sizeof(*meter), GFP_KERNEL);
	if (!meter)
		return -ENOMEM;
	meter->qdma = qdma;
	meter->id = id;
	meter->index = action->hw_index;
	meter->rate = action->police.rate_bytes_ps;
	meter->burst = action->police.burst;
	meter->configuration = configuration;
	memcpy(meter->saved, parameters, sizeof(parameters));
	list_add_tail(&meter->list, &ppe->meters);
	error = airoha_ppe_meter_program(meter, tokens, shift);
	if (error) {
		if (airoha_ppe_meter_restore(meter)) {
			meter->quarantined = true;
		} else {
			list_del(&meter->list);
			kfree(meter);
		}
		return error;
	}
attach:
	meter->users++;
	entry->meter = meter;
	if (FIELD_GET(AIROHA_FOE_IB1_BIND_PACKET_TYPE, hwe->ib1) == PPE_PKT_TYPE_IPV4_HNAPT) {
		hwe->ipv4.data &= ~AIROHA_FOE_SHAPER_ID;
		hwe->ipv4.data |= FIELD_PREP(AIROHA_FOE_SHAPER_ID, meter->id);
	} else {
		hwe->ipv6.data &= ~AIROHA_FOE_SHAPER_ID;
		hwe->ipv6.data |= FIELD_PREP(AIROHA_FOE_SHAPER_ID, meter->id);
	}
	return 0;
}

static int airoha_ppe_meters_show(struct seq_file *seq, void *unused)
{
	struct airoha_ppe *ppe = seq->private;
	struct airoha_ppe_meter *meter;
	int error = 0;

	mutex_lock(&flow_offload_mutex);
	list_for_each_entry(meter, &ppe->meters, list) {
		u64 parameters[4];
		unsigned int type;

		for (type = 0; type < 4; type++) {
			error = airoha_qdma_meter_read(meter->qdma, meter->id, type,
						       &parameters[type]);
			if (error)
				goto unlock;
		}
		seq_printf(seq, "bank=%u id=%u index=%08x rate=%llu burst=%u refs=%u quarantine=%u config=%08x mode=%016llx tokens=%016llx shift=%016llx balance=%016llx\n",
			   (unsigned int)(meter->qdma - ppe->eth->qdma), meter->id,
			   meter->index, meter->rate, meter->burst, meter->users,
			   meter->quarantined, airoha_qdma_rr(meter->qdma, REG_INGRESS_TRTCM_CFG),
			   parameters[0], parameters[1], parameters[2], parameters[3]);
	}
unlock:
	mutex_unlock(&flow_offload_mutex);
	return error;
}
DEFINE_SHOW_ATTRIBUTE(airoha_ppe_meters);

static void airoha_ppe_meter_cleanup(struct airoha_ppe *ppe)
{
	struct airoha_ppe_meter *meter, *temporary;

	lockdep_assert_held(&flow_offload_mutex);
	list_for_each_entry_safe(meter, temporary, &ppe->meters, list) {
		if (airoha_ppe_meter_restore(meter))
			dev_warn(ppe->eth->dev, "meter %u restoration failed during teardown\n",
				 meter->id);
		list_del(&meter->list);
		kfree(meter);
	}
}
