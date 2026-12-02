#include <linux/bitfield.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/of.h>
#include <linux/regmap.h>
#include <linux/rtnetlink.h>
#include <net/dsa.h>
#include <net/net_namespace.h>

#define CPU_RATE(port) (0x1040 + (port) * 0x100)
#define RATE_ENABLE BIT(15)
#define RATE_CIR GENMASK(31, 16)
#define RATE_EXP GENMASK(11, 8)
#define RATE_BUCKET BIT(7)
#define RATE_MANT GENMASK(6, 0)
#define ACCOUNTING 0x10e0
#define ACCOUNTING_MASK GENMASK(7, 0)
#define ACCOUNTING_BYTES 0x18

static char *conduit = "eth0";
module_param(conduit, charp, 0444);
static unsigned int wan_port = 3;
module_param(wan_port, uint, 0444);
static unsigned int download_kbps;
static struct net_device *meter_dev;
static struct regmap *meter_map;
static unsigned int meter_register;
static unsigned int saved_rate;
static unsigned int saved_accounting;
static unsigned int programmed_rate;
static bool owned;

static int restore_meter(void)
{
	unsigned int register_value;
	int error;

	if (!owned)
		return 0;
	error = regmap_read(meter_map, meter_register, &register_value);
	if (error)
		return error;
	if (register_value != programmed_rate)
		return -EBUSY;
	error = regmap_write(meter_map, meter_register, saved_rate);
	if (error)
		return error;
	owned = false;
	download_kbps = 0;
	error = regmap_read(meter_map, ACCOUNTING, &register_value);
	if (error)
		return error;
	if ((register_value & ACCOUNTING_MASK) == ACCOUNTING_BYTES)
		return regmap_update_bits(meter_map, ACCOUNTING, ACCOUNTING_MASK,
					  saved_accounting & ACCOUNTING_MASK);
	return -EBUSY;
}

static int configure_meter(unsigned int rate)
{
	struct dsa_port *cpu_port, *user_port;
	unsigned int register_value, value, accounting, readback;
	int error;

	if (!meter_dev || !meter_map)
		return -ENODEV;
	if (!rate)
		return restore_meter();
	if (rate < 64 || rate > 1000000)
		return -ERANGE;
	cpu_port = meter_dev->dsa_ptr;
	if (!cpu_port || wan_port >= cpu_port->ds->num_ports ||
	    !dsa_is_user_port(cpu_port->ds, wan_port))
		return -ENODEV;
	dsa_switch_for_each_user_port(user_port, cpu_port->ds) {
		if (user_port->index != wan_port && user_port->user &&
		    netif_carrier_ok(user_port->user))
			return -EBUSY;
	}
	error = regmap_read(meter_map, meter_register, &register_value);
	if (error)
		return error;
	if (owned ? register_value != programmed_rate : register_value & RATE_ENABLE)
		return -EBUSY;
	error = regmap_read(meter_map, ACCOUNTING, &accounting);
	if (error)
		return error;
	value = FIELD_PREP(RATE_CIR, rate >> 5) | RATE_ENABLE |
		FIELD_PREP(RATE_EXP, rate > 10000 ? 2 : 7) | RATE_BUCKET |
		FIELD_PREP(RATE_MANT, 15);
	error = regmap_update_bits(meter_map, ACCOUNTING, ACCOUNTING_MASK,
				   ACCOUNTING_BYTES);
	if (error)
		return error;
	error = regmap_write(meter_map, meter_register, value);
	if (!error) {
		error = regmap_read(meter_map, meter_register, &readback);
		if (!error && readback != value)
			error = -EIO;
	}
	if (error) {
		regmap_write(meter_map, meter_register, register_value);
		regmap_update_bits(meter_map, ACCOUNTING, ACCOUNTING_MASK,
				   accounting & ACCOUNTING_MASK);
		return error;
	}
	if (!owned) {
		saved_rate = register_value;
		saved_accounting = accounting;
	}
	programmed_rate = value;
	owned = true;
	download_kbps = rate;
	return 0;
}

static int set_download(const char *value, const struct kernel_param *parameter)
{
	unsigned int rate;
	int error;

	error = kstrtouint(value, 0, &rate);
	if (error)
		return error;
	rtnl_lock();
	error = configure_meter(rate);
	rtnl_unlock();
	return error;
}

static const struct kernel_param_ops download_ops = {
	.set = set_download,
	.get = param_get_uint,
};
module_param_cb(download_kbps, &download_ops, &download_kbps, 0600);

static int meter_event(struct notifier_block *notifier, unsigned long event,
		       void *data)
{
	struct net_device *netdev = netdev_notifier_info_to_dev(data);

	if (netdev == meter_dev && event == NETDEV_UNREGISTER) {
		if (restore_meter())
			pr_err("airoha_sqm_switch: restore failed during conduit removal\n");
		owned = false;
		download_kbps = 0;
		dev_put(meter_dev);
		meter_dev = NULL;
		meter_map = NULL;
	}
	if (owned && (event == NETDEV_CHANGE || event == NETDEV_UP) &&
	    netif_carrier_ok(netdev) &&
	    netdev != meter_dev) {
		struct dsa_port *cpu_port = meter_dev->dsa_ptr;
		struct dsa_port *user_port;

		dsa_switch_for_each_user_port(user_port, cpu_port->ds) {
			if (user_port->index != wan_port && user_port->user == netdev)
				restore_meter();
		}
	}
	return NOTIFY_DONE;
}

static struct notifier_block meter_notifier = {
	.notifier_call = meter_event,
};

static int __init meter_init(void)
{
	struct dsa_port *cpu_port;
	int error;

	if (!of_machine_is_compatible("fiberhome,hg5585f-ct"))
		return -ENODEV;
	rtnl_lock();
	meter_dev = dev_get_by_name(&init_net, conduit);
	if (!meter_dev || !netdev_uses_dsa(meter_dev)) {
		error = -ENODEV;
		goto error_put;
	}
	cpu_port = meter_dev->dsa_ptr;
	if (wan_port >= cpu_port->ds->num_ports ||
	    !dsa_is_user_port(cpu_port->ds, wan_port) ||
	    !of_device_is_compatible(cpu_port->ds->dev->of_node,
				     "airoha,en7581-switch")) {
		error = -ENODEV;
		goto error_put;
	}
	meter_map = dev_get_regmap(cpu_port->ds->dev, "switch");
	if (!meter_map) {
		error = -ENODEV;
		goto error_put;
	}
	meter_register = CPU_RATE(cpu_port->index);
	rtnl_unlock();
	error = register_netdevice_notifier(&meter_notifier);
	if (error) {
		rtnl_lock();
		goto error_put;
	}
	return 0;

error_put:
	if (meter_dev)
		dev_put(meter_dev);
	meter_dev = NULL;
	meter_map = NULL;
	rtnl_unlock();
	return error;
}

static void __exit meter_exit(void)
{
	unregister_netdevice_notifier(&meter_notifier);
	rtnl_lock();
	if (restore_meter())
		pr_err("airoha_sqm_switch: meter changed externally; restore failed\n");
	if (meter_dev)
		dev_put(meter_dev);
	meter_dev = NULL;
	meter_map = NULL;
	rtnl_unlock();
}

module_init(meter_init);
module_exit(meter_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("Enceka <enceka@yeah.net>");
MODULE_DESCRIPTION("HG5585F aggregate switch-to-CPU hardware download meter");
