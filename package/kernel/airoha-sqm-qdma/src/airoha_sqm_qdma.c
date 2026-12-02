#include <linux/bitfield.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/of_platform.h>
#include <linux/platform_device.h>
#include <linux/rtnetlink.h>

#define EGRESS_CONFIG 0x1010
#define PARAMETER_COMMAND 0x1014
#define PARAMETER_LOW 0x1018
#define PARAMETER_HIGH 0x101c
#define PARAMETER_WRITE BIT(31)
#define PARAMETER_DONE BIT(30)
#define PARAMETER_TYPE GENMASK(29, 28)
#define PARAMETER_INDEX GENMASK(23, 17)
#define PARAMETER_PEAK BIT(16)
#define METER_ENABLED BIT(2)
#define METER_PACKET_MODE BIT(1)

static int correct_channel = -1;
static unsigned int corrected;
module_param(corrected, uint, 0444);

static int parameter(void __iomem *registers, u32 command, u64 *value)
{
	u32 status;
	int error;

	writel(command, registers + PARAMETER_COMMAND);
	error = readl_poll_timeout(registers + PARAMETER_COMMAND, status,
				   status & PARAMETER_DONE, 1, 10000);
	if (error)
		return error;
	*value = readl(registers + PARAMETER_LOW);
	*value |= (u64)readl(registers + PARAMETER_HIGH) << 32;
	return 0;
}

static int correct_mode(void __iomem *registers, unsigned int channel, bool peak)
{
	u32 selector = FIELD_PREP(PARAMETER_INDEX, channel) |
		       (peak ? PARAMETER_PEAK : 0);
	u64 configuration, shift, balance, readback;
	u32 target;
	int error;

	error = parameter(registers, selector, &configuration);
	if (error)
		return error;
	if (!(configuration & METER_ENABLED) || configuration & METER_PACKET_MODE)
		return -EINVAL;
	error = parameter(registers, selector | FIELD_PREP(PARAMETER_TYPE, 2), &shift);
	if (error)
		return error;
	if (shift >= 12 && shift <= 17)
		target = shift - 10;
	else if (shift >= 2 && shift <= 7)
		target = shift;
	else
		return -ERANGE;
	if (target != shift) {
		writel(target, registers + PARAMETER_LOW);
		writel(0, registers + PARAMETER_HIGH);
		error = parameter(registers, selector | FIELD_PREP(PARAMETER_TYPE, 2) |
				  PARAMETER_WRITE, &readback);
		if (error)
			return error;
		error = parameter(registers, selector | FIELD_PREP(PARAMETER_TYPE, 2),
				  &readback);
		if (error)
			return error;
		if (readback != target)
			return -EIO;
		corrected++;
	}
	error = parameter(registers, selector | FIELD_PREP(PARAMETER_TYPE, 3), &balance);
	if (error)
		return error;
	if ((s64)balance <= (1024LL << (target + 6)))
		return 0;

	writel(0, registers + PARAMETER_LOW);
	writel(0, registers + PARAMETER_HIGH);
	error = parameter(registers, selector | FIELD_PREP(PARAMETER_TYPE, 3) |
			  PARAMETER_WRITE, &balance);
	return error;
}

static int correct_set(const char *value, const struct kernel_param *parameter_info)
{
	struct platform_device *platform;
	struct device_node *node;
	struct resource *resource;
	void __iomem *registers;
	unsigned int channel;
	int error;

	error = kstrtouint(value, 0, &channel);
	if (error)
		return error;
	if (channel >= 4)
		return -ERANGE;
	if (!of_machine_is_compatible("fiberhome,hg5585f-ct"))
		return -ENODEV;
	node = of_find_compatible_node(NULL, NULL, "airoha,en7581-eth");
	if (!node)
		return -ENODEV;
	platform = of_find_device_by_node(node);
	of_node_put(node);
	if (!platform)
		return -ENODEV;
	device_lock(&platform->dev);
	resource = platform_get_resource_byname(platform, IORESOURCE_MEM, "qdma0");
	if (!device_is_bound(&platform->dev) || !resource ||
	    resource->start != 0x1fb54000 || resource_size(resource) != 0x2000) {
		error = -ENODEV;
		goto unlock;
	}
	registers = ioremap(resource->start, resource_size(resource));
	if (!registers) {
		error = -ENOMEM;
		goto unlock;
	}
	rtnl_lock();
	if (!(readl(registers + EGRESS_CONFIG) & BIT(31))) {
		error = -EINVAL;
		goto unmap;
	}
	error = correct_mode(registers, channel, false);
	if (!error)
		error = correct_mode(registers, channel, true);
	if (!error)
		*(int *)parameter_info->arg = channel;
unmap:
	rtnl_unlock();
	iounmap(registers);
unlock:
	device_unlock(&platform->dev);
	put_device(&platform->dev);
	return error;
}

static const struct kernel_param_ops correct_ops = {
	.set = correct_set,
	.get = param_get_int,
};
module_param_cb(correct_channel, &correct_ops, &correct_channel, 0600);

static int __init sqm_qdma_init(void)
{
	return of_machine_is_compatible("fiberhome,hg5585f-ct") ? 0 : -ENODEV;
}

static void __exit sqm_qdma_exit(void)
{
}

module_init(sqm_qdma_init);
module_exit(sqm_qdma_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("Enceka <enceka@yeah.net>");
MODULE_DESCRIPTION("HG5585F QDMA egress bucket unit correction");
