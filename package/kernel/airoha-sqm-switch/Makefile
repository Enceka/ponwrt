include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=airoha-sqm-switch
PKG_RELEASE:=2
PKG_MAINTAINER:=Enceka <enceka@yeah.net>
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define KernelPackage/airoha-sqm-switch
  SUBMENU:=Network Devices
  TITLE:=HG5585F switch CPU port download meter
  DEPENDS:=@TARGET_airoha +kmod-regmap-core
  FILES:=$(PKG_BUILD_DIR)/airoha_sqm_switch.ko
endef

define KernelPackage/airoha-sqm-switch/description
  Optional aggregate hardware download meter on the HG5585F switch CPU
  port. Covers WAN traffic sent to wireless and GDM LAN ports while PPE
  forwarding stays enabled. Requires all other switch user ports down.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(KERNEL_MAKE) M=$(PKG_BUILD_DIR) modules
endef

$(eval $(call KernelPackage,airoha-sqm-switch))
