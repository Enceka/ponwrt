include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=airoha-sqm-qdma
PKG_RELEASE:=2
PKG_MAINTAINER:=Enceka <enceka@yeah.net>
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define KernelPackage/airoha-sqm-qdma
  SUBMENU:=Network Devices
  TITLE:=HG5585F QDMA egress bucket unit correction
  DEPENDS:=@TARGET_airoha
  FILES:=$(PKG_BUILD_DIR)/airoha_sqm_qdma.ko
endef

define KernelPackage/airoha-sqm-qdma/description
  Correct the KiB bucket exponent of a QDMA channel after HTB configuration.
  Runs on demand without rebuilding the Ethernet driver or router image.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(KERNEL_MAKE) M=$(PKG_BUILD_DIR) modules
endef

$(eval $(call KernelPackage,airoha-sqm-qdma))
