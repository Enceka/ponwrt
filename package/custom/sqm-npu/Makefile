# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=sqm-npu
PKG_VERSION:=1
PKG_RELEASE:=4

PKG_MAINTAINER:=Enceka <enceka@yeah.net>
PKG_LICENSE:=GPL-2.0-only

OAF_DB_COMPILER:=$(CURDIR)/scripts/compile-oaf-db.py
PKG_FILE_DEPENDS:=$(CURDIR)/files $(CURDIR)/src $(OAF_DB_COMPILER)

include $(INCLUDE_DIR)/kernel.mk
include $(INCLUDE_DIR)/package.mk

SQM_NPU_SRCS:= \
	zte_core_main.c \
	zte_core_common.c \
	wan_ports.c \
	airoha_qos.c \
	oaf_db.c \
	sqm_hist.c \
	sqm_ctl.c \
	sqm-npu-autorate.c

define Package/sqm-npu
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Flowtable SQM policy, OAF DPI database and autorate
  DEPENDS:=@TARGET_airoha +nftables +tc-tiny +kmod-sched-core +kmod-sched-ets +kmod-airoha-sqm-qdma
endef

define Package/sqm-npu/description
  Port of the ZWRT sqm-npu policy tool to the flowtable SQM learner
  (/dev/nf_sqm) and the Airoha QDMA. Generates the nftables and dnsmasq
  classification rules, OAF application signatures, MAC time-window
  policies, host and application limits, and drives the QDMA rate meter
  and WRR scheduler through offloaded HTB and ETS qdiscs, with an
  optional latency-driven autorate daemon.
endef

define Package/sqm-npu/conffiles
/etc/config/sqm-npu
/etc/sqm-npu/custom_oaf.cfg
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)/linux/netfilter
	$(CP) ./src/* $(PKG_BUILD_DIR)/
	$(CP) $(LINUX_DIR)/include/uapi/linux/netfilter/nf_sqm_ctl.h \
		$(PKG_BUILD_DIR)/linux/netfilter/
endef

define Build/Compile
	python3 $(OAF_DB_COMPILER) \
		-i $(PKG_BUILD_DIR)/signatures.src \
		-o $(PKG_BUILD_DIR)/oaf.db
	cd $(PKG_BUILD_DIR) && $(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_CPPFLAGS) \
		-std=c11 -D_GNU_SOURCE -DZTE_CORE_MULTICALL=1 \
		-Wall -Wextra -Werror -ffunction-sections -fdata-sections \
		-I$(PKG_BUILD_DIR) $(TARGET_LDFLAGS) -Wl,--gc-sections \
		-o $(PKG_BUILD_DIR)/sqm-npu $(SQM_NPU_SRCS)
endef

define Package/sqm-npu/install
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/etc/sqm-npu \
		$(1)/usr/sbin $(1)/usr/share/sqm-npu
	$(INSTALL_CONF) ./files/sqm-npu.config $(1)/etc/config/sqm-npu
	$(INSTALL_CONF) ./files/custom_oaf.cfg $(1)/etc/sqm-npu/custom_oaf.cfg
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/oaf.db $(1)/usr/share/sqm-npu/oaf.db
	$(INSTALL_BIN) ./files/sqm-npu.init $(1)/etc/init.d/sqm-npu
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/sqm-npu $(1)/usr/sbin/sqm-npu
	$(LN) sqm-npu $(1)/usr/sbin/sqm-npu-ctl
	$(LN) sqm-npu $(1)/usr/sbin/sqm-npu-autorate
endef

$(eval $(call BuildPackage,sqm-npu))
