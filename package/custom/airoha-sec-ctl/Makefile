# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=airoha-sec-ctl
PKG_VERSION:=1
PKG_RELEASE:=1

PKG_MAINTAINER:=Enceka <enceka@yeah.net>
PKG_LICENSE:=GPL-2.0-only
PKG_BUILD_DEPENDS:=cryptodev-linux

include $(INCLUDE_DIR)/package.mk

define Package/airoha-sec-ctl
  SECTION:=utils
  CATEGORY:=Utilities
  TITLE:=AN7581 EIP-93 and TRNG self-test and benchmark
  DEPENDS:=@TARGET_airoha +kmod-crypto-hw-eip93 +kmod-crypto-user +kmod-crypto-cbc +kmod-crypto-ctr +kmod-crypto-ecb
endef

define Package/airoha-sec-ctl/description
  Known-answer tests and throughput measurements for the AN7581 EIP-93
  engine through AF_ALG and, when kmod-cryptodev is loaded, /dev/crypto.
  Each hardware case must raise the EIP-93 interrupt count; software
  references must not. Also reports basic statistics of /dev/hwrng output.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_CPPFLAGS) -std=c11 -Wall -Wextra -Werror \
		-I$(PKG_BUILD_DIR) $(TARGET_LDFLAGS) \
		-o $(PKG_BUILD_DIR)/airoha-sec-ctl $(PKG_BUILD_DIR)/airoha_sec_ctl.c
endef

define Package/airoha-sec-ctl/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/airoha-sec-ctl $(1)/usr/bin/airoha-sec-ctl
endef

$(eval $(call BuildPackage,airoha-sec-ctl))
