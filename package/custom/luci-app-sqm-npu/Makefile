include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for the Airoha flowtable SQM
LUCI_DESCRIPTION:=Dashboard and settings for sqm-npu: QDMA HTB/ETS shaping, Q0-Q7 weights, OAF application classification, MAC behavior charts and scheduled MAC policies
LUCI_DEPENDS:=@TARGET_airoha +luci-base +sqm-npu
PKG_VERSION:=2.1.0
PKG_RELEASE:=4

define Package/luci-app-sqm-npu/postinst
[ -n "$${IPKG_INSTROOT}" ] || { \
	rm -f /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	/etc/init.d/ucitrack reload 2>/dev/null
	/etc/init.d/rpcd reload 2>/dev/null
	exit 0
}
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
