# SPDX-License-Identifier: GPL-2.0-only
#
# wifiroam 本体：ucode 守护进程，负责 802.11k/v/r 漫游协调、拓扑采集与 WDS 回程。
# 文件来自作者 1823774778 分享的 wifiroam-0.1.0-r82.apk（纯 ucode + 脚本，与架构无关），
# 这里重打包成可编译进固件的 files-only 包，不再依赖私有 zwmesh feed。

include $(TOPDIR)/rules.mk

PKG_NAME:=wifiroam
PKG_VERSION:=0.1.0
PKG_RELEASE:=82
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/wifiroam
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Wireless
  TITLE:=Wi-Fi roaming coordinator (802.11k/v/r, topology, WDS backhaul)
  DEPENDS:=+ucode +ucode-mod-socket +ucode-mod-ubus +ucode-mod-uloop +ucode-mod-uci \
	+ucode-mod-digest +iwinfo +hostapd-common
  PKGARCH:=all
endef

define Package/wifiroam/description
 802.11k/v/r 漫游协调守护进程：邻居报告/BTM 引导、拓扑与客户端信息采集、
 WDS 回程与访客网络下发。
endef

define Package/wifiroam/conffiles
/etc/config/wifiroam
endef

define Package/wifiroam/install
	$(INSTALL_DIR) $(1)/usr/share/wifiroam
	$(INSTALL_DATA) ./files/usr/share/wifiroam/wifiroamd.uc $(1)/usr/share/wifiroam/
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/wifiroam $(1)/etc/config/wifiroam
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/wifiroam $(1)/etc/init.d/wifiroam
	$(INSTALL_BIN) ./files/etc/init.d/wifiroam-wds $(1)/etc/init.d/wifiroam-wds
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	echo -e "/etc/wifiroam\n/etc/wifiroam_topomap.json\n/etc/wifiroam/aliases.json" > $(1)/lib/upgrade/keep.d/wifiroam
endef

$(eval $(call BuildPackage,wifiroam))
