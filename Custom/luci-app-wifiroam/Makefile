# SPDX-License-Identifier: GPL-2.0-only
#
# luci-app-wifiroam：Wi-Fi 漫游管理界面（拓扑、客户端、中继、访客网络、高级设置）。
# 文件来自作者 1823774778 分享的 luci-app-wifiroam-82.apk 与 luci-i18n-wifiroam-zh-cn-82.apk，
# 纯 JS/JSON/LMO，与架构无关，重打包为 files-only 包（含简体中文翻译）。

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-wifiroam
PKG_VERSION:=82
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-wifiroam
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=LuCI support for wifiroam (Wi-Fi roaming / mesh)
  DEPENDS:=+luci-base +wifiroam +rpcd +ubus
  PKGARCH:=all
endef

define Package/luci-app-wifiroam/description
 wifiroam 的 LuCI 界面：漫游参数、拓扑可视化、无线回程与访客网络。
endef

define Package/luci-app-wifiroam/install
	$(INSTALL_DIR) $(1)/www
	$(CP) ./files/www $(1)/
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./files/usr/share/luci/menu.d/luci-app-wifiroam.json $(1)/usr/share/luci/menu.d/
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./files/usr/share/rpcd/acl.d/luci-app-wifiroam.json $(1)/usr/share/rpcd/acl.d/
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/i18n
	$(INSTALL_DATA) ./files/usr/lib/lua/luci/i18n/wifiroam.zh-cn.lmo $(1)/usr/lib/lua/luci/i18n/
	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/etc/uci-defaults/luci-i18n-wifiroam-zh-cn $(1)/etc/uci-defaults/
endef

$(eval $(call BuildPackage,luci-app-wifiroam))
