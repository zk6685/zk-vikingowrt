// SPDX-License-Identifier: GPL-2.0-or-later
// wifiroamd - multi-AP topology & 802.11k/v/r roaming orchestration daemon
// Roles: cap (controller AP) / sap (satellite AP) / unconfigured
//
// ucode notes:
//  - for (v in array) iterates VALUES; for (k, v in obj) iterates key+value
//  - libubus.open_channel(sock, rx_cb, disconnect_cb); rx_cb(req) single arg
//  - channel.request({method, data, return:"ignore"}) fire & forget
//  - channel.defer({method, data, cb}) single-reply request/response
'use strict';

import * as libubus from "ubus";
import * as uloop from "uloop";
import * as socket from "socket";
import * as fs from "fs";
import * as uci from "uci";
import { sha256 } from "digest";

// ---------------------------------------------------------------- constants
const UDP_PORT = 50607;
const TCP_PORT = 50608;
const MAGIC = "WIFIROAM1";
const ALIAS_DIR = "/etc/wifiroam";
const ALIAS_PATH = ALIAS_DIR + "/aliases.json";
// 已被主路由删除的子AP：持久化拒绝其重新认证，确保删除动作不会因
// 子AP 当时离线而失效（重新配对时清除）
const REVOKED_PATH = ALIAS_DIR + "/revoked.json";
const PEER_TTL = 30;        // s without hello or authenticated control traffic
const DISCOVER_TTL = 180;   // s unconfigured device stays in discover list
const HELLO_INTERVAL = 5000;
const TICK_INTERVAL = 10000;
const NR_INTERVAL = 30000; // ms 定期刷新邻居报告，同时补偿丢失的下发
const NR_TTL = 75;         // s 容许错过一次刷新，不允许本地补写延长有效期
const MAX_EVENTS = 100;
const MAX_ROAM_PROBES = 2; // 同时运行的迁移后 RTT 探测上限
const WIRED_TTL = 300;    // s wired client stays listed after last FDB sighting
const STEER_COOLDOWN = 15;  // s 同一终端两次 BSS Transition 引导的最小间隔
const MIN_STEER_ASSOC = 10; // s 终端入网后至少稳定这么久才允许被引导
// 信号检测节奏：2s 一次采样，连续 2 次低于阈值才引导（约 4s 响应），
// 既比原来的 10s 检测快得多，又不会被瞬时抖动误触发。
const STEER_TICK_MS = 2000;
const STEER_LOW_SAMPLES = 2;
// 配对时改中继 AP 模式前的接口备份，退出组网时据此恢复
const RELAY_BACKUP_PATH = ALIAS_DIR + "/relay_backup.json";

// 终端历史、固定 AP、定时断网
const DEVICES_PATH = ALIAS_DIR + "/devices.json";
const DEVICES_MAX = 512;
const DEVICES_FLUSH = 60;
const STEER_RETRY_LIMIT = 3;       // 没有更强目标的测量证据，连续建议后只暂停
const STEER_BACKOFF = 300;         // s 暂停期间保留连接，终端仍可自主漫游
const PIN_BAN_MS = 120000;         // 固定终端连错 AP 时 hostapd 禁入时长
const PIN_KICK_COOLDOWN = 30;      // s 同一终端两次踢回目标 AP 的最小间隔
const BAN_TABLE = "wifiroam_ban";
const BAN_NFT_FILE = "/tmp/wifiroam-ban.nft";
const BAN_DEFAULT_ON = "22:00";
const BAN_DEFAULT_OFF = "07:00";

// 访客网络：每台 AP 各自建一个独立子网 + DHCP + 防火墙隔离区，
// 访客口统一挂到 br-guest（接口名 netifd 限制为 15 字符以内）。
const GUEST_SECTION = "guest";
const GUEST_IFACE = "wifiroam_guest";
const GUEST_DEV = "wifiroam_guest_dev";
const GUEST_BRIDGE = "br-guest";
const GUEST_ZONE = "wifiroam_guest_zone";
const GUEST_FWD_WAN = "wifiroam_guest_fwd_wan";
const GUEST_FWD_LAN = "wifiroam_guest_fwd_lan";
const GUEST_SNAT = "wifiroam_guest_snat";
const GUEST_IP = "172.16.10.1";
const GUEST_NET = "172.16.10.0/24";
const GUEST_DEFAULT_SSID = "Guest";
const GUEST_SEC_PREFIX = "wifiroam_guest_";
const GUEST_NFT_TABLE = "wifiroam_guest";
// 协议/行为版本：LuCI 侧要求一致，不一致时「重启」会自动 stop+start 修复
const DAEMON_VERSION = 41;

const ROAM_KEYS = [
	"ieee80211r", "mobility_domain", "ft_over_ds", "ft_psk_generate_local",
	"nas_identifier", "pmk_r1_push", "r0kh", "r1kh", "reassociation_deadline",
	"ieee80211k", "rrm_neighbor_report", "rrm_beacon_report",
	"ieee80211v", "bss_transition",
];

// ------------------------------------------------------------------ globals
let daemon_started = time();  // 进程启动时刻，用于识别「重启后仍是旧进程」
let ubusc;              // ubus connection
let udp_sock;           // discovery socket
let tcp_srv;            // sync listen socket

// 前向声明：ucode 单遍编译不提升函数声明，使用点必须晚于绑定点
let sap_report, push_aliases_to, push_roam_to, push_offload_to, push_wifi_to, push_guest_to, ensure_token, reconfigure, conn_close, leave_all_peers, apply_role_change, sap_leave_network, relay_mode_apply, relay_mode_restore, sap_relay_ensure, roam_default_init;
// 访客网络：前向声明后置赋值函数（ucode 不提升函数声明）
let guest_port_sync, guest_after_reload, apply_guest_local, guest_save_local, guest_tick;
let state = {
	cfg: {},            // uci wifiroam
	self: {},           // self system info
	role_ready: true,   // 角色切换后的运行态初始化是否完成（前端据此刷新）
	brdev: "br-lan",
	peers: {},          // macnorm -> AP peer (hello + report merged)
	discovered: {},     // macnorm -> unconfigured device seen
	aliases: { ver: 0, map: {}, groups: {}, redirect: {}, isolated: {}, pin: {} },
	device_index: {},   // 原始 MAC -> 设备组 ID
	device_obs: {},     // 本轮观察到的终端证据（主机名/租约/在线）
	devices: {},        // 组 ID -> 终端历史（devices.json）
	dev_dirty: false,
	dev_saved: 0,
	pin_last: {},       // macnorm -> 上次固定 AP 踢回时间
	link: null,         // SAP: outgoing channel to CAP {sock,chan,authed}
	cap_learned: null,  // CAP ip learned from hello
	events: [],         // ring buffer
	last_apply: null,   // last roam push result summary
	last_wifi: null,    // last Wi-Fi rename push result summary
	last_guest: null,   // last guest-network push result summary
	last_offload: null, // last flow-offload push result summary
	guest_open: null,   // 访客网络当前是否在开放时段内（null = 未知）
	guest_tc_sig: "",   // 访客限速 tc 规则的签名，避免每次 tick 重建
	guest_tc_devs: [],  // 已挂了 qdisc 的访客 netdev（桥不参与桥转发路径，必须挂到 vif）
	_guest_nft_sig: "",  // 访客 nft 表（隔离 + 子AP SNAT）的签名，避免每轮重建
	_guest_zone_migrated: false, // 访客区是否已从 option network 迁移到 device+subnet
	client_seen: {},    // macnorm -> first seen ts
	client_bytes: {},   // macnorm -> 站点字节计数采样 { ts, rx, tx }（算实时速率）
	bytes_cache: {},    // ifname -> { ts, map }：1s 内复用，避免同一轮重复调用 iw
	prev_clients: null, // for join/leave event diffing; null = 首轮扫描不产事件
	wired_seen: {},     // macnorm -> 最后一次出现在 FDB 的时间（有线存活依据+防抖）
	wifi_seen: {},      // macnorm -> 最后一次作为无线站点出现的时间
	prev_owner: null,   // CAP 视角 macnorm -> 归属 AP（跨 AP 迁移事件；null = 首轮抑制）
	move_seq: 0,        // 同一秒内也可能多次换 AP
	roam_probes: {},    // macnorm -> 本次迁移编号
	probe_jobs: [],     // 后台 ping 任务
	roam_ver_applied: 0,
	revoked: {},             // CAP: macnorm -> ts，已被删除的子AP
	paired_ts: 0,            // SAP: 上次配对成功的时刻（退出保护窗口）
	steer_assoc: {},    // macnorm -> 关联接口、SSID、起始时刻和最近采样
	steer_last: {},     // macnorm -> 上次 BSS Transition 引导时间
	steer_tries: {},    // macnorm -> 连续引导无果次数
	steer_low: {},      // macnorm -> 连续低于阈值的采样次数
	steer_mute: {},     // macnorm -> 建议式引导暂停截止时间
	roam_neighbors: [], // 全网 AP 的 802.11k 邻居报告（用于 BTM 候选列表）
	nr_received: null,  // SAP 最近一次收到控制器报告的时刻
	nr_pending: false,  // 部分写入失败时保留补写标记，包括清空列表
	nr_fail: {},        // ifname -> 该口不支持 rrm_nr_set（只记一次日志）
	_nr_sig: "",        // CAP: 上次下发的邻居报告签名
	_nr_timer: null,    // CAP: 邻居报告同步去抖定时器
	net_names: {},      // SAP: CAP 下发的 macnorm -> { hostname, ip }（SAP 无 DHCP，名称需由 CAP 提供）
	roster: null,       // SAP: CAP 下发的全网络 AP/SSID 概览（用于开启前检查一致展示）
	cap_last_apply: null,    // SAP: CAP 下发的漫游应用结果（与主 AP 展示一致）
	ban: { enabled: false, list: [], sig: "", active: {} },
};

// ------------------------------------------------------------------ helpers
function log(msg) { printf("wifiroam: %s\n", msg); }

// uloop keeps a reference to each timer until cancel(), even after it fires.
// Release one-shot closures before invoking user code (including on errors).
function later(ms, fn) {
	return uloop.timer(ms, function() {
		this.cancel();
		fn();
	});
}

function macnorm(m) { return lc(replace(m ?? "", /[^0-9a-fA-F]/g, "")); }

function maccolon(mn) {
	if (length(mn) != 12) return mn;
	return uc(substr(mn,0,2)+":"+substr(mn,2,2)+":"+substr(mn,4,2)+":"+
	          substr(mn,6,2)+":"+substr(mn,8,2)+":"+substr(mn,10,2));
}

// xorshift32 伪随机（避免依赖 ucode-mod-math 的 rand/srand）
let rng_state = 0;
function srand(seed) {
	rng_state = int(seed) & 0x7fffffff;
	if (rng_state == 0) rng_state = 0x9e3779b9;
}
function rand() {
	rng_state ^= (rng_state << 13) & 0x7fffffff;
	rng_state ^= rng_state >> 17;
	rng_state ^= (rng_state << 5) & 0x7fffffff;
	return rng_state & 0x7fffffff;
}

function randhex(n) {
	let s = "";
	for (let i = 0; i < n; i++)
		s += sprintf("%x", rand() % 16);
	return s;
}

function cmd_output(cmd) {
	let f = fs.popen(cmd, "r");
	if (!f) return "";
	let out = f.read("all");
	f.close();
	return out ?? "";
}


function push_event(type, mac, info, name, move_id) {
	let ev = { ts: time(), type, mac: mac ?? "", name: name ?? "", info: info ?? "" };
	if (move_id != null) ev.move_id = move_id;
	push(state.events, ev);
	if (length(state.events) > MAX_EVENTS)
		state.events = slice(state.events, length(state.events) - MAX_EVENTS);
	log(sprintf("event %s %s %s %s", type, mac ?? "-", name ?? "-", info ?? ""));
}

// 终端展示名：自定义别名 > 本机/对端主机名 > 本网络名称表 > MAC
// local 传入本次已有客户端表（local_clients / peer clients），避免重复扫描
function client_name_of(mn, local) {
	let gkey = state.device_index[mn];
	let al = state.aliases.map[mn] ?? (gkey ? state.aliases.map[gkey] : null);
	if (al?.name != null && al.name != "") return al.name;

	let c = local?.[mn];
	if (c?.hostname != null && c.hostname != "") return c.hostname;

	for (let pmn, p in state.peers) {
		let pc = p.clients?.[mn];
		if (pc?.hostname != null && pc.hostname != "") return pc.hostname;
	}

	let n = state.net_names?.[mn];
	if (n?.hostname != null && n.hostname != "") return n.hostname;

	return maccolon(mn);
}

function field_after(words, key) {
	let i = index(words, key);
	return i >= 0 ? words[i + 1] : null;
}

// ------------------------------------------------------------- uci handling
function load_config() {
	let cur = uci.cursor();
	cur.load("wifiroam");
	state.cfg = {
		enabled: cur.get("wifiroam", "core", "enabled") != "0",
		role: cur.get("wifiroam", "core", "role") ?? "unconfigured",
		token: cur.get("wifiroam", "core", "token") ?? "",
		cap_ip: cur.get("wifiroam", "core", "cap_ip") ?? "",
		// 主路由 br-lan 的 MAC：判断「unconfigured 广播是不是主路由被重置」。
		// 只比 IP 会误伤——新设备出厂的 LAN 也是 192.168.10.1。
		cap_mac: cur.get("wifiroam", "core", "cap_mac") ?? "",
		name: cur.get("wifiroam", "core", "name") ?? "",
	};
	state.roam_ver_applied = int(cur.get("wifiroam", "roam", "config_ver") ?? "0");
	let aver = int(cur.get("wifiroam", "alias_sync", "ver") ?? "0");
	if (aver > state.aliases.ver) state.aliases.ver = aver;
}

function new_network_token() {
	let f = fs.open("/dev/urandom", "r");
	if (!f) return null;
	let bytes = f.read(32);
	f.close();
	return bytes != null && length(bytes) == 32 ? sha256(bytes) : null;
}

function save_config(cfg) {
	cfg ??= state.cfg;
	let cur = uci.cursor();
	if (!cur.load("wifiroam")) return false;
	for (let k in [ "role", "token", "cap_ip", "cap_mac", "name" ]) {
		let v = cfg[k] ?? "";
		if (v == "" && cur.get("wifiroam", "core", k) == null) continue;
		if (!cur.set("wifiroam", "core", k, v)) return false;
	}
	if (!cur.commit("wifiroam")) return false;
	state.cfg = cfg;
	return true;
}

function rssi_preset(profile) {
	return { aggressive: -62, balanced: -70, conservative: -78 }[profile] ?? -70;
}

function current_roam_cfg() {
	let cur = uci.cursor();
	cur.load("wifiroam");
	let ssids = [];
	let raw = cur.get("wifiroam", "roam", "ssids");
	if (type(raw) == "array") ssids = raw;
	else if (type(raw) == "string" && raw != "") ssids = [ raw ];
	let profile = cur.get("wifiroam", "roam", "rssi_profile") ?? "balanced";
	if (index([ "aggressive", "balanced", "conservative", "custom" ], profile) < 0)
		profile = "balanced";
	let threshold = int(cur.get("wifiroam", "roam", "rssi_threshold") ?? rssi_preset(profile));
	if (profile != "custom") threshold = rssi_preset(profile);
	if (threshold > -30) threshold = -30;
	if (threshold < -95) threshold = -95;
	return {
		enabled: cur.get("wifiroam", "roam", "enabled") == "1",
		ssids,
		r_fast: cur.get("wifiroam", "roam", "r_fast") != "0",
		ft_mode: cur.get("wifiroam", "roam", "ft_mode") ?? "simple",
		ft_over_ds: cur.get("wifiroam", "roam", "ft_over_ds") != "0",
		k_neighbor: cur.get("wifiroam", "roam", "k_neighbor") != "0",
		k_beacon: cur.get("wifiroam", "roam", "k_beacon") != "0",
		v_bss_transition: cur.get("wifiroam", "roam", "v_bss_transition") != "0",
		rssi_profile: profile,
		rssi_threshold: threshold,
		config_ver: int(cur.get("wifiroam", "roam", "config_ver") ?? "0"),
	};
}

// 漫游配置内容签名：SAP 上报本地已落盘配置的签名，CAP 据此判断是否与主 AP 一致。
// 只比 ver 无法发现历史遗留的不一致（旧版 SAP 只落盘 ver/enabled，其他字段仍是默认值）。
function roam_sig(r) {
	return sha256(sprintf("%d|%s|%d|%s|%d|%d|%d|%d|%s|%d",
		r.enabled ? 1 : 0, join(",", r.ssids ?? []), r.r_fast ? 1 : 0,
		r.ft_mode ?? "simple",
		r.ft_over_ds ? 1 : 0, r.k_neighbor ? 1 : 0, r.k_beacon ? 1 : 0,
		r.v_bss_transition ? 1 : 0, r.rssi_profile ?? "balanced",
		r.rssi_threshold ?? rssi_preset(r.rssi_profile)));
}

// ------------------------------------------------------------ alias storage
// 设备组 ID 形如 g<12hex>，未分组终端仍以 12 位 MAC 作为键。
function devnorm(v) {
	let s = lc(trim(v ?? ""));
	if (match(s, /^g[0-9a-f]{12}$/)) return s;
	return macnorm(s);
}

function device_key(v) {
	let key = devnorm(v);
	if (substr(key, 0, 1) == "g") {
		let guard = 0;
		while (state.aliases.redirect[key] && guard++ < 16)
			key = state.aliases.redirect[key];
		return key;
	}
	return state.device_index[key] ?? key;
}

function device_reindex() {
	state.aliases.groups ??= {};
	state.aliases.redirect ??= {};
	state.aliases.isolated ??= {};
	state.aliases.map ??= {};
	state.device_index = {};
	for (let gid, g in state.aliases.groups) {
		let target = gid, guard = 0;
		while (state.aliases.redirect[target] && guard++ < 16)
			target = state.aliases.redirect[target];
		for (let mn in keys(g.members ?? {}))
			state.device_index[mn] = target;
	}
	// 固定 AP 记录跟随设备组迁移，避免分组变化后设置丢失
	state.aliases.pin ??= {};
	for (let k in keys(state.aliases.pin)) {
		let nk = device_key(k);
		if (nk == k) continue;
		if (state.aliases.pin[nk] == null) state.aliases.pin[nk] = state.aliases.pin[k];
		delete state.aliases.pin[k];
	}
}

function device_members_of(v) {
	let key = device_key(v);
	let g = state.aliases.groups[key];
	if (g) return sort(keys(g.members ?? {}));
	let mn = macnorm(key);
	return length(mn) == 12 ? [ mn ] : [];
}

function device_alias_of(v) {
	let key = device_key(v);
	let al = state.aliases.map[key];
	if (al) return al;
	let mn = macnorm(v);
	al = state.aliases.map[mn];
	if (al) return al;
	for (let member in device_members_of(key)) {
		al = state.aliases.map[member];
		if (al) return al;
	}
	return null;
}

function mac_is_random(mn) {
	return length(mn) == 12 && index([ "2", "6", "a", "e" ], substr(mn, 1, 1)) >= 0;
}

function alias_load() {
	try {
		let data = json(fs.readfile(ALIAS_PATH));
		if (type(data) == "object") {
			state.aliases.map = data.map ?? {};
			state.aliases.groups = data.groups ?? {};
			state.aliases.redirect = data.redirect ?? {};
			state.aliases.isolated = data.isolated ?? {};
			state.aliases.pin = data.pin ?? {};
			if ((data.ver ?? 0) > state.aliases.ver)
				state.aliases.ver = data.ver;
		}
	} catch (e) { /* first boot */ }
	device_reindex();
}

function alias_save() {
	fs.mkdir(ALIAS_DIR);
	fs.writefile(ALIAS_PATH, sprintf("%.J", state.aliases));
	let cur = uci.cursor();
	cur.load("wifiroam");
	cur.set("wifiroam", "alias_sync", "ver", "" + state.aliases.ver);
	cur.commit("wifiroam");
}

function revoked_load() {
	try {
		let data = json(fs.readfile(REVOKED_PATH) ?? "{}");
		if (type(data) == "object") state.revoked = data;
	} catch (e) { /* first boot */ }
}

function revoked_save() {
	fs.mkdir(ALIAS_DIR);
	fs.writefile(REVOKED_PATH, sprintf("%.J", state.revoked));
}

function revoked_add(mn) {
	if (length(mn) != 12) return;
	state.revoked[mn] = time();
	revoked_save();
}

function revoked_del(mn) {
	if (state.revoked[mn] == null) return;
	delete state.revoked[mn];
	revoked_save();
}

// 把设备名同步为系统主机名：写 UCI system 持久化并立即生效。
function hostname_apply(name) {
	name = trim(name ?? "");
	if (name == "") return false;
	if (name != state.self.hostname) {
		let cur = uci.cursor();
		cur.load("system");
		if (cur.get("system", "@system[0]") != null) {
			cur.set("system", "@system[0]", "hostname", name);
			cur.commit("system");
		}
		fs.writefile("/proc/sys/kernel/hostname", name + "\n");
		state.self.hostname = name;
		log(sprintf("hostname -> %s", name));
	}
	// 未单独设置节点名时，插件显示名跟随主机名
	state.self.name = state.cfg.name != "" ? state.cfg.name : name;
	return true;
}

function push_hostname_to(mn, name) {
	let p = state.peers[mn];
	if (!p?.authed || !p.chan) return false;
	try {
		p.chan.defer({
			method: "set_hostname", data: { name: name },
			cb: function() {},
		});
		return true;
	} catch (e) { return false; }
}

// 拓扑页改名：本机直接改主机名，成员 AP 通过控制通道下发。
function hostname_sync(mn, name) {
	name = trim(name ?? "");
	if (name == "" || length(mn) != 12) return false;
	if (mn == macnorm(state.self.mac)) return hostname_apply(name);
	return push_hostname_to(mn, name);
}

function alias_apply(mac, name, icon, note) {
	let raw = devnorm(mac);
	let mn = device_key(raw);
	if (length(mn) != 12 && !match(mn, /^g[0-9a-f]{12}$/)) return false;
	let old_name = state.aliases.map[mn]?.name ?? "";
	if ((name ?? "") == "" && !icon && !note)
		delete state.aliases.map[mn];
	else
		state.aliases.map[mn] = {
			name: name ?? "", icon: icon ?? null, note: note ?? null,
		};
	// 清理同一组旧 MAC 别名，避免轮询时新旧名称互相覆盖
	if (substr(mn, 0, 1) == "g") {
		for (let member in device_members_of(mn)) {
			if (member != raw) delete state.aliases.map[member];
		}
	}
	state.aliases.ver = time();
	alias_save();
	// 改名同时同步该设备的主机名（主/子 AP 都生效）
	if ((name ?? "") != "" && (name ?? "") != old_name)
		hostname_sync(mn, name);
	return true;
}

function pin_of(mn) {
	let pin = state.aliases.pin;
	if (!pin) return null;
	return pin[device_key(mn)] ?? pin[mn] ?? null;
}

function pin_apply(mac, ap) {
	let key = device_key(mac);
	if (length(key) != 12 && !match(key, /^g[0-9a-f]{12}$/))
		return { ok: false, error: "invalid_mac" };
	let self_mn = macnorm(state.self.mac);
	ap = trim(ap ?? "");
	if (ap != "" && length(macnorm(ap)) != 12)
		return { ok: false, error: "invalid_ap" };
	ap = ap == "" ? "" : macnorm(ap);
	if (ap != "" && ap != self_mn && !state.peers[ap])
		return { ok: false, error: "unknown_ap" };
	state.aliases.pin ??= {};
	if (ap == "") delete state.aliases.pin[key];
	else state.aliases.pin[key] = ap;
	state.aliases.ver = time();
	alias_save();
	return { ok: true, mac: key, ap };
}

// 断线可能没有 complete 回调。结束旧连接上的等待，不让重连补发充当保存回执。
function drop_config_jobs(p) {
	for (let method, job in (p.config_jobs ?? {})) {
		if (job.row) { job.row.ok = false; job.row.error = "offline"; }
	}
	delete p.config_jobs;
}

function alias_broadcast() {
	if (state.cfg.role != "cap") return;
	for (let mn, p in state.peers) {
		if (!p.authed || !p.chan) continue;
		try {
			p.chan.defer({
				method: "push_aliases",
				data: { aliases: state.aliases },
				cb: function() {},
			});
		} catch (e) {
			drop_config_jobs(p);
			p.authed = false;
			p.chan = null;
			if (p.conn) { let c = p.conn; p.conn = null; conn_close(c); }
		}
	}
}

// 未组网设备常用 WAN 口接在主路由网段，配对 TCP/UDP 会落在 WAN
// 区域。仅在 unconfigured 角色临时放行 50607/50608，配对完成后删除。
function pair_firewall_sync() {
	let cur = uci.cursor();
	cur.load("firewall");
	let has_wan = false;
	cur.foreach("firewall", "zone", function(z) {
		if (z.name == "wan") has_wan = true;
	});
	let sid = "wifiroam_pair";
	let want = state.cfg.role == "unconfigured" && has_wan;
	let have = cur.get("firewall", sid);
	let changed = false;
	if (!want) {
		if (have != null) {
			cur.delete("firewall", sid);
			changed = true;
		}
	} else {
		if (have == null) {
			cur.set("firewall", sid, "rule");
			changed = true;
		}
		let opts = {
			name: "wifiroam pairing",
			src: "wan",
			proto: [ "tcp", "udp" ],
			dest_port: [ "50607", "50608" ],
			target: "ACCEPT",
			family: "ipv4",
			enabled: "1",
		};
		for (let k, v in opts) {
			if (sprintf("%J", cur.get("firewall", sid, k)) != sprintf("%J", v)) {
				cur.set("firewall", sid, k, v);
				changed = true;
			}
		}
	}
	if (changed) {
		cur.commit("firewall");
		// 异步重载：fw4 在部分机型上要几秒，同步执行会阻塞守护进程
		// 启动/ubus 注册，期间所有页面请求都会一直转圈。
		cmd_output("( /etc/init.d/firewall reload >/dev/null 2>&1 ) &");
	}
}

// ------------------------------------------------- flow offloading (network)
// 软件与硬件 offload 必须一起改：只关 hw 时软件 flowtable 依然会绕过规则。
// 值未变化时不 reload，避免跨 AP 每次同步都重建 flowtable 打断在用连接。
function offload_apply(on) {
	let cur = uci.cursor();
	cur.load("firewall");
	if (cur.get("firewall", "@defaults[0]") == null) return false;
	let want = on ? "1" : "0";
	if (cur.get("firewall", "@defaults[0]", "flow_offloading") == want &&
	    cur.get("firewall", "@defaults[0]", "flow_offloading_hw") == want)
		return true;
	if (!cur.set("firewall", "@defaults[0]", "flow_offloading", want) ||
	    !cur.set("firewall", "@defaults[0]", "flow_offloading_hw", want) ||
	    !cur.commit("firewall")) return false;
	// reload 会重建 flowtable，已 offload 的旧流随之清空，避免规则长期不生效。
	// 异步执行：fw4 在部分机型上要几秒，同步会卡住 ubus 和页面。
	cmd_output("( /etc/init.d/firewall reload >/dev/null 2>&1 ) &");
	return true;
}

// ---------------------------------------------------------- self / sys info
// 由 LAN ip/mask 计算定向广播地址。网关设备默认路由走 WAN，
// 发 255.255.255.255 会被路由到 WAN 侧，必须用定向广播才能落在 LAN。
function lan_broadcast(ip, mask) {
	let parts = split(ip ?? "", ".");
	if (length(parts) != 4) return "255.255.255.255";
	let v = 0;
	for (let p in parts) v = (v << 8) | (int(p) & 255);
	let m = int(mask);
	// ucode 无 >>> 运算符；0xffffffff 在 int64 下为正数，>> 等效逻辑右移
	let hostmask = (m > 0 && m < 32) ? (0xffffffff >> m) : 0xff;
	let b = (v | hostmask) & 0xffffffff;
	return sprintf("%d.%d.%d.%d", (b >> 24) & 255, (b >> 16) & 255,
	               (b >> 8) & 255, b & 255);
}

// netifd 的 ifname 可能随 reload 变化。只使用能映射到唯一 UCI 段的接口，
// 不能按名字前缀、SSID 或无线口顺序猜归属；旧版 netifd 不带 section 时仍按 ifname 使用。
function wifi_runtime(cur, loaded) {
	cur ??= uci.cursor();
	if (!loaded && !cur.load("wireless")) return { native: {}, blocked: {}, strict: true };
	let sections = {}, native = {}, blocked = {};
	cur.foreach("wireless", "wifi-iface", function(s) {
		sections[s[".name"]] = { guest: s.wifiroam_guest == "1", backhaul: s.wifiroam_backhaul == "1",
		                         mode: s.mode, ssid: s.ssid };
	});
	let ws = ubusc.call("network.wireless", "status") ?? {};
	for (let rn, r in ws) {
		for (let i in r.interfaces ?? {}) {
			let name = i.ifname;
			if (!name || !match(name, /^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/)) continue;
			let s = sections[i.section];
			// 无线重载中同一个 ifname 归属不明确或指向已失效 UCI 段时，禁止对它执行操作。
			if (blocked[name] || (i.section != null && !s) ||
			    (native[name] && (native[name].section != i.section || native[name].radio != rn))) {
				blocked[name] = true;
				delete native[name];
				continue;
			}
			native[name] = { section: i.section, radio: rn, pending: r.pending, up: r.up, band: r.config?.band,
			                 mode: i.config?.mode ?? s?.mode, ssid: i.config?.ssid ?? s?.ssid,
			                 guest: s?.guest, backhaul: s?.backhaul };
		}
	}
	return { native, blocked };
}

// FDB / sysfs 还包含有线设备。归属不明接口及其四地址子端口不能当作有线口。
function native_netdev(wifi, name) {
	if (wifi.blocked[name] || wifi.blocked[replace(name, /\.sta[0-9]+$/, "")]) return false;
	if (!wifi.strict || wifi.native[name]) return true;
	return !match(name, /^[0-9]+$/) && !fs.access(`/sys/class/net/${name}/phy80211`) &&
	       !fs.access(`/sys/class/net/${name}/wireless`);
}

// 本机网络接口 MAC：用于把 AP 自身的接口（如 STA 上联口）
// 从"下挂终端"中排除，避免 AP 被同时计为终端导致数量虚高
function local_iface_macs(wifi) {
	let out = {};
	for (let f in fs.glob("/sys/class/net/*/address")) {
		if (index(f, "/lo/") >= 0 || !native_netdev(wifi, split(f, "/")[4])) continue;
		let m = macnorm(trim(fs.readfile(f) ?? ""));
		if (length(m) == 12 && m != "000000000000") out[m] = true;
	}
	return out;
}

function detect_self() {
	let st = ubusc.call("network.interface.lan", "status");
	let dev = st?.device ?? st?.l3_device ?? "br-lan";
	state.brdev = dev;
	let ip = st?.["ipv4-address"]?.[0]?.address ?? null;
	let mask = st?.["ipv4-address"]?.[0]?.mask ?? 24;
	state.bcast = lan_broadcast(ip, mask);
	let wifi = wifi_runtime();
	let mac = native_netdev(wifi, dev) ? trim(fs.readfile(`/sys/class/net/${dev}/address`) ?? "") : "";
	if (length(macnorm(mac)) != 12) {
		for (let f in fs.glob("/sys/class/net/*/address")) {
			if (index(f, "/lo/") >= 0 || !native_netdev(wifi, split(f, "/")[4])) continue;
			let m = trim(fs.readfile(f) ?? "");
			if (length(macnorm(m)) == 12) { mac = m; break; }
		}
	}
	let rel = fs.readfile("/etc/openwrt_release") ?? "";
	let fw = "OpenWrt";
	let m = match(rel, /DISTRIB_DESCRIPTION='([^']+)'/);
	if (m) fw = m[1];

	state.self = {
		mac: uc(mac),
		ip,
		hostname: trim(fs.readfile("/proc/sys/kernel/hostname") ?? "OpenWrt"),
		model: trim(fs.readfile("/tmp/sysinfo/model") ?? "OpenWrt device"),
		firmware: fw,
		nonce: randhex(16),
		ifaces: local_iface_macs(wifi),
	};
	state.self.name = state.cfg.name != "" ? state.cfg.name : state.self.hostname;
	log(sprintf("self: %s %s %s", state.self.mac, state.self.ip ?? "?", state.self.name));
}

// 手动中继只直连 CAP；自动节点在重新确认有根上联后也可提供下联，
// 每跳由 CAP 按当前根路径授权，候选最多 8 个。
const WDS_ID = "wr_wds";
const WDS_RELAY = "wr_relay";
let wd_up = null;    // 无线回执归属，不跨连接或回程代次复用
let wd_auto = null;  // 自动选父候选仅接受当前 CAP 授权，不落盘
let wd_relay_reload = null; // 本机刚启用同射频下联，等待 netifd 完成一次重载
// 子 AP 的专用 BSS 只在 STA 和有线父节点 AP 两种模式中二选一。
// 每 10s 上报一次，允许漏掉一次；重启和换连接后必须重新得到 CAP 确认。
const WDS_WIRED_TTL = 25;
const WDS_RETRY_DELAY = 30;
// A port without flap history only needs a short, steady carrier.
const WDS_PROBE_DELAY = 2;
// A CAP sighting on a wired port stays usable for this many seconds.
const WDS_FDB_FRESH = 8;
// A private nft bridge table drops frames that re-enter with the bridge's own
// source MAC before the FDB can learn them. Re-read the live bridge MAC so a
// port change cannot leave the rule pointing at the old address.
const WDS_LOOP_TABLE = "wifiroam_wds";
const WDS_LOOP_CHECK = 30;

let wd = { phase: "off", since: 0, error: "", ack: false, generation: 0 };
let wd_lease = null;
let wd_results = {}, wd_seen = "", wd_failure = "";
let wd_retry_at = 0;
let wd_path = { port: "", carriers: {}, lost: {} };
let wd_fdb = { at: 0, seen: {} };
let wds_fdb_diag = { seen: {} };
let wd_wire = { since: null, retry: 0, blocked: false, verified: false, retry_at: {}, since_at: {} };
let wd_port_errors = {};
let wd_loop = { mac: "", active: false, checked: 0, error: "" };
let wd_flap = { port: "", drops: [], last: "", down: 5, up: WDS_PROBE_DELAY };

// Sample only the learned uplink. Ignore netifd's own carrier changes
// during bridge rebuilds. Latch each delay until that attempt ends.
function wds_sample(port, carrier, now) {
	if (!port || (carrier != "0" && carrier != "1")) return;
	if (wd_flap.port != port)
		wd_flap = { port, drops: [], last: "", down: 5, up: WDS_PROBE_DELAY };
	let f = wd_flap;
	while (length(f.drops) && now - f.drops[0] >= 180) shift(f.drops);
	if (carrier == "0" && f.last == "1") {
		push(f.drops, now);
		let n = length(f.drops);
		f.down = n >= 3 ? 15 : (n == 2 ? 10 : 5);
		// A second drop earns one more poll, not another long parallel bridge.
		f.up = n >= 2 ? 2 * WDS_PROBE_DELAY : WDS_PROBE_DELAY;
		if (n >= 2) log("WDS: " + port + " drops/180s=" + n + ", failover=" + f.down + "s, failback=" + f.up + "s");
	}
	if (!length(f.drops) && wd_wire.since == null) {
		f.down = 5;
		f.up = WDS_PROBE_DELAY;
	}
	f.last = carrier;
}

// ucode resolves local functions in declaration order, unlike JavaScript.
function wds_now() {
	return int(split(trim(fs.readfile("/proc/uptime") ?? "0"), " ")[0]);
}

function wds_delay() {
	let now = wds_now(), n = 0;
	for (let ts in wd_flap.drops) if (now - ts < 180) n++;
	let wait = 0;
	if (wd.phase == "unplugged") wait = wd_flap.down - (now - wd.since);
	else if (wd_wire.since != null) wait = wd_flap.up - (now - wd_wire.since);
	return { drops: n, down: wd_flap.down, up: wd_flap.up, remaining: wait > 0 ? wait : 0 };
}

function wds_fdb_reset() {
	wd_fdb = { at: 0, seen: {} };
	if (wd_loop.probe?.ok) {
		wd_loop.probe.seen = {};
		wd_loop.probe.counts = {};
		wd_loop.probe.at = null; // next sample only re-establishes the baseline
	}
	wd_wire.since = null;
	wd_wire.verified = false;
	wd_wire.retry_at = {};
	wd_wire.since_at = {};
}

function wds_reset_path() {
	wd_path = { port: "", carriers: {}, lost: {} };
	wd_flap = { port: "", drops: [], last: "", down: 5, up: WDS_PROBE_DELAY };
	wds_fdb_reset();
	wds_fdb_diag.seen = {};
}

function wds_phase(next, error) {
	if (wd.phase != next) {
		// 回程切换后不能沿用旧端口的 CAP 记录、稳定时间或回执。
		// 保留验证失败后的 blocked/retry，避免无线恢复后立即再切。
		if (next == "connecting" || next == "reconnecting" || next == "returning" || next == "verifying")
			wds_fdb_reset();
		log("WDS: " + wd.phase + " -> " + next + (error ? " (" + error + ")" : ""));
		wd.phase = next;
		wd.since = wds_now();
	}
	if (error) wd.error = error;
}

function wds_cursor() {
	let c = uci.cursor();
	c.load("network");
	c.load("wireless");
	return c;
}

function wds_bridge(c) {
	let bridge = null;
	c.foreach("network", "device", function(d) {
		if (d.name == "br-lan" && d.type == "bridge") bridge = d;
	});
	return bridge;
}

function wds_owned(c) {
	return c.get("wireless", WDS_ID, "wifiroam_backhaul") == "1";
}

function wds_radios(c) {
	let radios = [];
	c.foreach("wireless", "wifi-device", function(d) {
		if (d.type == "mac80211" && d.disabled != "1" && (d.band == "5g" || d.band == "2g"))
			push(radios, { name: d[".name"], band: d.band, channel: d.channel ?? "auto", width: d.htmode ?? "" });
	});
	return radios;
}

function wds_iface(section) {
	let ws = ubusc.call("network.wireless", "status");
	if (ws == null) return { unknown: true };
	for (let rn, r in ws)
		for (let i in r.interfaces ?? [])
			if (i.section == (section ?? WDS_ID) && i.ifname && match(i.ifname, /^[a-zA-Z0-9_.-]+$/))
				return { name: i.ifname, radio: rn, up: !!r.up, mode: i.config?.mode };
	return {};
}

function wds_channel_valid(band, channel) {
	if (type(channel) != "string" || !match(channel, /^[1-9][0-9]{0,2}$/)) return false;
	let n = int(channel);
	if (band == "2g") return n <= 14;
	return band == "5g" && (((n >= 36 && n <= 64) || (n >= 100 && n <= 144)) && n % 4 == 0 ||
	                         (n >= 149 && n <= 177 && (n - 149) % 4 == 0));
}

// Save ownership and the original setting in the same wireless commit as
// the override. A later manual change belongs to the user, not to WDS.
function wds_pin_channel(c, radio, channel) {
	let current = c.get("wireless", radio, "channel");
	if (current === channel) return true;
	let previous = c.get("wireless", WDS_ID, "wr_channel_set");
	if ((!previous || current !== previous) &&
	    !c.set("wireless", WDS_ID, "wr_channel_old", current ?? "absent")) return false;
	return c.set("wireless", WDS_ID, "wr_channel_set", channel) && c.set("wireless", radio, "channel", channel);
}

function wds_restore_channel(c) {
	let radio = c.get("wireless", WDS_ID, "device");
	let pinned = c.get("wireless", WDS_ID, "wr_channel_set");
	let old = c.get("wireless", WDS_ID, "wr_channel_old");
	if (!pinned || !old) return true;
	if (c.get("wireless", radio, "channel") === pinned &&
	    !(old == "absent" ? c.delete("wireless", radio, "channel") : c.set("wireless", radio, "channel", old))) return false;
	return c.delete("wireless", WDS_ID, "wr_channel_set") && c.delete("wireless", WDS_ID, "wr_channel_old");
}

// ACS must finish on the selected AP before a standby STA can be provisioned.
// Pin the live primary channel without restarting the already tuned AP.
function wds_pin_auto(c) {
	let radio = c.get("wireless", WDS_ID, "device");
	let channel = c.get("wireless", radio, "channel") ?? "auto";
	if (channel != "auto" && channel != "0") return;
	let i = wds_iface();
	if (!i.up || i.mode != "ap" || i.radio != radio) return;
	let m = match(cmd_output(sprintf("iw dev %s info 2>/dev/null", i.name)), /channel\s+([0-9]+)\s+\(/);
	if (!m || !wds_channel_valid(c.get("wireless", radio, "band"), m[1])) return;
	if (!wds_pin_channel(c, radio, m[1]) || !c.commit("wireless")) wd.error = "commit";
	else if (wd.error == "commit") wd.error = "";
}

// Parse the associated STA, not an arbitrary station on a local AP radio.
function sta_link(name, text) {
	let ap = match(text, /Connected to ([0-9a-fA-F:]+)/);
	if (!ap) return null;
	let sig = match(text, /signal:\s*(-?[0-9]+)/);
	let tx = match(text, /tx bitrate:\s*([0-9.]+) MBit\/s/);
	let rx = match(text, /rx bitrate:\s*([0-9.]+) MBit\/s/);
	let freq = match(text, /freq:\s*([0-9]+)/);
	return { type: "wireless", port: name, bssid: lc(ap[1]),
	         rssi: sig ? int(sig[1]) : null, freq: freq ? int(freq[1]) : null,
	         tx: tx ? tx[1] : null, rx: rx ? rx[1] : null };
}

function wds_link(i) {
	if (!i.up || i.mode != "sta" || !fs.access("/sys/class/net/br-lan/brif/" + i.name)) return null;
	let link = sta_link(i.name, cmd_output(sprintf("iw dev %s link 2>/dev/null", i.name)));
	if (link) link.wds = true;
	return link;
}

function wds_reload(network) {
	let path = network ? "/etc/init.d/network" : "/sbin/wifi";
	uloop.process(path, [ "reload" ], null, function(rc) {
		if (rc) wd.error = network ? "network_reload" : "wifi_reload";
	});
}

// 物理口只清理旧版验证窗口留下的广播/组播限制。不改变其学习、未知单播策略。
// CAP 的四地址站点口学习下游 MAC，SAP 的 STA 学习上游 MAC。后者也给
// 支持辅助学习的 DSA 交换机一个把远端 MAC 更新到 CPU 端口的机会。
function wds_flood_restore(port, backhaul, learn) {
	if (!port || !match(port, /^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$/)) return;
	let base = "/sys/class/net/br-lan/brif/" + port + "/";
	let flags = [ "broadcast_flood", "multicast_flood" ];
	if (backhaul) push(flags, "unicast_flood");
	if (learn) push(flags, "learning");
	for (let flag in flags) {
		let key = port + ":" + flag;
		let value = trim(fs.readfile(base + flag) ?? "");
		if (value != "0") {
			if (value == "1") delete wd_port_errors[key];
			continue;
		}
		fs.writefile(base + flag, "1\n");
		if (trim(fs.readfile(base + flag) ?? "") == "1") {
			delete wd_port_errors[key];
			log("WDS: restored " + flag + " on " + port);
		} else if (!wd_port_errors[key]) {
			wd_port_errors[key] = true;
			log("WDS: could not restore " + flag + " on " + port);
		}
	}
}

// 只接管 UCI、netifd 和实际桥成员一致的专用回程口。不要把未知单播
// 泛洪当作 MAC 学习的替代：交换机若仍命中旧有线上联，就不会泛洪。
function wds_relay_owned(c) {
	return c.get("wireless", WDS_RELAY, "wifiroam_backhaul") == "1" &&
	       c.get("wireless", WDS_RELAY, "wr_parent") == "relay" &&
	       c.get("wireless", WDS_RELAY, "ifname") == "wr-relay" && c.get("wireless", WDS_RELAY, "mode") == "ap";
}

function wds_bridge_runtime(c, mode, relay) {
	let id = relay ? WDS_RELAY : WDS_ID, name = relay ? "wr-relay" : "wr-wds";
	if (!wds_owned(c) || (relay && !wds_relay_owned(c)) || c.get("wireless", id, "mode") != mode ||
	    c.get("wireless", id, "wds") != "1" || c.get("wireless", id, "network") != "lan" ||
	    c.get("wireless", id, "ifname") != name || c.get("wireless", id, "disabled") == "1") return;
	let wifi = wifi_runtime(c, true), ap = wifi.native[name];
	if (wifi.blocked[name] || !ap?.up || ap.section != id || !ap.backhaul ||
	    ap.pending || ap.radio != c.get("wireless", WDS_ID, "device") ||
	    (mode == "ap" && ap.mode != "ap" && ap.mode != "ap-wds") ||
	    (mode == "sta" && ap.mode != "sta") ||
	    !fs.access("/sys/class/net/br-lan/brif/" + name)) return;
	return wifi;
}

function wds_bridge_ports(c, mode, relay) {
	let name = relay ? "wr-relay" : "wr-wds", wifi = wds_bridge_runtime(c, mode, relay);
	if (!wifi) return;
	wds_flood_restore(name, true, mode == "sta");
	if (mode == "sta") return true;
	// 名称相同不等于同一射频。只接管基础 BSS 所在 PHY 上的动态站点口。
	let phy = trim(fs.readfile("/sys/class/net/" + name + "/phy80211/index") ?? "");
	if (!match(phy, /^[0-9]+$/)) return;
	for (let path in fs.glob("/sys/class/net/br-lan/brif/" + name + ".sta*/state") ?? []) {
		let m = match(path, /^\/sys\/class\/net\/br-lan\/brif\/(wr-(wds|relay)\.sta[0-9]+)\/state$/);
		if (!m || index(m[1], name + ".sta") != 0 || wifi.blocked[m[1]] || wifi.native[m[1]] ||
		    !fs.access("/sys/class/net/br-lan/brif/" + m[1]) ||
		    trim(fs.readfile("/sys/class/net/" + m[1] + "/phy80211/index") ?? "") !== phy ||
		    trim(fs.readfile(path) ?? "") != "3") continue;
		wds_flood_restore(m[1], true, true);
	}
}

// The CAP log showed its own bridge MAC entering on wr-wds hundreds of times a
// second. A Linux bridge learns that source and forwards the loop before any
// STA-side flood or learning tweak can help; ARP/DHCP from real clients share
// that port. Drop only ingress frames whose source is this bridge's own MAC,
// at bridge prerouting (before br_fdb_update). Each bridge installs its own
// address: a SAP must still accept frames sourced by the CAP's MAC.
function wds_loop_guard(enable) {
	let now = wds_now();
	if (!enable) {
		if (!wd_loop.active && wd_loop.mac == "" && wd_loop.checked > 0 && wd_loop.error == "") return;
		cmd_output(sprintf("nft delete table bridge %s 2>/dev/null", WDS_LOOP_TABLE));
		wd_loop = { mac: "", active: false, checked: now, error: "" };
		return;
	}
	let mac = lc(trim(fs.readfile("/sys/class/net/br-lan/address") ?? ""));
	if (!match(mac, /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/)) {
		wd_loop.active = false;
		wd_loop.error = "loop_mac";
		return;
	}
	if (wd_loop.active && wd_loop.mac == mac && now - wd_loop.checked < WDS_LOOP_CHECK) return;
	if (!wd_loop.active && wd_loop.error == "loop_guard" && now - wd_loop.checked < WDS_LOOP_CHECK) return;
	let rule = "ether saddr " + mac + " drop";
	let listed = cmd_output(sprintf("nft list chain bridge %s prerouting 2>/dev/null", WDS_LOOP_TABLE));
	if (wd_loop.mac == mac && index(lc(listed), rule) >= 0) {
		wd_loop.active = true;
		wd_loop.checked = now;
		wd_loop.error = "";
		return;
	}
	let was = wd_loop.active && wd_loop.mac == mac;
	let old_error = wd_loop.error;
	cmd_output(sprintf("nft delete table bridge %s 2>/dev/null", WDS_LOOP_TABLE));
	cmd_output(sprintf("nft add table bridge %s 2>/dev/null", WDS_LOOP_TABLE));
	cmd_output(sprintf("nft add chain bridge %s prerouting '{ type filter hook prerouting priority -300; policy accept; }' 2>/dev/null", WDS_LOOP_TABLE));
	cmd_output(sprintf("nft add rule bridge %s prerouting %s 2>/dev/null", WDS_LOOP_TABLE, rule));
	listed = cmd_output(sprintf("nft list chain bridge %s prerouting 2>/dev/null", WDS_LOOP_TABLE));
	let ok = index(lc(listed), rule) >= 0;
	wd_loop = { mac: ok ? mac : "", active: ok, checked: now, error: ok ? "" : "loop_guard" };
	if (ok && (!was || old_error != ""))
		log("WDS: bridge loop guard drops own-MAC ingress (" + mac + ")");
	else if (!ok && old_error != "loop_guard")
		log("WDS: nft bridge loop guard unavailable");
}

// 先关实际下联，不能在 UCI 提交或 netifd 重载失败时留下未授权的转发口。
function wds_down_close(c) {
	if (!wds_owned(c) || c.get("wireless", WDS_ID, "wr_parent") != "wired" ||
	    c.get("wireless", WDS_ID, "mode") != "ap" || c.get("wireless", WDS_ID, "ifname") != "wr-wds") return;
	let i = wds_iface();
	if ((i.unknown || (i.name == "wr-wds" && (i.mode == "ap" || i.mode == "ap-wds"))) &&
	    fs.access("/sys/class/net/wr-wds"))
		cmd_output("ip link set dev wr-wds down 2>/dev/null");
}

function wds_relay_close(c) {
	if (!wds_relay_owned(c)) return;
	let i = wds_iface(WDS_RELAY);
	if ((i.unknown || (i.name == "wr-relay" && (i.mode == "ap" || i.mode == "ap-wds"))) &&
	    fs.access("/sys/class/net/wr-relay")) {
		cmd_output("ip link set dev wr-relay down 2>/dev/null");
		return true;
	}
}

function wds_stop(reason) {
	let c = wds_cursor(), b = wds_bridge(c);
	wds_down_close(c);
	let relay = wds_relay_owned(c);
	if (relay) wds_relay_close(c);
	wd_up = null;
	wd_relay_reload = null;
	wd_auto = null;
	wd_lease = null;
	wd_path.proof = null;
	// 本地超时会删除配置；恢复有线后不能再确认已删除的策略版本。
	if (reason == "timeout") wd_seen = "";
	wd_wire = { since: null, retry: 0, blocked: false, verified: false, retry_at: {}, since_at: {} };
	wd_port_errors = {};
	wds_loop_guard(false);
	wds_reset_path();
	wd.ack = false;
	wd.generation++;
	if (wds_owned(c) || relay) {
		if ((relay && !c.delete("wireless", WDS_RELAY)) ||
		    (wds_owned(c) && (!wds_restore_channel(c) || !c.delete("wireless", WDS_ID))) || !c.commit("wireless")) {
			wds_phase("stopping", "commit");
			return false;
		}
		wds_reload(false);
	}
	wds_phase(b?.wr_wds_ports ? "stopping" : "off", reason);
	return true;
}

// 仅接管显式列出物理端口、不使用 VLAN 的普通 DSA 桥。
function wds_ports_ok(c, b) {
	if (!b || c.get("network", "lan", "device") != "br-lan" ||
	    c.get("network", "lan", "proto") != "dhcp" || b.vlan_filtering == "1" ||
	    type(b.ports) != "array" || !length(b.ports)) return false;
	let vlan = false;
	c.foreach("network", "bridge-vlan", function(v) { if (v.device == "br-lan") vlan = true; });
	if (vlan || b.wr_wds_mac || b.wr_wds_empty || b.wr_wds_uplink) return false;
	for (let p in b.ports)
		if (!match(p, /^[a-zA-Z0-9_-]+$/) || !fs.access("/sys/class/net/br-lan/brif/" + p)) return false;
	return true;
}

function wds_downlinks(ports, uplink) {
	let keep = [];
	if (uplink && index(ports, uplink) >= 0)
		for (let p in ports) if (p != uplink) push(keep, p);
	return keep;
}

// r38 snapshots have no uplink field: never guess which port is safe.
function wds_snapshot_ok(b) {
	if (type(b.wr_wds_ports) != "array" || !length(b.wr_wds_ports)) return false;
	if (b.wr_wds_uplink && index(b.wr_wds_ports, b.wr_wds_uplink) < 0) return false;
	for (let p in b.wr_wds_ports) if (!match(p, /^[a-zA-Z0-9_-]+$/)) return false;
	let actual = b.ports ?? [];
	if (type(actual) != "array") return false;
	// r41 keeps every port in the bridge; older snapshots removed the uplink.
	// Both shapes are self-consistent, anything else is not.
	if (length(actual) == length(b.wr_wds_ports)) {
		let whole = true;
		for (let p in b.wr_wds_ports) if (index(actual, p) < 0) whole = false;
		if (whole) return true;
	}
	let keep = wds_downlinks(b.wr_wds_ports, b.wr_wds_uplink);
	if (length(actual) != length(keep)) return false;
	for (let p in keep) if (index(actual, p) < 0) return false;
	return true;
}

function wds_sta_gone() {
	let i = wds_iface();
	return !i.unknown && !i.name && !fs.access("/sys/class/net/br-lan/brif/wr-wds") &&
	       !fs.access("/sys/class/net/wr-wds");
}

function wds_restore(c, b, elapsed, returning) {
	if (!returning && wds_owned(c)) { wds_stop(); return; }
	if (!b?.wr_wds_ports) { wds_phase("off"); return; }
	if (!wds_sta_gone()) {
		if (elapsed >= 15) { wds_reload(false); wd.since = wds_now(); }
		return;
	}
	if (!wds_snapshot_ok(b)) { wd.error = "bridge_changed"; return; }
	let sid = b[".name"];
	// A cursor may expose live section objects. Keep the name across deletion.
	let uplink = b.wr_wds_uplink, marker = c.get("wireless", WDS_ID, "wr_return_port");
	// Deleting wr_wds_ports may clear the live section object behind b.
	let ports = [];
	for (let p in b.wr_wds_ports) push(ports, p);
	if (uplink && !c.delete("network", sid, "wr_wds_uplink")) { wd.error = "commit"; return; }
	if (b.wr_wds_mac) {
		if (b.macaddr == b.wr_wds_mac && !c.delete("network", sid, "macaddr")) { wd.error = "commit"; return; }
		if (!c.delete("network", sid, "wr_wds_mac")) { wd.error = "commit"; return; }
	}
	if (b.wr_wds_empty) {
		if (b.bridge_empty == "1") {
			let ok = b.wr_wds_empty == "absent" ? c.delete("network", sid, "bridge_empty") : c.set("network", sid, "bridge_empty", b.wr_wds_empty);
			if (!ok) { wd.error = "commit"; return; }
		}
		if (!c.delete("network", sid, "wr_wds_empty")) { wd.error = "commit"; return; }
	}
	if (!c.set("network", b[".name"], "ports", ports) ||
	    !c.delete("network", b[".name"], "wr_wds_ports") || !c.commit("network")) {
		wd.error = "commit"; return;
	}
	if (returning) {
		wd_wire.verified = false;
		wd_path.port = (marker && index(ports, marker) >= 0) ? marker : uplink;
		wd.generation++;
		wds_phase("verifying");
		wds_flood_restore(wd_path.port);
	} else wds_phase("off");
	wds_reload(true);
}

// Sample only the configured bridge ports. Unknown is not a down event.
function wds_carrier(port) {
	let path = "/sys/class/net/" + port + "/";
	let value = trim(fs.readfile(path + "carrier") ?? "");
	if (value == "1" || value == "0") return value;
	let op = trim(fs.readfile(path + "operstate") ?? "");
	return op == "down" ? "0" : (op == "up" ? "1" : "?");
}

// Sample only real wired ports that remain members of br-lan. A down port
// may stop forwarding before carrier sampling; live candidates still require
// both forwarding state and carrier.
function wds_physical_port(p, live) {
	if (!p || p == "wr-wds" || !match(p, /^[a-zA-Z_][a-zA-Z0-9_-]{0,14}$/)) return false;
	let path = "/sys/class/net/" + p, bridge_port = "/sys/class/net/br-lan/brif/" + p;
	if (!fs.access(bridge_port) ||
	    (!fs.access(path + "/device") && !fs.access(path + "/dsa")) ||
	    fs.access(path + "/phy80211") || fs.access(path + "/wireless") || fs.access(path + "/bridge")) return false;
	if (live && trim(fs.readfile(bridge_port + "/state") ?? "") != "3") return false;
	return !live || wds_carrier(p) == "1";
}
function wds_front_port(b, p, live) {
	if (live == null) live = true;
	if (!wds_physical_port(p, live) || type(b?.wr_wds_ports) != "array" ||
	    index(b.wr_wds_ports, p) < 0) return false;
	// r38-r40 的隔离快照可能暂时没有 b.ports；实时 sysfs 仍是最终门控。
	if (type(b.ports) == "array" && index(b.ports, p) < 0) return false;
	return true;
}

// Only the live owner is kept here, detached synchronously by sap_disconnect().
// Cached evidence holds just a serial, never a channel, socket or pending RPCs.
let wd_session_owner = null, wd_session_id = 0;
function wds_session() {
	let link = state.link;
	if (!link?.authed || (link.cap_mac && state.cfg.cap_mac && macnorm(link.cap_mac) != macnorm(state.cfg.cap_mac))) {
		wd_session_owner = null;
		return null;
	}
	if (wd_session_owner != link) {
		wd_session_owner = link;
		wd_session_id++;
	}
	return wd_session_id;
}

// An interface name can outlive its device across a netifd reload.
function wds_ifindex(port) {
	if (!port || !match(port, /^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,14}$/)) return "";
	let idx = trim(fs.readfile(`/sys/class/net/${port}/ifindex`) ?? "");
	return match(idx, /^[1-9][0-9]*$/) ? idx : "";
}

function wds_proof_current(proof, now) {
	return !!proof?.session && proof.session === wds_session() && proof.generation == wd.generation &&
	       now >= proof.at && now - proof.at <= WDS_WIRED_TTL &&
	       (!proof.port || (!!proof.ifindex && proof.ifindex === wds_ifindex(proof.port)));
}

// A wired CAP frame may be followed by a wireless one before the next FDB
// snapshot. Count only ingress from the paired bridge MAC. Keep this chain
// independent: missing counters must not disable either reflection guard.
function wds_cap_watch(cap, sta, ports, now) {
	let chain = "bridge " + WDS_LOOP_TABLE + " cap_rx", probe = wd_loop.probe;
	let session = wds_session();
	if (!session || !sta || !length(keys(ports))) {
		if (probe) cmd_output("nft flush chain " + chain + " 2>/dev/null");
		wd_loop.probe = null;
		return;
	}
	let sig = sta + ":" + cap + ":" + wd.generation + ":" + sprintf("%J", ports);
	if (probe?.sig == sig && probe.session == session &&
	    (probe.ok || (now >= probe.at && now - probe.at < WDS_LOOP_CHECK))) return;
	if (probe) {
		for (let p in keys(probe.ports))
			if (probe.ports[p] !== ports[p]) delete wd_wire.since_at[p];
	}
	let batch = [
		"add chain " + chain + " { type filter hook prerouting priority -298; policy accept; }",
		"flush chain " + chain,
	];
	for (let p in keys(ports))
		push(batch, 'add rule ' + chain + ' iifname "' + p + '" ether saddr ' + maccolon(cap) + ' counter');
	let ok = trim(cmd_output("nft '" + join("; ", batch) + "' 2>/dev/null && echo ok")) == "ok";
	if (!ok && probe) cmd_output("nft flush chain " + chain + " 2>/dev/null");
	wd_loop.probe = { sig, cap, sta, ports, session, generation: wd.generation, ok, at: now, counts: {}, seen: {} };
}

function wds_cap_current(q) {
	return wd_loop.active && q?.ok && !!q.session && q.session === wds_session() && q.generation == wd.generation &&
	       q.cap == macnorm(state.link.cap_mac || state.cfg.cap_mac) &&
	       (!state.cfg.cap_mac || q.cap == macnorm(state.cfg.cap_mac)) &&
	       q.sta === trim(fs.readfile("/sys/class/net/wr-wds/ifindex") ?? "");
}

function wds_cap_sample(b, now) {
	let q = wd_loop.probe;
	if (!wds_cap_current(q) || now === q.at) return;
	let data = cmd_output("nft list chain bridge " + WDS_LOOP_TABLE + " cap_rx 2>/dev/null && echo ok");
	let counts = {}, ok = false;
	for (let line in split(data, "\n")) {
		if (line == "ok") { ok = true; break; }
		if (index(line, "iifname") < 0 && index(line, "counter") < 0) continue;
		let m = match(trim(line), /^(meta )?iifname "([a-zA-Z0-9_-]+)" ether saddr ([0-9a-fA-F:]{17}) counter packets ([0-9]+) bytes [0-9]+$/);
		if (!m || !q.ports[m[2]] || counts[m[2]] != null || macnorm(m[3]) != q.cap) break;
		counts[m[2]] = int(m[4]);
		if (counts[m[2]] < (q.counts[m[2]] ?? 0)) break;
	}
	if (!ok || length(keys(counts)) != length(keys(q.ports))) {
		q.ok = false; q.seen = {}; q.at = now; return;
	}
	let timely = q.at != null && now > q.at && now - q.at <= WDS_FDB_FRESH;
	let seen = {};
	for (let p in keys(counts)) {
		// Drain down and non-forwarding ports too so their counts cannot replay on link-up.
		if (!timely || !wds_front_port(b, p) ||
		    q.ports[p] !== trim(fs.readfile(`/sys/class/net/${p}/ifindex`) ?? "")) continue;
		if (counts[p] > (q.counts[p] ?? 0)) seen[p] = now;
		else if (q.seen[p] != null && now - q.seen[p] <= WDS_FDB_FRESH) seen[p] = q.seen[p];
	}
	q.at = now;
	q.counts = counts;
	q.seen = seen;
}

function wds_cap_recent(port, now) {
	let q = wd_loop.probe, at = q?.seen?.[port];
	return at != null && now >= at && now - at <= WDS_FDB_FRESH && wds_cap_current(q) &&
	       q.ports[port] === trim(fs.readfile("/sys/class/net/" + port + "/ifindex") ?? "");
}

// 旧版为防止反射帧覆盖电脑的 FDB 项，关闭了整个 STA 的学习。改用短时
// 集合，仅在当前 STA 入方向过滤刚在本地有线口出现过的源 MAC。排除主 AP，
// 让网桥继续学习它的真实位置，既能走无线也能检测到有线上联恢复。
function wds_sta_guard(b) {
	if (!wd_loop.active) { wds_cap_watch("", "", {}, 0); return; }
	let cap = macnorm(state.link?.cap_mac || state.cfg.cap_mac || "");
	let sta = trim(fs.readfile("/sys/class/net/wr-wds/ifindex") ?? "");
	let ports = [], watch = {};
	if (b && state.cfg.role == "sap" && wds_snapshot_ok(b) && match(sta, /^[1-9][0-9]*$/) &&
	    match(cap, /^[0-9a-f][02468ace][0-9a-f]{10}$/) && cap != "000000000000" &&
	    cap != macnorm(wd_loop.mac) && (!state.cfg.cap_mac || cap == macnorm(state.cfg.cap_mac))) {
		for (let p in b.wr_wds_ports) {
			if (!wds_front_port(b, p, false)) continue;
			push(ports, '"' + p + '"');
			let idx = trim(fs.readfile(`/sys/class/net/${p}/ifindex`) ?? "");
			if (match(idx, /^[1-9][0-9]*$/)) watch[p] = idx;
		}
	}
	let chain = "bridge " + WDS_LOOP_TABLE + " sta_rx";
	let setname = "bridge " + WDS_LOOP_TABLE + " wired_src";
	let sig = length(ports) ? sta + ":" + cap + ":" + join(",", ports) : "";
	let now = wds_now();
	// A missing port index would hide competing CAP ingress on that port.
	wds_cap_watch(cap, sta, length(keys(watch)) == length(ports) ? watch : {}, now);
	if ((wd_loop.reflect_sig ?? "") == sig) {
		if (!sig || now - wd_loop.reflect_at < WDS_LOOP_CHECK) return;
		// 定期自检时不清空正在使用的短时集合。
		if (wd_loop.reflect) {
			let rules = cmd_output("nft list chain " + chain + " 2>/dev/null");
			if (index(rules, "update @wired_src") >= 0 && index(rules, "ether saddr @wired_src drop") >= 0) {
				wd_loop.reflect_at = now;
				return;
			}
		}
	}
	wd_loop.reflect_at = now;
	if (!sig) {
		if (wd_loop.reflect) cmd_output("nft flush chain " + chain + " 2>/dev/null");
		wd_loop.reflect_sig = "";
		wd_loop.reflect = false;
		return;
	}
	// iif 绑定当前接口索引，不按名字匹配日后复用 wr-wds 的其他接口。
	// 端口名已由 wds_physical_port 严格校验，MAC 由已校验的 12 位十六进制串生成。
	let batch = [
		"add set " + setname + " { type ether_addr; flags dynamic,timeout; timeout 2s; size 256; }",
		"add chain " + chain + " { type filter hook prerouting priority -299; policy accept; }",
		"flush chain " + chain,
		"flush set " + setname,
		"add rule " + chain + " iifname { " + join(", ", ports) + " } ether saddr != " + maccolon(cap) +
			" update @wired_src { ether saddr timeout 2s }",
		"add rule " + chain + " iif " + sta + " ether saddr @wired_src drop",
	];
	// 更新和换口一次提交。失败时只撤掉旧 STA 规则，不破坏本机 MAC 防环，
	// 也不退回关闭整口学习的旧逻辑。
	let ok = trim(cmd_output("nft '" + join("; ", batch) + "' 2>/dev/null && echo ok")) == "ok";
	if (!ok && wd_loop.reflect) cmd_output("nft flush chain " + chain + " 2>/dev/null");
	if (ok != wd_loop.reflect || wd_loop.reflect == null)
		log(ok ? "WDS: STA wired-source reflection guard active" : "WDS: STA reflection guard unavailable; keeping MAC learning enabled");
	wd_loop.reflect_sig = sig;
	wd_loop.reflect = ok;
}

// Learn from an acknowledged CAP report while the Ethernet path is live.
// A bridge may forget its FDB entry immediately on carrier loss.
// Every port stays in the bridge now, so carrier alone no longer separates the
// uplink from a plugged-in laptop. The CAP's own bridge FDB entry is what says
// which front port became the uplink again; it lands here as a note because the
// lookup runs further down the file, where parse_fdb is already visible.
// 只保留最后一次有效的有线归属。同秒换口也以观察顺序为准，
// 暂时漂回无线或缺少样本则不覆盖，交由短期时效和实时端口状态判定。
function wds_fdb_note(port) {
	wd_fdb.seen = {};
	wd_fdb.seen[port] = wds_now();
}

function wds_fdb_fresh(port, now) {
	let seen = wd_fdb.seen[port];
	return seen != null && now >= seen && now - seen <= WDS_FDB_FRESH;
}

// Never advertise upstream MACs back towards the CAP. For a newly forwarding
// cable wait one observation window, without treating carrier as a CAP path.
function wds_uplink_pending(port, now, settling) {
	if (wd.phase != "online" && wd.phase != "connecting" && wd.phase != "reconnecting") return false;
	let since = wd_wire.since_at[port];
	return wds_fdb_fresh(port, now) || wds_cap_recent(port, now) ||
	       (settling && (since == null || now < since || now - since < WDS_FDB_FRESH));
}

// 回执到达时与最终提交前都要核对持久化标记、当前端口列表和实时桥状态。
function wds_return_live(c, b, port) {
	return !!port && port == wd_path.port && wds_owned(c) &&
	       c.get("wireless", WDS_ID, "disabled") == "1" &&
	       wds_sta_gone() &&
	       c.get("wireless", WDS_ID, "wr_return_port") == port &&
	       type(b?.ports) == "array" && !b.wr_wds_ports && index(b.ports, port) >= 0 &&
	       wds_physical_port(port, true);
}

function wds_confirm_path(port, ifindex) {
	let session = wds_session();
	if (!session) return;
	let proof = { session, at: wds_now(), generation: wd.generation, port, ifindex };
	wd_up = port == "wr-wds" && wd.ack && proof.ifindex ? proof : null;
	if (wd.phase == "verifying") {
		let c = wds_cursor();
		wd_wire.verified = null;
		if (proof.ifindex && wds_return_live(c, wds_bridge(c), port)) wd_wire.verified = proof;
		return;
	}
	if (port && !wds_physical_port(port, true)) port = "";
	if (port) wds_fdb_note(port);
	if (wd.phase != "waiting" && wd.phase != "unplugged" && wd.phase != "wired_wait" && wd.phase != "wired_ap") return;
	wd_path.proof = null;
	let b = wds_bridge(wds_cursor());
	if (type(b?.ports) != "array") return;
	wd_path.lost = {};
	if (port && index(b.ports, port) >= 0) {
		if (!b.wr_wds_ports && proof.ifindex) wd_path.proof = proof;
		if (wd_path.port != port) log("WDS: CAP uplink learned on " + port);
		wd_path.port = port;
		wd_path.carriers[port] = "1";
		wds_sample(port, "1", wds_now());
	} else if (wd_path.port && wds_carrier(wd_path.port) == "0") {
		// The CAP answered via another path; an old mapping is no longer valid.
		delete wd_fdb.seen[wd_path.port];
		wd_path.port = "";
	}
}

function wds_unplugged(ports) {
	let all_down = true, now = wds_now(), expired = false;
	for (let p in ports) {
		let v = wds_carrier(p);
		if (p == wd_path.port) wds_sample(p, v, now);
		if (v != "0") all_down = false;
		if (v == "0" && wd_path.carriers[p] == "1") {
			wd_path.lost[p] = now;
			delete wd_fdb.seen[p];
			log("WDS: carrier down on " + p + ", CAP port=" + (wd_path.port || "unknown"));
		}
		if (v != "0") delete wd_path.lost[p];
		if (wd_path.lost[p] != null && now - wd_path.lost[p] >= 25) expired = true;
		wd_path.carriers[p] = v;
	}
	if (all_down) return true;
	if (wd_path.port && index(ports, wd_path.port) >= 0)
		return wd_path.carriers[wd_path.port] == "0";
	// Without a usable FDB require a physical down edge and two missed
	// report intervals. Each valid CAP reply cancels the fallback.
	return expired;
}

// Every port stays in the bridge, so nothing is "detached" any more and a cable
// back is no longer visible as carrier alone. The port the CAP answers on is
// the uplink, and any front port may be that one. Returns the port whose CAP
// path stayed up long enough, else "".
function wds_return_ready(b) {
	if (type(b?.wr_wds_ports) != "array") return "";
	let now = wds_now(), live = {}, candidate = "", primary = b.wr_wds_uplink;
	wds_cap_sample(b, now);
	let heard = [];
	for (let p in b.wr_wds_ports) {
		if (!wds_front_port(b, p, false)) continue;
		// 拔线时桥口可能已停止转发，先采样原上联的真实下降沿。
		let carrier = wds_carrier(p);
		if (p == primary) {
			wds_sample(p, carrier, now);
			if (carrier == "0" && wd_wire.blocked && now >= wd_wire.retry) {
				wd_wire.blocked = false;
				wd.error = "";
			}
		}
		if (!wds_front_port(b, p)) {
			if (wd_loop.probe) delete wd_loop.probe.seen[p];
			continue;
		}
		live[p] = wd_wire.since_at[p] ?? now;
		if (wds_fdb_fresh(p, now)) candidate = p;
		if (wds_cap_recent(p, now)) push(heard, p);
	}
	// Only a unique recent counter can supplement a missing wired FDB entry.
	// This starts verification; it never sets wd_wire.verified or renews a lease.
	if (!candidate && length(heard) == 1) candidate = heard[0];
	// 重新建立稳定时间表，脱桥、断线或失效的条目不能留到下次插线。
	wd_wire.since_at = live;
	wd_wire.since = candidate ? live[candidate] : null;
	if (!candidate) { wd_fdb.seen = {}; return ""; }
	if (wd_wire.blocked) return "";
	let delay = candidate == primary ? wd_flap.up : WDS_PROBE_DELAY;
	return now - wd_wire.since >= delay ? candidate : "";
}

function wds_wired_ready() {
	let v = wd_path.proof;
	if (!v || v.port != wd_path.port || !wd_loop.active || !wds_proof_current(v, wds_now())) return false;
	return (wd.phase == "waiting" || wd.phase == "wired_wait" || wd.phase == "wired_ap") &&
	       wds_physical_port(v.port, true);
}

function wds_valid_bssid(addr) {
	return type(addr) == "string" && !!match(addr, /^[0-9a-f][02468ace](:[0-9a-f]{2}){5}$/) && addr != "00:00:00:00:00:00";
}

function wds_authorized(now) {
	return wds_proof_current(wd_lease, now) && wd_lease.rev == wd_seen;
}

// The current CAP-authorized option must still describe the STA we are using.
// The option list is renewed by same-revision replies, so a withdrawn provider
// disappears here without waiting for a new revision or a radio reload.
function wds_auto_option(c) {
	if (!wd_auto || wd_auto.rev != wd_seen || wd_auto.session != wds_session() || wd_auto.cap != state.cfg.cap_mac)
		return null;
	let id = c.get("wireless", WDS_ID, "wr_selected");
	let bssid = c.get("wireless", WDS_ID, "bssid");
	let ssid = c.get("wireless", WDS_ID, "ssid");
	for (let item in wd_auto.options ?? [])
		if (item?.id == id && item.bssid == bssid && item.ssid == ssid) return item;
	return null;
}

// Wireless providers may be explicit relays or automatic nodes. Both may only
// forward after CAP issued a rooted, current lease; an automatic provider must
// also still be in the renewed option list and be using its configured branch.
function wds_relay_ready(c, now) {
	if (wd.phase != "online" || !wd.ack || !wd_loop.active || !wd_loop.reflect ||
	    !wds_authorized(now) || !wds_proof_current(wd_up, now) ||
	    !wds_relay_owned(c) || !wds_snapshot_ok(wds_bridge(c)) ||
	    !wds_bridge_runtime(c, "sta") || trim(fs.readfile("/sys/class/net/br-lan/brif/wr-wds/state") ?? "") != "3") return false;
	let parent = c.get("wireless", WDS_ID, "wr_parent");
	if (parent == "relay") { /* explicit wired-to-wireless relay */ }
	else if (parent == "auto") {
		if (!wd_auto?.provider || !wds_auto_option(c) ||
		    c.get("wireless", WDS_RELAY, "ssid") != wd_auto.down_ssid) return false;
	} else return false;
	let root = c.get("wireless", WDS_ID, "bssid");
	return wds_valid_bssid(root) && wds_link(wds_iface())?.bssid == root;
}

function wds_relay_tick(c, on) {
	if (!wds_relay_owned(c)) return;
	let enabled = c.get("wireless", WDS_RELAY, "disabled") != "1";
	// 启用同射频 AP 可能短暂移除 STA。下联仍须立即关闭，但在首次
	// 建立前不要因本次重载再重载一遍射频。绝不延长 CAP 授权。
	if (!on) {
		let closed = (enabled || fs.access("/sys/class/net/br-lan/brif/wr-relay")) && wds_relay_close(c);
		let now = wds_now();
		if (enabled && wd_relay_reload && now < wd_relay_reload.until && state.link?.authed &&
		    wds_authorized(now) && wd_loop.active && (wd.phase == "online" || wd.phase == "reconnecting")) {
			if (closed) wd_relay_reload.held = true;
			return;
		}
		wd_relay_reload = null;
	}
	if (on != enabled) {
		if (!c.set("wireless", WDS_RELAY, "disabled", on ? "0" : "1") || !c.commit("wireless")) {
			wd.error = "commit"; return;
		}
		if (on) wd_relay_reload = { until: wds_now() + 20, held: false };
		wds_reload(false);
	} else if (on && wd.error == "commit") wds_reload(false);
	if (on) {
		if (wd.error == "commit") wd.error = "";
		if (wd_relay_reload?.held) {
			let i = wds_iface(WDS_RELAY);
			if (i.name != "wr-relay" || !i.up || (i.mode != "ap" && i.mode != "ap-wds") ||
			    i.radio != c.get("wireless", WDS_ID, "device")) return;
			cmd_output("ip link set dev wr-relay up 2>/dev/null");
			wd_relay_reload.held = false;
		}
		if (wd_relay_reload && fs.access("/sys/class/net/br-lan/brif/wr-relay") &&
		    trim(fs.readfile("/sys/class/net/br-lan/brif/wr-relay/state") ?? "") == "3") wd_relay_reload = null;
		wds_bridge_ports(c, "ap", true);
	}
}

// 只回报实际处于转发状态的专用接口地址，不猜无线芯片的 BSSID。
function wds_bss_address(c, relay) {
	let wifi = wds_bridge_runtime(c, "ap", relay), name = relay ? "wr-relay" : "wr-wds";
	if (!wifi || wifi.native[name].ssid != c.get("wireless", relay ? WDS_RELAY : WDS_ID, "ssid") ||
	    trim(fs.readfile("/sys/class/net/br-lan/brif/" + name + "/state") ?? "") != "3") return "";
	let addr = lc(trim(fs.readfile("/sys/class/net/" + name + "/address") ?? ""));
	return wds_valid_bssid(addr) ? addr : "";
}

function wds_down_bssid() {
	if (wd.phase == "online") {
		let c = wds_cursor();
		return wds_relay_ready(c, wds_now()) ? wds_bss_address(c, true) : "";
	}
	if (wd.phase != "wired_ap" || !wds_wired_ready() || !wds_authorized(wds_now())) return "";
	return wds_bss_address(wds_cursor(), false);
}

function wds_down_tick(c, b, now) {
	// 不走普通 SAP 的拔线启用 STA 路径。授权和物理端口证据不能跨控制连接复用。
	let wired = wds_wired_ready() && !b?.wr_wds_ports && wds_ports_ok(c, b) && index(b.ports, wd_path.proof.port) >= 0;
	if (!wired) wd_path.proof = null;
	let on = wired && wds_authorized(now);
	if (c.get("wireless", WDS_ID, "mode") != "ap" || c.get("wireless", WDS_ID, "wr_parent") != "wired") {
		wds_stop("conflict");
		return;
	}
	let enabled = c.get("wireless", WDS_ID, "disabled") != "1";
	// netifd 可能还在重载，配置已禁用不代表实际下联已经离桥。
	if (!on && (enabled || fs.access("/sys/class/net/br-lan/brif/wr-wds"))) wds_down_close(c);
	if (enabled != on) {
		if (!c.set("wireless", WDS_ID, "disabled", on ? "0" : "1") || !c.commit("wireless")) {
			wds_phase("wired_wait", "commit");
			return;
		}
		wds_reload(false);
	} else if (on && wd.phase == "wired_wait" && wd.error == "commit") {
		// 上次禁用提交失败，内核端口已关；重新授权后须显式重载。
		wds_reload(false);
	}
	if (on) wd.error = "";
	wds_phase(on ? "wired_ap" : "wired_wait");
	if (on) wds_bridge_ports(c, "ap");
}

// Detach before any deferred channel cleanup. Keep only the short-lived auto
// choices; never keep a forwarding lease or provider authority across links.
function wds_link_lost() {
	wd_session_owner = null;
	wd_lease = null;
	wd_up = null;
	wd_path.proof = null;
	wd_wire.verified = null;
	wd_relay_reload = null;
	wd.ack = false;
	if (wd.phase == "wired_ap" || wd.phase == "online" || wd.phase == "reconnecting") {
		let c = wds_cursor();
		if (wd.phase == "wired_ap" && wds_owned(c) && c.get("wireless", WDS_ID, "wr_parent") == "wired" &&
		    c.get("wireless", WDS_ID, "mode") == "ap" && c.get("wireless", WDS_ID, "ifname") == "wr-wds")
			wds_down_tick(c, wds_bridge(c), wds_now());
		else if (wds_relay_owned(c)) wds_relay_tick(c, false);
	}
	if (wd_loop.probe) wds_cap_watch("", "", {}, 0);
}

// The report channel is not TLS. Only the derivation seed travels on it.
function wds_psk(ssid, salt) {
	return substr(sha256("wds:psk:v1:" + state.cfg.token + ":" + ssid + (salt ? ":" + salt : "")), 0, 32);
}

// 只在确认拔线后触发一次扫描，不阻塞 uloop，也不因在线信号波动重载 STA。
function wds_auto_scan(c) {
	if (!wd_auto || wd_auto.rev != wd_seen || c.get("wireless", WDS_ID, "wr_parent") != "auto") return;
	wd_auto.scan = "";
	let wifi = wifi_runtime(c, true);
	for (let dev, i in wifi.native) {
		if (!i.up || i.pending || i.backhaul || i.mode != "ap" || i.radio != c.get("wireless", WDS_ID, "device") ||
		    !match(dev, /^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$/)) continue;
		wd_auto.scan = dev;
		cmd_output("iw dev " + dev + " scan trigger 2>/dev/null");
		break;
	}
}

function wds_auto_signals(dev) {
	let scores = {}, addr = null, fresh = false, signal = null;
	if (!dev) return scores;
	let data = cmd_output("iw dev " + dev + " scan dump 2>/dev/null");
	for (let line in split(data, "\n")) {
		let m = match(line, /^BSS ([0-9a-fA-F:]{17})[ (]/);
		if (m) { addr = lc(m[1]); fresh = false; signal = null; continue; }
		if (!addr) continue;
		m = match(trim(line), /^last seen: ([0-9]+) ms ago/);
		if (m) fresh = int(m[1]) <= 15000;
		m = match(trim(line), /^signal: (-[0-9]+)(\.[0-9]+)? dBm/);
		if (m) signal = int(m[1]);
		if (fresh && signal != null && signal >= -110 && signal < 0) scores[addr] = signal;
	}
	return scores;
}

function wds_auto_select(c, first, withdrawn) {
	let a = wd_auto, now = wds_now();
	if (!a || a.rev != wd_seen || now < a.at || now - a.at >= 180 ||
	    c.get("wireless", WDS_ID, "wr_parent") != "auto" || !wds_owned(c)) return true;
	let current = c.get("wireless", WDS_ID, "bssid");
	if (first || withdrawn) a.tried = {};
	else {
		if (now - a.last < 25) return true;
		a.tried[current] = true;
	}
	a.last = now;
	let scores = wds_auto_signals(first ? a.scan : "wr-wds"), best = null, score = -1000;
	for (let item in a.options) {
		if (a.tried[item.bssid]) continue;
		let value = (scores[item.bssid] ?? -200) - (item.relay ? 8 : 0);
		if (value > score) { best = item; score = value; }
	}
	if (!best) { a.tried = {}; best = a.options[0]; }
	if (best.bssid == current && c.get("wireless", WDS_ID, "ssid") == best.ssid &&
	    c.get("wireless", WDS_ID, "wr_selected") == best.id) return true;
	let change = { ssid: best.ssid, bssid: best.bssid, key: wds_psk(best.ssid, a.salt), wr_selected: best.id };
	for (let k, v in change) if (!c.set("wireless", WDS_ID, k, v)) return false;
	if (!first) {
		if (!c.commit("wireless")) return false;
		if (wd.error == "commit") wd.error = "";
		wd.ack = false;
		wd_up = null;
		wd.generation++;
		wds_reload(false);
	}
	log("WDS: auto parent " + best.id + " via " + best.bssid);
	return true;
}

function wds_tick() {
	// Keep the short-lived list during cable loss, but not across a new
	// authenticated control session or a change of controller.
	if (wd_auto && (wds_now() < wd_auto.at || wds_now() - wd_auto.at >= 180 ||
	    (state.link?.authed && wd_auto.session != wds_session()) || wd_auto.cap != state.cfg.cap_mac)) wd_auto = null;
	if (wd.phase == "off") { wds_loop_guard(false); return; }
	if (wd.phase == "ap") {
		let cap = wds_cursor();
		let active = state.cfg.role == "cap" && wds_owned(cap) && cap.get("wireless", WDS_ID, "mode") == "ap";
		if (active) { wds_loop_guard(true); wds_bridge_ports(cap, "ap"); wds_pin_auto(cap); }
		else wds_loop_guard(false);
		return;
	}
	let c = wds_cursor(), b = wds_bridge(c), elapsed = wds_now() - wd.since;
	// Keep the AP up for several report intervals so wireless members can
	// receive the stop request before the control path disappears.
	if (wd.phase == "draining") {
		if (elapsed >= 35) wds_stop();
		return;
	}
	if (wd.phase == "stopping" || !wds_owned(c)) {
		if (wds_relay_owned(c)) { wds_stop("role"); return; }
		wds_loop_guard(false);
		wds_restore(c, b, elapsed);
		return;
	}
	wds_loop_guard(true);
	if (state.cfg.role != "sap") { wds_stop("role"); return; }
	let disabled = c.get("wireless", WDS_ID, "disabled") == "1";
	// A renewed list explicitly withdrawing our parent overrides both the
	// retry delay and the temporary AP+STA reload hold, even without an ACK.
	let withdrawn = !disabled && c.get("wireless", WDS_ID, "wr_parent") == "auto" &&
	                wd_auto && wd_auto.rev == wd_seen && wd_auto.session == wds_session() && !wds_auto_option(c);
	if (!withdrawn && wds_relay_owned(c) && wd.phase != "online") wds_relay_tick(c, false);
	if (wd.phase == "wired_wait" || wd.phase == "wired_ap") {
		wds_down_tick(c, b, wds_now());
		return;
	}
	if (wd.phase == "returning") {
		let marker = c.get("wireless", WDS_ID, "wr_return_port");
		if (!disabled || !b?.wr_wds_ports || !marker || index(b.wr_wds_ports, marker) < 0) { wds_stop("bridge_changed"); return; }
		wds_restore(c, b, elapsed, true);
		return;
	}
	let fallback = false;
	if (wd.phase == "verifying") {
		if (!disabled || !b || b.wr_wds_ports) { wds_stop("bridge_changed"); return; }
		// A zero an older build left on the uplink must not outlive a restart.
		wds_flood_restore(wd_path.port);
		if (wd_wire.verified && (!wds_proof_current(wd_wire.verified, wds_now()) ||
		    !wds_return_live(c, b, wd_wire.verified.port)))
			wd_wire.verified = null;
		if (wd_wire.verified) {
			if (!c.delete("wireless", WDS_ID, "wr_return_port") || !c.commit("wireless")) {
				wd.error = "commit"; return;
			}
			wd.error = "";
			// Only this post-STA reply can advertise a wired path in the new generation.
			wd_path.proof = wd_wire.verified;
			wd_wire.verified = null;
			wd_wire.since = null;
			wd_path.lost = {};
			wd_path.carriers[wd_path.port] = "1";
			wds_sample(wd_path.port, "1", wds_now());
			log("WDS: wired CAP confirmed on " + wd_path.port + ", STA on standby");
			wds_phase("waiting");
			return;
		}
		if (elapsed < 50) return;
		// The window is over: the wireless peer gets the segment back.
		if (!wds_ports_ok(c, b) || index(b.ports, wd_path.port) < 0) { wd.error = "bridge_changed"; return; }
		wd_wire.blocked = true;
		wd_wire.since = null;
		wd_wire.retry = wds_now() + 15;
		fallback = true;
		log("WDS: no fresh CAP reply on wired path, restoring wireless");
	}
	if (!b?.wr_wds_ports) {
		if (!disabled) { wds_stop("bridge_changed"); return; }
		if (!wds_ports_ok(c, b)) { wds_phase("waiting", "bridge"); return; }
		wd.error = fallback ? "wired_unreachable" : "";
		if (!fallback) {
			if (!wds_unplugged(b.ports)) { wds_phase("waiting"); return; }
			if (wd.phase != "unplugged") { wds_auto_scan(c); wds_phase("unplugged"); return; }
			if (elapsed < wd_flap.down) return;
		}
		let uplink = wd_path.port;
		if (index(b.ports, uplink) < 0 || (!fallback && wds_carrier(uplink) != "0")) uplink = "";
		// r41: no port leaves br-lan. A terminal on the old uplink keeps
		// working, any front port may come back as the uplink, and the failback
		// wait is bounded so a re-plugged cable cannot loop for minutes.
		let sid = b[".name"];
		let ok = c.set("network", sid, "wr_wds_ports", b.ports);
		if (uplink) ok = ok && c.set("network", sid, "wr_wds_uplink", uplink);
		else if (b.wr_wds_uplink) ok = ok && c.delete("network", sid, "wr_wds_uplink");
		if (!ok || !c.commit("network")) { wds_stop("commit"); return; }
		log("WDS: wireless backhaul, bridge keeps " + join(",", b.ports));
		wds_phase("isolating");
		return;
	}
	if (!wds_snapshot_ok(b)) { wds_stop("bridge_changed"); return; }
	if (disabled) {
		if (!fs.access("/sys/class/net/br-lan/bridge")) {
			if (elapsed >= 30) wds_stop("bridge");
			return;
		}
		if ((c.get("wireless", WDS_ID, "wr_return_port") && !c.delete("wireless", WDS_ID, "wr_return_port")) ||
		    !wds_auto_select(c, true) ||
		    !c.set("wireless", WDS_ID, "disabled", "0") || !c.commit("wireless")) {
			wds_stop("commit"); return;
		}
		wd.ack = false;
		wd.generation++;
		wd_wire.since = null;
		wds_phase("connecting");
		wds_reload(false);
		return;
	}
	wds_sta_guard(wds_bridge_ports(c, "sta") ? b : null);
	let port = wds_return_ready(b);
	if (port) {
		if (wds_relay_owned(c)) {
			wd_relay_reload = null;
			wds_relay_close(c);
			if (!c.set("wireless", WDS_RELAY, "disabled", "1")) { wd.error = "commit"; return; }
		}
		// The marker and disabled bit must survive a power failure together.
		// The marker names the port that actually came back, which may be a
		// different front port than the recorded uplink.
		if (wds_cap_recent(port, wds_now()) && !wds_fdb_fresh(port, wds_now()))
			log("WDS: wired CAP ingress on " + port + ", verifying without STA");
		if (!c.set("wireless", WDS_ID, "disabled", "1") ||
		    !c.set("wireless", WDS_ID, "wr_return_port", port) || !c.commit("wireless")) {
			wd.error = "commit"; return;
		}
		wd.ack = false;
		wd.generation++;
		wd_wire.since = null;
		wds_phase("returning");
		wds_sta_guard(null);
		wds_reload(false);
		return;
	}
	if (withdrawn) {
		// Close the live AP first, then persist its disabled bit and the new
		// STA together. On commit failure the old selection triggers a retry.
		wd_relay_reload = null;
		wd.ack = false;
		wd_up = null;
		wds_phase("reconnecting");
		if (wds_relay_owned(c)) {
			wds_relay_close(c);
			if (!c.set("wireless", WDS_RELAY, "disabled", "1")) { wd.error = "commit"; return; }
		}
		if (!wds_auto_select(c, false, true)) wd.error = "commit";
		return;
	}
	let link = wds_link(wds_iface());
	let locked = c.get("wireless", WDS_ID, "bssid");
	if (link && (!locked || link.bssid == locked) && wd.ack && state.link?.authed && time() - state.link.last_pong < 25 &&
	    (c.get("wireless", WDS_ID, "wr_parent") != "auto" || wds_auto_option(c))) {
		wds_phase("online");
		if (wds_relay_owned(c)) wds_relay_tick(c, wds_relay_ready(c, wds_now()));
		return;
	}
	wd.ack = false;
	wd_up = null;
	if (wd.phase == "online") wds_relay_tick(c, false);
	if (wd.phase == "online") {
		if (wd_auto) { wd_auto.tried = {}; wd_auto.last = wds_now(); }
		wd.generation++; wds_phase("reconnecting");
	}
	else if (elapsed >= 180) wds_stop("timeout");
	else if (elapsed >= 25 && !wds_auto_select(c, false)) wd.error = "commit";
}

function wds_init() {
	let c = wds_cursor(), b = wds_bridge(c);
	wd_relay_reload = null;
	wd_auto = null;
	wd_up = null;
	wd_lease = null;
	wd_path.proof = null;
	wd_seen = "";
	// Older builds could leave brport flood flags at 0 if the daemon restarted
	// inside a guard window, and the bridge keeps them across a restart.
	// Do not rewrite ordinary LAN bridge-port policy on daemon restart. The
	// managed WDS base/station ports are repaired by wds_bridge_ports() below;
	// a returned physical port is repaired only during its explicit verify path.
	wds_loop_guard(wds_owned(c));
	if (wds_relay_owned(c)) wds_relay_tick(c, false);
	if (!wds_owned(c)) {
		if (b?.wr_wds_ports) wds_phase("stopping");
		return;
	}
	if (c.get("wireless", WDS_ID, "wr_parent") == "wired") {
		if (state.cfg.role != "sap" || b?.wr_wds_ports) { wds_stop("role"); return; }
		wds_phase("wired_wait");
		wds_down_tick(c, b, wds_now());
		return;
	}
	// The backhaul BSS is an internal link; never advertise its SSID.
	if (state.cfg.role == "cap" && c.get("wireless", WDS_ID, "mode") == "ap" &&
	    c.get("wireless", WDS_ID, "hidden") != "1") {
		c.set("wireless", WDS_ID, "hidden", "1");
		if (c.commit("wireless")) wds_reload(false);
	}
	let mode = c.get("wireless", WDS_ID, "mode");
	if (state.cfg.role == "cap" && mode == "ap") wds_bridge_ports(c, mode);
	if (state.cfg.role == "sap" && mode == "sta" && wds_bridge_ports(c, mode)) wds_sta_guard(b);
	if (state.cfg.role == "cap" && mode == "ap" && !b?.wr_wds_ports)
		wds_phase(c.get("wireless", WDS_ID, "wr_draining") == "1" ? "draining" : "ap");
	else if (state.cfg.role == "sap" && mode == "sta") {
		let disabled = c.get("wireless", WDS_ID, "disabled") == "1";
		let port = c.get("wireless", WDS_ID, "wr_return_port");
		if (disabled && port && match(port, /^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,14}$/) &&
		    (b?.wr_wds_uplink == port || (b?.wr_wds_ports && index(b.wr_wds_ports, port) >= 0) ||
		     (!b?.wr_wds_ports && type(b?.ports) == "array" && index(b.ports, port) >= 0))) {
			wd_path.port = port;
			wds_phase(b.wr_wds_ports ? "returning" : "verifying");
			wds_flood_restore(port);
		} else wds_phase(b?.wr_wds_ports ? (disabled ? "isolating" : "connecting") : "waiting");
	}
	else wds_stop("role");
}

// Distinct domains keep the public SSID independent of the WPA2 key.
function wds_default_ssid() {
	if (!state.cfg.token) return "";
	return "WiFiRoam-BH-" + substr(sha256("wds:ssid:v1:" + state.cfg.token), 0, 8);
}

function wds_policy(c) {
	if (state.cfg.role != "cap") return null;
	if (wd.phase == "draining" || !wds_owned(c)) return { enabled: false, rev: "off" };
	let rev = c.get("wireless", WDS_ID, "wr_revision");
	if (!rev) return null; // local-only r36: require a first explicit save
	let device = c.get("wireless", WDS_ID, "device");
	let band = c.get("wireless", device, "band"), channel = c.get("wireless", device, "channel") ?? "auto";
	// An external channel edit also invalidates the previous delivery receipt.
	// r81 stored this separately. New saves commit it atomically with the AP.
	let mode = c.get("wireless", WDS_ID, "wr_auto_default");
	if (mode == null) {
		c.load("wifiroam");
		mode = c.get("wifiroam", "core", "wds_auto_default");
	}
	let auto_default = mode == "1";
	rev = substr(sha256(rev + ":" + band + ":" + channel + ":" + (auto_default ? "auto" : "direct")), 0, 16);
	return { enabled: true, rev, ssid: c.get("wireless", WDS_ID, "ssid"),
	         band, channel,
	         salt: c.get("wireless", WDS_ID, "wr_salt") ?? "",
	         auto_default };
}

// CAP-only exceptions. An empty list preserves the r40 default (all SAPs).
function wds_exclusions(c) {
	c.load("wifiroam");
	let list = c.get("wifiroam", "core", "wds_excluded");
	return type(list) == "array" ? list : (list ? [list] : []);
}

// CAP 仅保存非默认关系：成员/有线父节点标志，或成员/父节点 MAC。
// 不持久化运行时 BSSID；重启或换射频后，重新等父节点确认实测地址。
function wds_routes(c) {
	c.load("wifiroam");
	let raw = c.get("wifiroam", "core", "wds_routes"), routes = {};
	let items = type(raw) == "array" ? raw : (raw ? [raw] : []);
	for (let item in items) {
		let m = match(item, /^([0-9a-f]{12})\/(cap|wired|relay|auto|[0-9a-f]{12})$/);
		if (m && m[1] != m[2]) routes[m[1]] = m[2];
	}
	return routes;
}

function wds_save_routes(c, routes) {
	let items = [];
	for (let id, parent in routes) push(items, id + "/" + parent);
	let ok = length(items) ? c.set("wifiroam", "core", "wds_routes", items) : c.delete("wifiroam", "core", "wds_routes");
	return ok && c.commit("wifiroam");
}

function wds_forget_member(mn) {
	let c = uci.cursor(), routes = wds_routes(c), changed = false;
	for (let id in keys(routes)) {
		if (mn && id != mn && routes[id] != mn) continue;
		delete routes[id];
		changed = true;
	}
	if (mn) delete wd_results[mn];
	else wd_results = {};
	if (changed && !wds_save_routes(c, routes)) log("WDS: failed to clear member routes");
}

function wds_live_node(mn, now) {
	let p = state.peers[mn], node = p?.wds_node;
	if (!node?.session || !p.authed || !p.conn || node.session !== p.conn.wds_session ||
	    p.info?.role != "sap" || state.revoked?.[mn]) return null;
	let age = (now ?? wds_now()) - node.at;
	return age >= 0 && age <= WDS_WIRED_TTL ? node : null;
}

function wds_effective_route(policy, routes, mn, node) {
	if (routes[mn]) return routes[mn];
	return policy?.auto_default && node?.stage2 ? "auto" : "cap";
}

function wds_has_children(routes, mn) {
	// A saved binding outlives the peer table (CAP restart or offline child).
	for (let id, parent in routes) if (parent == mn) return true;
	for (let id in keys(state.peers)) if (wds_live_node(id)?.selected == mn) return true;
	return false;
}

// 每个父节点独立的隐藏 SSID 和 PSK，避免老版、未指定父节点或其他组 STA 误接入。
function wds_branch(base, id, bssid) {
	let branch = sha256("wds:branch:v1:" + id + ":" + base.ssid + ":" + base.salt);
	return { enabled: true, band: base.band, channel: base.channel, salt: base.salt,
	         ssid: "WiFiRoam-SAP-" + substr(branch, 0, 12),
	         rev: substr(sha256(branch + ":" + base.band + ":" + base.channel + ":" + (bssid || "ap")), 0, 16),
	         parent: bssid ? id : "wired", bssid: bssid || "" };
}

// A provider must terminate at the CAP through a currently rooted chain. A
// live report alone is insufficient: every automatic hop is checked against
// its policy revision, selected option and observed uplink BSSID.
function wds_root_policy(base, id, role, root, provider) {
	let auto_provider = role == "auto" && provider === true;
	let down = role == "relay" || auto_provider ? wds_branch(base, id, "").ssid : "";
	let sig = role + ":" + (auto_provider ? "provider:" : "") + down + ":" + root + ":" +
	          base.ssid + ":" + base.salt + ":" + base.band + ":" + base.channel;
	let policy = { enabled: true, band: base.band, channel: base.channel, ssid: base.ssid, salt: base.salt,
	               rev: substr(sha256(sig), 0, 16), parent: role, bssid: root, down_ssid: down,
	               auto_default: base.auto_default === true };
	if (auto_provider) policy.provider = true;
	return policy;
}

// One snapshot per decision. Never cache a path across reports, sessions or
// role changes, and don't read UCI and netifd again at every recursive hop.
function wds_graph(c, base, routes) {
	let nodes = {}, parents = {}, now = wds_now();
	for (let id, parent in routes) parents[parent] = true;
	for (let id in keys(state.peers)) {
		let node = wds_live_node(id, now);
		if (!node) continue;
		nodes[id] = node;
		if (node.selected) parents[node.selected] = true;
	}
	return { base, routes, nodes, parents, excluded: wds_exclusions(c), paths: {},
	         root: base?.enabled ? wds_bss_address(c, false) : "" };
}

function wds_provider(g, id, hops) {
	if (!g.base?.enabled || !id || (hops ?? 0) >= 64) return null;
	if (g.paths[id] === false) return null;
	if (g.paths[id]) return g.paths[id];
	// Mark before walking upwards: a repeated node invalidates the whole cycle.
	g.paths[id] = false;
	let n = g.nodes[id], root = g.root, base = g.base;
	if (!n || index(g.excluded, id) >= 0 || !wds_valid_bssid(n.bssid) || n.bssid == root) return null;
	let role = wds_effective_route(base, g.routes, id, n), depth = 0, legacy = false;
	if (role == "wired") {
		if (!n.wired || n.rev != wds_branch(base, id, "").rev) return null;
	} else {
		if (!root || !n.stage2 || !n.online || (role != "relay" && role != "auto")) return null;
		if (n.rev != wds_root_policy(base, id, role, root, role == "auto").rev) return null;
		depth = 1;
		if (role == "relay") {
			// Only pre-r81 explicit relays may omit the measured uplink, and
			// only for a manual binding. An empty modern observation fails closed.
			legacy = n.legacy;
			if ((n.selected && n.selected != "cap") || (!legacy && n.up_bssid != root)) return null;
		} else {
			if (!base.auto_default || !n.chain || !n.selected || !n.up_bssid || n.bssid == n.up_bssid) return null;
			if (n.selected == "cap") {
				if (n.up_bssid != root) return null;
			} else {
				let up = wds_provider(g, n.selected, (hops ?? 0) + 1);
				if (!up || up.legacy || up.bssid != n.up_bssid) return null;
				depth = up.depth + 1;
			}
		}
	}
	let path = { bssid: n.bssid, role, depth, legacy };
	g.paths[id] = path;
	return path;
}

function wds_choices(g, self) {
	let options = [{ id: "cap", bssid: g.root, ssid: g.base.ssid }], seen = {};
	seen[g.root] = true;
	let own = wds_provider(g, self), selected = g.nodes[self]?.selected;
	let ids = {};
	for (let id in keys(g.routes)) ids[id] = true;
	for (let id in keys(g.nodes)) ids[id] = true;
	for (let id in keys(ids)) {
		if (id == self) continue;
		let p = wds_provider(g, id);
		if (!p || p.legacy || seen[p.bssid]) continue;
		// A standby/leaf cannot be anybody's upstream. Once providing, allow
		// only shallower auto paths, breaking ties by MAC at the same depth.
		// This excludes all descendants and prevents reciprocal sibling offers.
		if (p.role == "auto" && own && (p.depth > own.depth || (p.depth == own.depth && id >= self))) continue;
		seen[p.bssid] = true;
		let item = { id, bssid: p.bssid, ssid: wds_branch(g.base, id, p.bssid).ssid, relay: p.role != "wired" };
		if (length(options) < 8) push(options, item);
		else if (id == selected) options[7] = item; // do not evict a healthy active link on renewal
	}
	return options;
}

function wds_result(mn, p, phase, error) {
	wd_results[mn] = { ap: p.mac ?? mn, name: p.info?.name ?? p.name ?? mn,
	                   phase, error: error ?? "", ts: time() };
}

function wds_rows() {
	if (state.cfg.role == "sap") return state.cap_wds_rows ?? [];
	let rows = [];
	if (state.cfg.role == "cap") {
		let phase = wd.phase;
		let c = wds_cursor(), base = wds_policy(c), routes = wds_routes(c), graph = wds_graph(c, base, routes);
		if (phase == "ap" && !wds_iface().up) phase = "ap_down";
		push(rows, { ap: state.self.mac, name: state.self.name, role: "cap", phase, error: wd.error });
		for (let mn, p in state.peers)
			if (p.authed && p.info?.role == "sap" && !wd_results[mn] && !state.revoked?.[mn])
				wds_result(mn, p, phase == "off" ? "off" : "pending");
		for (let mn, row in wd_results) {
			if (state.revoked?.[mn] || mn == macnorm(state.self.mac)) continue;
			let node = graph.nodes[mn];
			let peer = state.peers[mn];
			push(rows, { ap: row.ap, name: row.name, role: "sap", ts: row.ts, error: row.error,
			             member: mn, allowed: index(graph.excluded, mn) < 0, port: peer?.wds_port ?? "",
			             parent: wds_effective_route(base, routes, mn, node), wired: !!node?.wired, selectable: !!node,
			             stage2: !!node?.stage2, chain: !!node?.chain, selected: node?.selected ?? "",
			             up_bssid: node?.up_bssid ?? "", down_bssid: wds_provider(graph, mn)?.bssid ?? "",
			             has_children: !!graph.parents[mn],
			             delay: peer?.wds_delay ?? null, online: !!peer?.authed,
			             phase: state.peers[mn]?.authed ? row.phase : "offline" });
		}
	}
	return rows;
}

function sync_apply_results(m, link) {
	if (state.cfg.role != "sap" || !link?.authed || state.link != link || !m?.ok) return;
	state.cap_last_apply = m.last_apply ?? null;
	state.cap_wds_rows = type(m.wds_results) == "array" ? m.wds_results : [];
}

function wds_get() {
	let c = wds_cursor(), enabled = wds_owned(c), b = wds_bridge(c);
	let i = enabled ? wds_iface() : {};
	return { role: state.cfg.role, enabled: enabled && wd.phase != "draining", radios: wds_radios(c),
	         results: wds_rows(),
	         delay: wds_delay(),
	         default_ssid: wds_default_ssid(),
	         radio: enabled ? c.get("wireless", WDS_ID, "device") : "",
	         ssid: enabled ? c.get("wireless", WDS_ID, "ssid") : "",
	         phase: wd.phase, error: wd.error, up: !!i.up,
	         uplink_port: b?.wr_wds_uplink ?? wd_path.port, link: wds_link(i), isolated: !!b?.wr_wds_ports,
	         parent: c.get("wireless", WDS_ID, "wr_parent") ?? "cap", down_bssid: wds_down_bssid(),
	         selected: c.get("wireless", WDS_ID, "wr_selected") ?? "", candidates: length(wd_auto?.options ?? []),
	         wr_return_port: c.get("wireless", WDS_ID, "wr_return_port") ?? "",
	         downlinks: b?.wr_wds_ports ? (b.ports ?? []) : [],
	         sta_learning_guard: false, sta_reflection_guard: wd_loop.active && !!wd_loop.reflect,
	         wired_retry_blocked: wd_wire.blocked,
	         loop_guard: wd_loop.active, loop_guard_mac: wd_loop.active ? wd_loop.mac : "",
	         loop_guard_error: wd_loop.error };
}

function wds_apply(a) {
	if (a.enabled !== true && a.enabled !== false && a.enabled !== 0 && a.enabled !== 1) return { ok: false, error: "invalid" };
	if (!a.enabled) {
		wd.error = "";
		return { ok: wds_stop(), error: wd.error };
	}
	let c = wds_cursor(), b = wds_bridge(c);
	let sap = state.cfg.role == "sap";
	if (!sap && a.auto != null && a.auto !== true && a.auto !== false && a.auto !== 1 && a.auto !== 0)
		return { ok: false, error: "invalid" };
	if (sap && (wd.phase == "returning" || wd.phase == "verifying")) return { ok: false, error: "busy" };
	if (!sap && state.cfg.role != "cap") return { ok: false, error: "role" };
	let existing = wds_owned(c);
	let oldparent = c.get("wireless", WDS_ID, "wr_parent") ?? "";
	let auto_provider = sap && a.parent == "auto" && a.provider === true;
	let relay = sap && (a.parent == "relay" || auto_provider), owned_relay = wds_relay_owned(c);
	if (relay && !owned_relay && (c.get("wireless", WDS_RELAY) != null || fs.access("/sys/class/net/wr-relay")))
		return { ok: false, error: "conflict" };
	if (relay && (type(a.down_ssid) != "string" || !match(a.down_ssid, /^WiFiRoam-SAP-[0-9a-f]{12}$/) || a.down_ssid == a.ssid))
		return { ok: false, error: "invalid_parent" };
	if ((!existing && (c.get("wireless", WDS_ID) != null || fs.access("/sys/class/net/wr-wds"))) ||
	    wd.phase == "stopping" || (existing && c.get("wireless", WDS_ID, "mode") != (sap && oldparent != "wired" ? "sta" : "ap")))
		return { ok: false, error: "busy" };
	let ssid = a.ssid ?? "";
	if (ssid == "") ssid = wds_default_ssid();
	if (!state.cfg.token) return { ok: false, error: "role" };
	let input = a.key ?? "";
	if (!match(ssid, /^[A-Za-z0-9_-]{1,32}$/) || (input != "" && !match(input, /^[!-~]{16,63}$/)))
		return { ok: false, error: "credentials" };
	let salt = sap ? (a.salt ?? "") : (input != "" ? sha256("wr:seed:" + state.cfg.token + ":" + input) : "");
	if (!sap && existing && !input && c.get("wireless", WDS_ID, "ssid") == ssid)
		salt = c.get("wireless", WDS_ID, "wr_salt") ?? "";
	let key = wds_psk(ssid, salt);
	let valid = false, conflict = false;
	for (let d in wds_radios(c)) if (d.name == a.radio) valid = true;
	if (!valid) return { ok: false, error: "radio" };
	c.foreach("wireless", "wifi-iface", function(i) {
		if (existing && i[".name"] == WDS_ID) return;
		if (owned_relay && i[".name"] == WDS_RELAY) return;
		if (relay && (i.ssid == a.down_ssid || i.ifname == "wr-relay")) conflict = true;
		if (i.ssid == ssid || i.ifname == "wr-wds" || (sap && i.disabled != "1" && (i.mode == "sta" || i.mode == "mesh"))) conflict = true;
	});
	if (conflict) return { ok: false, error: "conflict" };
	if (!b || c.get("network", "lan", "device") != "br-lan" || (sap && !b.wr_wds_ports && !wds_ports_ok(c, b))) return { ok: false, error: "bridge" };
	let parent = sap ? (a.parent ?? "") : "", down = parent == "wired";
	let bssid = sap ? (a.bssid ?? "") : "";
	if (relay || parent == "auto") {
		if (!wds_valid_bssid(bssid)) return { ok: false, error: "invalid_parent" };
	} else if (parent && !down) {
		if (type(parent) != "string" || !match(parent, /^[0-9a-f]{12}$/) || parent == macnorm(state.self.mac) ||
		    parent == macnorm(state.cfg.cap_mac) || !wds_valid_bssid(bssid)) return { ok: false, error: "invalid_parent" };
	} else if (bssid) return { ok: false, error: "invalid_parent" };
	if (sap && !state.link?.authed) return { ok: false, error: "offline" };
	let same = existing && c.get("wireless", WDS_ID, "ssid") == ssid &&
	           c.get("wireless", WDS_ID, "device") == a.radio && c.get("wireless", WDS_ID, "key") == key;
	same = same && parent == oldparent && (c.get("wireless", WDS_ID, "bssid") ?? "") == bssid &&
	       c.get("wireless", WDS_ID, "mode") == (sap && !down ? "sta" : "ap");
	if (b.wr_wds_ports && (!same || !sap || down)) return { ok: false, error: "wired_required" };
	if (sap && existing && parent != oldparent && !wds_wired_ready()) return { ok: false, error: "wired_required" };
	if (!sap && existing && !same) {
		for (let mn, p in state.peers)
			if (p.authed && p.info?.uplink?.wds) return { ok: false, error: "wired_required" };
	}
	let rev = sap ? a.rev : substr(sha256(sprintf("%s:%d:%s", ssid, time(), randhex(16))), 0, 16);
	let unhidden = !sap && c.get("wireless", WDS_ID, "hidden") != "1";
	if (oldparent == "wired" && !down) wds_down_close(c);
	let cfg = { mode: sap && !down ? "sta" : "ap", device: a.radio, network: "lan", wds: "1",
	            wifiroam_backhaul: "1", ssid, key, encryption: "psk2+ccmp",
	            wr_revision: rev, disabled: sap && !b.wr_wds_ports ? "1" : "0", ifname: "wr-wds" };
	if (!sap || down) cfg.hidden = "1";
	if (!sap) cfg.wr_auto_default = (a.auto === false || a.auto === 0) ? "0" : "1";
	if (parent) cfg.wr_parent = parent;
	if (bssid) cfg.bssid = bssid;
	if (parent == "auto") cfg.wr_selected = "cap";
	if (existing && sap) {
		for (let k in ["wr_parent", "wr_selected", "bssid", "hidden"])
			if (!cfg[k] && c.get("wireless", WDS_ID, k) && !c.delete("wireless", WDS_ID, k)) return { ok: false, error: "commit" };
	}
	if (!sap && salt) cfg.wr_salt = salt;
	else if (existing && c.get("wireless", WDS_ID, "wr_salt")) c.delete("wireless", WDS_ID, "wr_salt");
	let switching = existing && c.get("wireless", WDS_ID, "device") != a.radio;
	if (switching && !wds_restore_channel(c)) return { ok: false, error: "commit" };
	let tune = sap && a.channel != null && c.get("wireless", a.radio, "channel") !== a.channel;
	if (tune && !wds_channel_valid(c.get("wireless", a.radio, "band"), a.channel)) return { ok: false, error: "channel" };
	if (!existing && !c.set("wireless", WDS_ID, "wifi-iface")) return { ok: false, error: "commit" };
	for (let k, v in cfg)
		if (!c.set("wireless", WDS_ID, k, v)) return { ok: false, error: "commit" };
	if (tune && !wds_pin_channel(c, a.radio, a.channel)) return { ok: false, error: "commit" };
	if (relay) {
		let ap = { mode: "ap", device: a.radio, network: "lan", wds: "1", ifname: "wr-relay", hidden: "1",
		           wifiroam_backhaul: "1", wr_parent: "relay", ssid: a.down_ssid, encryption: "psk2+ccmp",
		           key: wds_psk(a.down_ssid, salt), disabled: "1" };
		if (!owned_relay && !c.set("wireless", WDS_RELAY, "wifi-iface")) return { ok: false, error: "commit" };
		for (let k, v in ap) if (!c.set("wireless", WDS_RELAY, k, v)) return { ok: false, error: "commit" };
	} else if (owned_relay) {
		wds_relay_close(c);
		if (!c.delete("wireless", WDS_RELAY)) return { ok: false, error: "commit" };
	}
	if (!c.commit("wireless")) return { ok: false, error: "commit" };
	if (parent != "auto") wd_auto = null;
	wd.error = "";
	if (!b.wr_wds_ports) {
		wds_phase(down ? "wired_wait" : (sap ? "waiting" : "ap"));
		if (sap && !down) wds_unplugged(b.ports);
	}
	// Do not interrupt an already associated STA carrying our control link.
	if (sap ? (!b.wr_wds_ports && !down && (tune || switching || oldparent == "wired" || (owned_relay && !relay))) :
	    (!same || unhidden || !wds_iface().up)) wds_reload(false);
	return { ok: true };
}

function wds_set_member(a) {
	let mn = a.member;
	if (type(mn) != "string" || !match(mn, /^[0-9a-f]{12}$/) || mn == macnorm(state.self.mac) || state.revoked?.[mn])
		return { ok: false, error: "invalid_member" };
	let p = state.peers[mn];
	if (!p?.authed || p.info?.role != "sap") return { ok: false, error: "offline" };
	if (wd.phase != "ap" || !wds_owned(wds_cursor())) return { ok: false, error: "busy" };
	if (a.enabled !== true && a.enabled !== false && a.enabled !== 1 && a.enabled !== 0)
		return { ok: false, error: "invalid" };
	let c = wds_cursor(), list = wds_exclusions(c), next = [];
	let routes = wds_routes(c);
	if (a.parent != null && a.parent !== "") {
		let target = a.parent;
		if (!a.enabled || index(list, mn) >= 0 || type(target) != "string" || target == mn ||
		    !match(target, /^(cap|wired|auto|relay|[0-9a-f]{12})$/))
			return { ok: false, error: "invalid_parent" };
		let base = wds_policy(c), node = wds_live_node(mn);
		if (wds_effective_route(base, routes, mn, node) == target) return { ok: true };
		if (wds_has_children(routes, mn)) return { ok: false, error: "has_children" };
		if (!node) return { ok: false, error: "upgrade" };
		if (!node.wired) return { ok: false, error: "wired_required" };
		if (target == "auto" || target == "relay") {
			if (!node.stage2) return { ok: false, error: "upgrade" };
			if (!wds_bss_address(c, false)) return { ok: false, error: "parent_wait" };
		} else if (target != "cap" && target != "wired") {
			let parent = wds_provider(wds_graph(c, base, routes), target);
			if (!parent) return { ok: false, error: "parent_wait" };
			if (parent.role != "wired" && !node.stage2) return { ok: false, error: "upgrade" };
		}
		if (target == "cap") {
			if (base?.auto_default) routes[mn] = "cap";
			else delete routes[mn];
		}
		else routes[mn] = target;
		if (!wds_save_routes(c, routes)) return { ok: false, error: "commit" };
		wds_result(mn, p, "pending");
		return { ok: true };
	}
	if (!a.enabled && wds_has_children(routes, mn)) return { ok: false, error: "has_children" };
	if ((index(list, mn) < 0) == !!a.enabled) return { ok: true };
	for (let id in list) if (id != mn) push(next, id);
	if (!a.enabled) push(next, mn);
	let ok = length(next) ? c.set("wifiroam", "core", "wds_excluded", next) : c.delete("wifiroam", "core", "wds_excluded");
	if (!ok || !c.commit("wifiroam")) return { ok: false, error: "commit" };
	wds_result(mn, p, "pending");
	return { ok: true };
}

function wds_set(a) {
	if (state.cfg.role != "cap") return { ok: false, error: "not_cap" };
	if (wd.phase == "draining") return { ok: false, error: "busy" };
	if (a.member != null && a.member !== "") return wds_set_member(a);
	if (a.parent) return { ok: false, error: "invalid_member" };
	let members = [];
	for (let mn, p in state.peers)
		if (p.authed && p.info?.role == "sap" && !state.revoked?.[mn]) push(members, mn);
	let r;
	if ((a.enabled === false || a.enabled === 0) && wd.phase == "ap" && length(members)) {
		let c = wds_cursor();
		if (!wds_owned(c) || !c.set("wireless", WDS_ID, "wr_draining", "1") || !c.commit("wireless"))
			return { ok: false, error: "commit" };
		wds_phase("draining");
		r = { ok: true };
	} else r = wds_apply(a);
	if (!r.ok) return r;
	wd_results = {};
	for (let mn in members) wds_result(mn, state.peers[mn], "pending");
	return r;
}

function wds_report() {
	// 退避期间上报失败原因，到期后请求同一版策略，避免每次心跳都重载无线。
	let rev = wd_failure && wds_now() >= wd_retry_at ? "" : wd_seen;
	return { version: 1, rev, phase: wd.phase, error: wd_failure || wd.error,
	         port: wd_path.port, delay: wds_delay(), branch: 1, stage2: true, chain: true,
	         selected: wd.phase == "online" ? (wds_cursor().get("wireless", WDS_ID, "wr_selected") ?? "") : "",
	         up_bssid: wd.phase == "online" ? (wds_link(wds_iface())?.bssid ?? "") : "",
	         wired: wds_wired_ready(), down_bssid: wds_down_bssid() };
}

// Only the current authenticated SAP connection receives a policy. An
// acknowledgement in a later report, not sending a reply, marks delivery.
function wds_reply(mn, p, conn, report) {
	if (state.cfg.role != "cap" || !conn || !p.authed || p.conn != conn || state.revoked?.[mn] || p.info?.role != "sap") return null;
	let c = wds_cursor(), policy = wds_policy(c);
	if (policy?.enabled && index(wds_exclusions(c), mn) >= 0) policy = { enabled: false, rev: "off" };
	conn.wds_session ??= {};
	p.wds_node = report?.version == 1 && report.branch == 1 ? {
		session: conn.wds_session, at: wds_now(), rev: report.rev, wired: report.wired === true && !report.error &&
		    (report.phase == "waiting" || report.phase == "wired_wait" || report.phase == "wired_ap"),
		stage2: report.stage2 === true, online: report.phase == "online" && !report.error,
		// r80 advertised stage2 but only understood automatic leaves. r81
		// always sent an up_bssid string (also when disconnected).
		chain: report.stage2 === true && (report.chain === true || (report.chain == null && type(report.up_bssid) == "string")),
		legacy: report.chain == null && report.up_bssid == null,
		selected: report.phase == "online" && type(report.selected) == "string" && match(report.selected, /^(cap|[0-9a-f]{12})$/) ? report.selected : "",
		up_bssid: report.phase == "online" && wds_valid_bssid(report.up_bssid) ? report.up_bssid : "",
		bssid: (report.phase == "wired_ap" || report.phase == "online") && wds_valid_bssid(report.down_bssid) ? report.down_bssid : ""
	} : null;
	p.wds_port = type(report?.port) == "string" ? report.port : "";
	p.wds_delay = type(report?.delay) == "object" ? { drops: int(report.delay.drops), up: int(report.delay.up),
	              down: int(report.delay.down), remaining: int(report.delay.remaining) } : null;
	if (!policy || (!policy.enabled && !wd_results[mn] && (!report || report.phase == "off"))) return null;
	if (report?.version != 1) { wds_result(mn, p, "upgrade"); return null; }
	// 全局关闭时先给下游一个上报周期，避免父节点抢先关闭唯一的管理路径。
	if (wd.phase == "draining" && (report.phase == "wired_ap" || report.down_bssid) && wds_now() - wd.since < 15 &&
	    wds_has_children(wds_routes(c), mn)) return null;
	if (policy.enabled && !wds_channel_valid(policy.band, policy.channel)) {
		wds_result(mn, p, "channel_wait");
		return null;
	}
	if (policy.enabled) {
		let routes = wds_routes(c), target = wds_effective_route(policy, routes, mn, p.wds_node);
		if (target != "cap" && !p.wds_node) { wds_result(mn, p, "upgrade"); return null; }
		if (target == "cap") { /* keep the direct CAP policy */ }
		else if (target == "wired") policy = wds_branch(policy, mn, "");
		else if (target == "relay" || target == "auto") {
			if (!p.wds_node.stage2) { wds_result(mn, p, "upgrade"); return null; }
			let graph = wds_graph(c, policy, routes);
			if (!graph.root) { wds_result(mn, p, "parent_wait"); return null; }
			let auto_provider = target == "auto" && policy.auto_default === true && p.wds_node.chain;
			policy = wds_root_policy(policy, mn, target, graph.root, auto_provider);
			if (target == "auto") policy.options = wds_choices(graph, mn);
		}
		else if (target) {
			let parent = wds_provider(wds_graph(c, policy, routes), target);
			if (!parent) { wds_result(mn, p, "parent_wait"); return null; }
			if (parent.role != "wired" && !p.wds_node.stage2) { wds_result(mn, p, "upgrade"); return null; }
			policy = wds_branch(policy, target, parent.bssid);
		}
	}
	if (report.rev == policy.rev && (policy.enabled || report.phase == "off" || report.phase == "stopping")) {
		wds_result(mn, p, report.phase ?? "pending", report.error);
		// 下联租约与自动选父候选随回执续期；同版只更新内存，不写盘或重载。
		return (policy.parent == "wired" || policy.parent == "relay" || policy.parent == "auto") ? policy : null;
	}
	if (policy.enabled && !wds_iface().up) { wds_result(mn, p, "ap_down"); return null; }
	wds_result(mn, p, "pending");
	return policy;
}

function wds_auto_valid(policy) {
	let list = policy.options;
	if (type(list) != "array" || !length(list) || length(list) > 8 || list[0]?.id != "cap" ||
	    list[0].relay || list[0].ssid != policy.ssid || list[0].bssid != policy.bssid || !wds_valid_bssid(policy.bssid)) return false;
	let provider = policy.provider === true;
	if (policy.provider != null && policy.provider !== true && policy.provider !== false) return false;
	let self = macnorm(state.self.mac);
	let down = provider ? wds_branch(policy, self, "").ssid : "";
	if ((policy.down_ssid ?? "") != down ||
	    policy.rev != wds_root_policy(policy, self, "auto", policy.bssid, provider).rev) return false;
	let seen = {};
	for (let item in list) {
		if (!wds_valid_bssid(item?.bssid) || seen[item.bssid] || type(item.id) != "string" || seen[item.id]) return false;
		if (item.id != "cap" && ((item.relay !== true && item.relay !== false) ||
		    !match(item.id, /^[0-9a-f]{12}$/) || item.id == self ||
		    item.id == macnorm(state.cfg.cap_mac) || item.ssid != wds_branch(policy, item.id, item.bssid).ssid)) return false;
		seen[item.bssid] = true;
		seen[item.id] = true;
	}
	return true;
}

function wds_auto_refresh(policy) {
	let session = wds_session();
	if (wd_auto?.rev != policy.rev || wd_auto.session != session || wd_auto.cap != state.cfg.cap_mac)
		wd_auto = { rev: policy.rev, tried: {}, last: 0, session, cap: state.cfg.cap_mac };
	wd_auto.at = wds_now();
	wd_auto.salt = policy.salt;
	wd_auto.options = policy.options;
	wd_auto.provider = policy.provider === true;
	wd_auto.down_ssid = policy.down_ssid ?? "";
}

// Revalidate the installed STA against its policy, not just today's list.
// A removed branch is still an installation of this revision. Accepting the
// new list lets wds_tick withdraw it; only wds_auto_option can authorize it.
function wds_auto_installed(c, policy, radio) {
	if (!wds_owned(c) || c.get("wireless", WDS_ID, "wr_parent") != "auto" ||
	    c.get("wireless", WDS_ID, "mode") != "sta" || c.get("wireless", WDS_ID, "device") != radio ||
	    c.get("wireless", WDS_ID, "wr_revision") != policy.rev || c.get("wireless", radio, "channel") != policy.channel) return false;
	let id = c.get("wireless", WDS_ID, "wr_selected"), bssid = c.get("wireless", WDS_ID, "bssid");
	if (!id || !wds_valid_bssid(bssid)) return false;
	if (id == "cap") {
		if (bssid != policy.bssid) return false;
	} else if (!match(id, /^[0-9a-f]{12}$/) || id == macnorm(state.self.mac) || id == macnorm(state.cfg.cap_mac)) return false;
	let ssid = id == "cap" ? policy.ssid : wds_branch(policy, id, bssid).ssid;
	return c.get("wireless", WDS_ID, "ssid") == ssid && c.get("wireless", WDS_ID, "key") == wds_psk(ssid, policy.salt);
}

function wds_receive(policy, link) {
	if (state.cfg.role != "sap" || !policy?.rev || !link?.authed || state.link != link) return;
	let session = wds_session();
	if (!session || wd.phase == "stopping") return;
	if (policy.parent == "auto" && (!policy.enabled || !wds_auto_valid(policy))) return;
	if (policy.rev == wd_seen && (!wd_failure || wds_now() < wd_retry_at)) {
		if (policy.enabled && !wd_failure) {
			if ((policy.parent == "wired" && (wd.phase == "wired_ap" || wd.phase == "wired_wait")) || policy.parent == "relay" ||
			    (policy.parent == "auto" && policy.provider === true))
				wd_lease = { rev: wd_seen, at: wds_now(), session, generation: wd.generation };
			if (policy.parent == "auto") wds_auto_refresh(policy);
		}
		return;
	}
	// Do not acknowledge a newer policy as failed while its UI is locked.
	if (policy.enabled && (wd.phase == "returning" || wd.phase == "verifying")) return;
	let r;
	if (policy.rev == "off" && !policy.enabled) {
		r = wds_apply({ enabled: false });
	} else {
		if (!policy.enabled || !match(policy.rev, /^[a-f0-9]{16}$/) || !policy.ssid ||
		    (policy.salt && !match(policy.salt, /^[a-f0-9]{64}$/))) return;
		let candidates = [], exact = null;
		for (let d in wds_radios(wds_cursor())) {
			if (d.band != policy.band) continue;
			push(candidates, d);
			if (d.channel == policy.channel && d.channel != "auto") exact = d;
		}
		let selected = exact ?? (length(candidates) == 1 ? candidates[0] : null);
		if (!wds_channel_valid(policy.band, policy.channel)) r = { ok: false, error: "channel" };
		else if (policy.parent == "auto" && selected && wds_auto_installed(wds_cursor(), policy, selected.name)) r = { ok: true };
		else r = selected ? wds_apply({ enabled: true, rev: policy.rev, radio: selected.name,
		                          channel: policy.channel, ssid: policy.ssid, salt: policy.salt,
		                          parent: policy.parent, bssid: policy.bssid, down_ssid: policy.down_ssid,
		                          provider: policy.provider === true }) : { ok: false, error: "radio" };
	}
	wd_seen = policy.rev;
	wd_lease = r.ok && policy.enabled && (policy.parent == "wired" || policy.parent == "relay" ||
	           (policy.parent == "auto" && policy.provider === true))
		? { rev: wd_seen, at: wds_now(), session, generation: wd.generation } : null;
	if (r.ok && policy.parent == "auto") wds_auto_refresh(policy);
	wd_failure = r.ok ? "" : (r.error || "commit");
	wd_retry_at = r.ok ? 0 : wds_now() + WDS_RETRY_DELAY;
	log("WDS: CAP policy " + wd_seen + ": " + (r.ok ? wd.phase : r.error));
}

// 无线上联检测：找一个已真实关联（iw link 显示 Connected）的 STA 接口。
// 仅用于拓扑图展示「有线 / 无线」，不代表本插件会去管理这条链路。
function wireless_uplink() {
	let links = [];
	let wifi = wifi_runtime();
	for (let name, ifc in wifi.native) {
		if (ifc.mode != "sta") continue;
		let link = sta_link(name, cmd_output(sprintf("iw dev %s link 2>/dev/null", name)));
		if (!link) continue;
		link.ssid = ifc.ssid ?? null;
		push(links, link);
	}
	return { wifi, links };
}

function detect_uplink() {
	if (state.cfg.role == "sap" && wd.phase != "off") {
		let link = wds_link(wds_iface());
		if (link) return link;
	}
	let out = cmd_output("ip route show default 2>/dev/null");
	let words = split(trim(split(out, "\n")[0] ?? ""), " ");
	let gw = field_after(words, "via");
	let dev = field_after(words, "dev");
	let uplink = wireless_uplink();
	if (dev && !native_netdev(uplink.wifi, dev)) return null;
	let wireless = dev && (fs.access(`/sys/class/net/${dev}/wireless`) ||
	                       index(dev, "wlan") == 0 || index(dev, "wl") == 0);
	let wl = null;
	for (let sta in uplink.links) {
		if (!dev || (dev != sta.port && !fs.access("/sys/class/net/" + dev + "/brif/" + sta.port))) continue;
		// 同一桥上多条关联链路无法区分实际出口，不能任选一个 BSSID。
		if (wl) return { type: "wireless", port: dev, gw, ssid: null, bssid: null, rssi: null };
		wl = sta;
	}
	if (wl) {
		wl.gw = gw;
		return wl;
	}
	return { type: wireless ? "wireless" : "wired", port: dev, gw };
}

function self_uptime() {
	return int(split(trim(fs.readfile("/proc/uptime") ?? "0"), " ")[0]);
}

// 本机全部 AP 口（含 disabled）：disabled 也返回，供主 AP 判断子 AP
// 是否真的在广播统一 SSID（出厂/中继模式可能把 AP 口关掉）。
function wifi_ifaces_all() {
	let out = [];
	// UCI wifi-iface section -> 实际接口名（hostapd ubus 对象按接口名命名）
	let im = {};
	let cur = uci.cursor();
	let wifi = wifi_runtime(cur);
	for (let name, ifc in wifi.native)
		if (ifc.section) im[ifc.section] = name;
	cur.foreach("wireless", "wifi-iface", function(s) {
		if (s.wifiroam_guest == "1" || s.wifiroam_backhaul == "1") return;
		if (s.mode && s.mode != "ap") return;
		let live = wifi.native[im[s[".name"]]];
		push(out, {
			ssid: s.ssid ?? "",
			encryption: s.encryption ?? "none",
			band: cur.get("wireless", s.device, "band") ?? "?",
			device: s.device,
			section: s[".name"],
			ifname: im[s[".name"]] ?? null,
			active: !!live?.up && live.mode == "ap" && live.ssid == s.ssid,
			disabled: (s.disabled ?? "0") == "1",
		});
	});
	return out;
}

function wifi_ifaces() {
	let out = [];
	for (let w in wifi_ifaces_all())
		if (!w.disabled) push(out, w);
	return out;
}

// 主 AP 当前要下发的 SSID/密码（每个频段一条，含明文 key）
function wifi_push_list() {
	let cur = uci.cursor();
	cur.load("wireless");
	let out = [], seen = {};
	cur.foreach("wireless", "wifi-iface", function(s) {
		if (s.wifiroam_guest == "1" || s.wifiroam_backhaul == "1") return;
		if (s.mode && s.mode != "ap") return;
		let band = cur.get("wireless", s.device, "band") ?? "?";
		if (seen[band]) return;
		seen[band] = true;
		push(out, { band, ssid: s.ssid ?? "", key: s.key ?? "" });
	});
	return out;
}

// 子 AP 上报的 AP 口与主 AP 管理的频段不一致（SSID 不同或口被禁用）
function wifi_ssid_mismatch(remote) {
	if (type(remote) != "array" || !length(remote)) return false;
	for (let m in wifi_ifaces()) {
		let hit = null;
		for (let r in remote)
			if ((r.band ?? "?") == (m.band ?? "?")) { hit = r; break; }
		if (!hit) continue;   // 子 AP 没有该频段（单频设备），不算不一致
		if (hit.disabled) return true;
		if ((hit.ssid ?? "") != (m.ssid ?? "")) return true;
	}
	return false;
}

// 11k 报告的固定字段占 13 字节，前六字节必须与声明的单播 BSSID 相同。
function valid_nr(e) {
	return type(e?.ssid) == "string" && length(e.ssid) && type(e.bssid) == "string" &&
	       match(e.bssid, /^[0-9a-fA-F][02468aAcCeE](:[0-9a-fA-F]{2}){5}$/) && e.bssid != "00:00:00:00:00:00" &&
	       type(e.nr) == "string" && length(e.nr) >= 26 && length(e.nr) <= 510 && length(e.nr) % 2 == 0 &&
	       match(e.nr, /^[0-9a-fA-F]+$/) && lc(substr(e.nr, 0, 12)) == macnorm(e.bssid);
}

// 本机各 AP 口的 802.11k 邻居报告（hostapd rrm_nr_get_own）。返回值的
// 第三项是十六进制邻居报告，可直接作为 802.11v BTM 的候选列表。
function wifi_nr(ifaces) {
	let out = [];
	ifaces ??= wifi_ifaces();
	for (let w in ifaces) {
		if (!w.ifname || w.active === false) continue;
		let r = ubusc.call("hostapd." + w.ifname, "rrm_nr_get_own");
		let v = r?.value;
		if (type(v) != "array" || length(v) < 3) continue;
		let e = { ifname: w.ifname, bssid: v[0], ssid: v[1], nr: v[2] };
		if (e.ssid !== w.ssid || !valid_nr(e)) continue;
		e.bssid = lc(e.bssid);
		push(out, e);
	}
	return out;
}

// CAP：本机 + 所有在线子 AP 的邻居报告，构成全网的候选 BSS 列表
function member_nr(own) {
	let out = own ?? wifi_nr(), now = time();
	for (let mn, p in state.peers) {
		// UDP hello 不携带无线状态，不能给旧会话的 BSS 续期。
		if (!p.authed || p.info_at == null || now < p.info_at || now - p.info_at > PEER_TTL) continue;
		for (let e in (p.info?.nr ?? []))
			if (valid_nr(e)) push(out, e);
	}
	return out;
}

function sap_neighbors(now) {
	if (!state.link?.authed || state.link.last_pong == null || now < state.link.last_pong ||
	    now - state.link.last_pong > PEER_TTL || state.nr_received == null ||
	    now < state.nr_received || now - state.nr_received > NR_TTL) return [];
	return state.roam_neighbors;
}

// 把全网邻居报告写入本机 hostapd。缺少这步时 rrm_neighbor_report 虽然
// 开启但列表为空，客户端拿不到候选 AP，只能粘在原 AP 上不漫游。
function apply_neighbors(entries) {
	if (type(entries) != "array") return false;
	if (state.cfg.role == "sap") entries = filter(entries, valid_nr);
	let prev = state.roam_neighbors ?? [];
	state.roam_neighbors = entries;
	let ifaces = wifi_ifaces(), own = wifi_nr(ifaces);
	let ownb = {};
	for (let e in own) ownb[e.bssid] = true;
	let ok = length(own) > 0 && length(own) == length(ifaces);
	for (let w in own) {
		let list = [], seen = {};
		for (let e in entries) {
			let b = lc(e?.bssid ?? "");
			if (b == "" || ownb[b] || seen[b]) continue;
			if ((e.ssid ?? "") != (w.ssid ?? "")) continue;
			if ((e.nr ?? "") == "") continue;
			seen[b] = true;
			push(list, [ e.bssid, e.ssid ?? "", e.nr ]);
		}
		// 之前配置过而这次为空（对方 AP 离线）：也要写入空列表清掉旧条目
		if (!length(list) && !length(prev) && !state.nr_pending) continue;
		let written = false;
		try {
			let r = ubusc.call("hostapd." + w.ifname, "rrm_nr_set", { list });
			written = r == null ? ubusc.error() == null : r?.ok !== false;
		} catch (e) {}
		if (!written) {
			ok = false;
			if (!state.nr_fail?.[w.ifname]) {
				state.nr_fail ??= {};
				state.nr_fail[w.ifname] = true;
				log("rrm_nr_set unavailable on " + w.ifname);
			}
			continue;
		}
		if (state.nr_fail) delete state.nr_fail[w.ifname];
	}
	state.nr_pending = !ok;
	return ok;
}

function neighbor_sig(entries) {
	let parts = [];
	for (let e in (entries ?? member_nr()))
		push(parts, sprintf("%J", [ e.bssid, e.ssid, e.nr ]));
	sort(parts);
	return join(",", parts);
}

function push_neighbors_to(mn, entries) {
	let p = state.peers[mn];
	if (!p?.authed || !p.chan) return false;
	let chan = p.chan, done = false;
	function finish(ok) {
		if (done || state.peers[mn]?.chan != chan) return;
		done = true;
		if (!ok && !p.nr_failed) log("neighbor sync failed for " + mn);
		p.nr_failed = !ok;
	}
	try {
		let req = chan.defer({
			method: "push_neighbors", data: { neighbors: entries ?? member_nr() },
			cb: function(rc, m) { finish(rc == 0 && !!m?.ok); },
		});
		if (req) return true;
	} catch (e) {}
	finish(false);
	return false;
}

// CAP：邻居报告变更去抖。子 AP 入网/离线时报告集合会变，重算一次后
// 统一推给所有成员，避免每次 report 都全量下发。
// 注意：ucode 单遍编译不提升函数声明，push_neighbors_all 必须定义在
// 本函数之前，否则定时器回调会报 access to undeclared variable。
function push_neighbors_all(nr) {
	nr ??= member_nr();
	apply_neighbors(nr);
	state._nr_sig = neighbor_sig(nr);
	for (let mn in keys(state.peers)) push_neighbors_to(mn, nr);
}

function schedule_neighbor_sync() {
	if (state.cfg.role != "cap" || state._nr_timer) return;
	state._nr_timer = later(1500, function() {
		state._nr_timer = null;
		if (state.cfg.role != "cap" || !current_roam_cfg().enabled) return;
		let nr = member_nr();
		if (neighbor_sig(nr) != state._nr_sig) push_neighbors_all(nr);
	});
}

// hostapd 重启或无线 reload 会清空运行时的邻居报告库；周期补写一次，
// 保证终端随时都能通过 802.11k 拿到候选 AP。
function neighbor_keepalive() {
	if (state.role_ready == false || !current_roam_cfg().enabled) return;
	if (state.cfg.role == "cap") push_neighbors_all();
	else if (state.cfg.role == "sap" && (length(state.roam_neighbors) || state.nr_pending))
		apply_neighbors(sap_neighbors(time()));
}

// 两种下发入口共用校验。无效消息和本地保活均不能给旧名单续期。
function receive_neighbors(entries) {
	if (type(entries) != "array") return false;
	state.nr_received = time();
	return apply_neighbors(entries);
}

// 802.11k 邻居报告不含专用 WDS 回程口。只采集正在运行的 AP 口，
// 不用整机接口 MAC 列表猜测 BSSID（其中还包含桥、网口和 STA）。
function topology_bssids() {
	let out = [];
	let wifi = wifi_runtime();
	for (let name, ifc in wifi.native) {
		if (!ifc.up || (ifc.mode != "ap" && ifc.mode != "ap-wds")) continue;
		let addr = trim(fs.readfile("/sys/class/net/" + name + "/address") ?? "");
		if (addr != "") push(out, addr);
	}
	return out;
}

function self_info() {
	let all = wifi_ifaces_all();
	let en = [];
	for (let w in all)
		if (!w.disabled) push(en, w);
	return {
		mac: state.self.mac, ip: state.self.ip,
		name: state.self.name, hostname: state.self.hostname,
		model: state.self.model, firmware: state.self.firmware,
		role: state.cfg.role, uptime: self_uptime(),
		ifaces: state.self.ifaces ?? {},
		wifi: en, wifi_all: all,
		uplink: detect_uplink(),
		ap_bssids: topology_bssids(),
		nr: wifi_nr(en),
	};
}

// ------------------------------------------------------- Wi-Fi 前台设置
// 读取本机所有 AP 口的 SSID / 是否设了密码，供「无线设置」表单回填。
// unified 表示「多频合一」：所有 AP 口同名且同密码（密码不对外返回）
function wifi_summary() {
	let cur = uci.cursor();
	cur.load("wireless");
	let ifaces = [];
	let has_key = false;
	let unified = true;
	let first_ssid = null, first_key = null;
	cur.foreach("wireless", "wifi-iface", function(s) {
		if (s.wifiroam_guest == "1" || s.wifiroam_backhaul == "1") return;
		if (s.mode && s.mode != "ap") return;
		let ssid = s.ssid ?? "";
		let key = s.key ?? "";
		push(ifaces, {
			section: s[".name"], device: s.device, ssid: ssid,
			encryption: s.encryption ?? "none",
			band: cur.get("wireless", s.device, "band") ?? "?",
		});
		if (key != "") has_key = true;
		if (first_ssid == null) { first_ssid = ssid; first_key = key; }
		else if (ssid != first_ssid || key != first_key) unified = false;
	});
	let first = ifaces[0];
	// 只显示第一组 SSID，多口不一致时标记出来，避免把不同 SSID 合并成假象
	let mixed = false;
	for (let i in ifaces)
		if (i.ssid != (first?.ssid ?? "")) mixed = true;
	return {
		ssid: first?.ssid ?? "", has_key: has_key, mixed: mixed,
		unified: unified, ifaces: ifaces,
	};
}

// 改本机全部 AP 口的 SSID 与密码。ssids = [{ band, ssid, key }]，同频段的接口取同名同密码。
// 某一项的 key 为空表示该频段只改名称、不动密码。无线重启放在后台：
// 前端请求先返回，避免重启把连接断开导致界面误判失败。
function apply_wifi_local(ssids) {
	let cur = uci.cursor();
	if (!cur.load("wireless")) return { ok: false, error: "commit", count: 0 };
	let n = 0, failed = false;
	function set(sid, key, value) {
		if (!cur.set("wireless", sid, key, value)) failed = true;
	}
	cur.foreach("wireless", "wifi-iface", function(s) {
		if (s.wifiroam_guest == "1" || s.wifiroam_backhaul == "1") return;
		if (s.mode && s.mode != "ap") return;
		let band = cur.get("wireless", s.device, "band") ?? "?";
		let want = null;
		for (let it in ssids)
			if (it.band == band) want = it;
		if (!want) return;
		if (want.ssid != "") {
			// 出厂/中继模式可能把 AP 口甚至射频置为 disabled，且仍是默认
			// SSID：只改 SSID 不会发射，子 AP 等于没广播，终端全留在主 AP。
			// 仅在「原本不是目标 SSID」时顺手启用，避免覆盖用户主动关闭的频段。
			if ((s.ssid ?? "") != want.ssid) {
				if ((s.disabled ?? "0") == "1")
					set(s[".name"], "disabled", "0");
				if (cur.get("wireless", s.device, "disabled") == "1")
					set(s.device, "disabled", "0");
			}
			set(s[".name"], "ssid", want.ssid);
		}
		if (want.key != "") {
			set(s[".name"], "key", want.key);
			// 开放网络加密为 none/空时补上 WPA2，否则设了密码也不生效
			let enc = s.encryption ?? "";
			if (enc == "" || enc == "none")
				set(s[".name"], "encryption", "psk2");
		}
		n++;
	});
	if (!n) return { ok: false, error: "no_ap_iface", count: 0 };
	if (failed || !cur.commit("wireless")) return { ok: false, error: "commit", count: 0 };
	cmd_output("( sleep 2; /sbin/wifi reload >/dev/null 2>&1 ) >/dev/null 2>&1 & echo ok");
	return { ok: true, count: n };
}

// 漫游组里记录的 SSID 必须跟着改名，否则 802.11k/v/r 会因找不到同名 SSID 失效。
// 只展开原先选中的组。同名双频可以拆分，合并时去重，交换名字时只映射一次。
function roam_rename_ssids(pairs) {
	let hit = 0;
	for (let p in pairs)
		if (p.old != "" && p.old != p.new) hit++;
	if (hit == 0) return true;

	let cur = uci.cursor();
	if (!cur.load("wifiroam")) return false;
	let raw = cur.get("wifiroam", "roam", "ssids") ?? [];
	let list = [];
	if (type(raw) == "array") list = raw;
	else if (raw != "") list = [ raw ];

	let out = [];
	for (let s in list) {
		let mapped = false;
		for (let p in pairs) {
			if (p.old != s || !p.new) continue;
			mapped = true;
			if (index(out, p.new) < 0) push(out, p.new);
		}
		if (!mapped && index(out, s) < 0) push(out, s);
	}
	if (join("\n", out) == join("\n", list)) return true;
	return cur.set("wifiroam", "roam", "ssids", out) && cur.commit("wifiroam");
}

// ------------------------------------------------------- 访客网络
// 每台 AP 建一个独立访客子网（172.16.10.0/24）+ 自己的 DHCP + 隔离防火墙区。
// 主AP 保存后把 SSID/密码/限速/时段推给已配对 AP，各 AP 本地落地。
function hhmm_minutes(s) {
	s = trim(s ?? "");
	if (!match(s, /^[0-9]{1,2}:[0-9]{2}$/)) return null;
	let f = split(s, ":");
	let h = int(f[0]), m = int(f[1]);
	if (h < 0 || h > 23 || m < 0 || m > 59) return null;
	return h * 60 + m;
}

function now_minutes() {
	let s = trim(cmd_output("date +%H:%M"));
	return hhmm_minutes(s) ?? 0;
}

function guest_cfg() {
	let cur = uci.cursor();
	cur.load("wifiroam");
	return {
		enabled: cur.get("wifiroam", GUEST_SECTION, "enabled") == "1",
		ssid: cur.get("wifiroam", GUEST_SECTION, "ssid") ?? GUEST_DEFAULT_SSID,
		key: cur.get("wifiroam", GUEST_SECTION, "key") ?? "",
		bandwidth: int(cur.get("wifiroam", GUEST_SECTION, "bandwidth") ?? "0"),
		schedule: cur.get("wifiroam", GUEST_SECTION, "schedule") == "1",
		start: cur.get("wifiroam", GUEST_SECTION, "start") ?? "08:00",
		end: cur.get("wifiroam", GUEST_SECTION, "end") ?? "23:00",
		allow_lan: cur.get("wifiroam", GUEST_SECTION, "allow_lan") == "1",
		ver: int(cur.get("wifiroam", GUEST_SECTION, "config_ver") ?? "0"),
	};
}

// 开放时段判断：start <= end 为当天区间，否则视为跨零点（如 22:00-07:00）
function guest_open_now(cfg) {
	if (!cfg.enabled) return false;
	if (!cfg.schedule) return true;
	let a = hhmm_minutes(cfg.start), b = hhmm_minutes(cfg.end);
	if (a == null || b == null) return true;
	let t = now_minutes();
	if (a <= b) return t >= a && t < b;
	return t >= a || t < b;
}

function guest_summary() {
	let g = guest_cfg();
	let cur = uci.cursor();
	cur.load("wireless");
	let ifaces = [], open = guest_open_now(g);
	cur.foreach("wireless", "wifi-iface", function(s) {
		if (s.wifiroam_guest != "1") return;
		push(ifaces, {
			section: s[".name"], device: s.device,
			band: cur.get("wireless", s.device, "band") ?? "?",
			disabled: s.disabled == "1",
		});
	});
	return {
		role: state.cfg.role,
		enabled: g.enabled, ssid: g.ssid, has_key: g.key != "",
		bandwidth: g.bandwidth,
		schedule: g.schedule, start: g.start, end: g.end,
		allow_lan: g.allow_lan, open: open, ifaces: ifaces,
		last: state.last_guest ?? null,
	};
}

function mask_prefix(m) {
	if (index(m ?? "", ".") < 0) return int(m ?? "24");
	let parts = split(m, ".");
	let bits = 0;
	for (let i = 0; i < 4; i++) {
		let v = int(parts[i] ?? "0");
		for (let b = 7; b >= 0; b--) {
			if (v & (1 << b)) bits++;
			else return bits;
		}
	}
	return bits;
}

// "192.168.0.1" + "255.255.255.0" -> "192.168.0.0/24"
function ipv4_cidr(ipmask, mask) {
	let a = split(ipmask ?? "", "/");
	let ip = a[0];
	let prefix = (a[1] != null && a[1] != "") ? int(a[1]) : mask_prefix(mask ?? "255.255.255.0");
	let host = 32 - prefix;
	if (host < 0) host = 0;
	if (host > 31) host = 31;
	let parts = split(ip, ".");
	let ipint = 0;
	for (let i = 0; i < 4; i++) ipint = (ipint * 256) + int(parts[i] ?? "0");
	let div = 1 << host;
	let net = ipint - (ipint % div);
	let o = [];
	let v = net;
	for (let i = 0; i < 4; i++) { push(o, "" + (v % 256)); v = int(v / 256); }
	return sprintf("%s.%s.%s.%s/%d", o[3], o[2], o[1], o[0], prefix);
}

function guest_lan_info() {
	let cur = uci.cursor();
	cur.load("network");
	/* lan 的 ipaddr 可能是 list（本机即 list ipaddr），get() 会返回数组。
	   注意 get_first 的第二参数是 section 类型（interface）而不是段名，
	   这里统一用 get + 数组取首值最稳妥 */
	let pick = function(v) {
		if (type(v) == "array") return v[0];
		return v;
	};
	let ip = pick(cur.get("network", "lan", "ipaddr"));
	let nm = pick(cur.get("network", "lan", "netmask")) ?? "255.255.255.0";
	// 中继模式的 LAN 由 DHCP 分配。租约尚未就绪时先隔离全部 IPv4，下一轮再更新。
	if (cur.get("network", "lan", "proto") == "dhcp" || !ip) {
		let addr = ubusc.call("network.interface.lan", "status")?.["ipv4-address"]?.[0];
		if (!addr?.address || addr.address == "0.0.0.0" || !addr.mask || addr.mask > 32)
			return { ip: "", cidr: "0.0.0.0/0" };
		ip = addr.address;
		nm = "" + addr.mask;
	}
	let gw = pick(cur.get("network", "lan", "gateway"));
	return {
		cidr: ipv4_cidr(ip, nm),
		ip: split(ip, "/")[0],
		gw: gw != null ? split(gw, "/")[0] : state.self.ip,
	};
}

// 同名 SSID 可能来自其他 VAP。只有带原生访客标记的 AP 才能挂桥、限速。
function guest_netdevs(ssid) {
	let out = [], wifi = wifi_runtime();
	for (let name, ifc in wifi.native)
		if (ifc.guest && ifc.mode == "ap" && (ssid == null || ifc.ssid == ssid)) push(out, name);
	return out;
}

// 把访客 SSID/密码/开关写入本机 wireless；时段外保持 disabled
function guest_write_wireless(cfg) {
	let open = guest_open_now(cfg);
	let wc = uci.cursor();
	wc.load("wireless");
	let keep = {};
	let radios = [];
	wc.foreach("wireless", "wifi-device", function(d) {
		push(radios, d[".name"]);
	});
	for (let rname in radios) {
		let sid = GUEST_SEC_PREFIX + rname;
		keep[sid] = true;
		if (wc.get("wireless", sid) == null)
			wc.set("wireless", sid, "wifi-iface");
		wc.set("wireless", sid, "device", rname);
		wc.set("wireless", sid, "mode", "ap");
		wc.set("wireless", sid, "ssid", cfg.ssid != "" ? cfg.ssid : GUEST_DEFAULT_SSID);
		if (cfg.key != "") {
			wc.set("wireless", sid, "encryption", "psk2");
			wc.set("wireless", sid, "key", cfg.key);
		} else {
			wc.set("wireless", sid, "encryption", "none");
			wc.delete("wireless", sid, "key");
		}
		wc.set("wireless", sid, "network", GUEST_IFACE);
		wc.set("wireless", sid, "wifiroam_guest", "1");
		wc.set("wireless", sid, "disabled", (cfg.enabled && open) ? "0" : "1");
	}
	let stale = [];
	wc.foreach("wireless", "wifi-iface", function(s) {
		if (s.wifiroam_guest != "1") return;
		if (!keep[s[".name"]]) push(stale, s[".name"]);
	});
	for (let sid in stale) wc.delete("wireless", sid);
	wc.commit("wireless");
	return open;
}

// 关闭访客网络时删除残留的桥/接口/DHCP/防火墙段（nft 与 tc 由 after_reload 清理）
function guest_remove_infra() {
	let nc = uci.cursor();
	nc.load("network");
	nc.delete("network", GUEST_IFACE);
	nc.delete("network", GUEST_DEV);
	nc.commit("network");

	let dc = uci.cursor();
	dc.load("dhcp");
	dc.delete("dhcp", GUEST_IFACE);
	dc.commit("dhcp");

	let fc = uci.cursor();
	fc.load("firewall");
	fc.foreach("firewall", "zone", function(z) {
		if (z.name == "guest" && z.network == GUEST_IFACE)
			fc.delete("firewall", z[".name"]);
	});
	fc.delete("firewall", GUEST_ZONE);
	for (let r in [ "wifiroam_guest_dhcp", "wifiroam_guest_dns_u", "wifiroam_guest_dns_t",
	                GUEST_FWD_WAN, GUEST_FWD_LAN, GUEST_SNAT ])
		fc.delete("firewall", r);
	fc.commit("firewall");
}

// 访客桥 / 接口 / DHCP / 防火墙。桥本身固定 br-guest，端口由 guest_port_sync 填。
function guest_write_infra(cfg) {
	let nc = uci.cursor();
	nc.load("network");
	if (nc.get("network", GUEST_DEV) == null)
		nc.set("network", GUEST_DEV, "device");
	nc.set("network", GUEST_DEV, "type", "bridge");
	nc.set("network", GUEST_DEV, "name", GUEST_BRIDGE);
	if (nc.get("network", GUEST_IFACE) == null)
		nc.set("network", GUEST_IFACE, "interface");
	nc.set("network", GUEST_IFACE, "proto", "static");
	nc.set("network", GUEST_IFACE, "device", GUEST_BRIDGE);
	nc.set("network", GUEST_IFACE, "ipaddr", GUEST_IP);
	nc.set("network", GUEST_IFACE, "netmask", "255.255.255.0");
	nc.commit("network");

	let dc = uci.cursor();
	dc.load("dhcp");
	if (dc.get("dhcp", GUEST_IFACE) == null)
		dc.set("dhcp", GUEST_IFACE, "dhcp");
	dc.set("dhcp", GUEST_IFACE, "interface", GUEST_IFACE);
	dc.set("dhcp", GUEST_IFACE, "start", "10");
	dc.set("dhcp", GUEST_IFACE, "limit", "100");
	dc.set("dhcp", GUEST_IFACE, "leasetime", "12h");
	/* 本机 dnsmasq 的 dhcpv4/dhcpv6 默认值是 disabled，不显式置 server 就不出 dhcp-range。
	   访客只有 IPv4，DHCPv6/RA 全部关闭。force 跳过 br-guest 上的 udhcpc 探测。 */
	dc.set("dhcp", GUEST_IFACE, "dhcpv4", "server");
	dc.set("dhcp", GUEST_IFACE, "dhcpv6", "disabled");
	dc.set("dhcp", GUEST_IFACE, "force", "1");
	dc.commit("dhcp");

	let fc = uci.cursor();
	fc.load("firewall");
	let zsec = null;
	fc.foreach("firewall", "zone", function(z) {
		if (z.name == "guest" && zsec == null) zsec = z[".name"];
	});
	if (zsec == null) { zsec = GUEST_ZONE; fc.set("firewall", zsec, "zone"); }
	fc.set("firewall", zsec, "name", "guest");
	/* 访客区只用 device 定义，不能写 network / subnet：
	   1) 写 network 时 fw4 会把访客物理设备（br-guest / phy*-ap1）自动加进
	      flowtable，流量被（硬件）卸载后绕过 qdisc，限速失效；
	   2) 写 subnet 时 fw4 会给 input 链加 "ip saddr 172.16.10.0/24" 条件，
	      DHCPDISCOVER 的源地址是 0.0.0.0，匹配不上就进不了 input_guest，
	      DHCP 放行规则不生效，访客拿不到 IP。
	   只写 device 时 related_physdevs / related_subnets 都为空，不会进
	   flowtable、也不带 saddr；NAT 由 srcnat_wan 的全局 masq 处理。 */
	fc.delete("firewall", zsec, "network");
	fc.delete("firewall", zsec, "subnet");
	fc.set("firewall", zsec, "device", GUEST_BRIDGE);
	fc.set("firewall", zsec, "input", "REJECT");
	fc.set("firewall", zsec, "output", "ACCEPT");
	fc.set("firewall", zsec, "forward", "REJECT");

	// input 默认 REJECT，只放行访客自己需要的 DHCP 与 DNS
	let rules = [
		{ sec: "wifiroam_guest_dhcp",    proto: "udp", port: "67" },
		{ sec: "wifiroam_guest_dns_u",   proto: "udp", port: "53" },
		{ sec: "wifiroam_guest_dns_t",   proto: "tcp", port: "53" },
	];
	for (let r in rules) {
		if (fc.get("firewall", r.sec) == null) fc.set("firewall", r.sec, "rule");
		fc.set("firewall", r.sec, "name", r.sec);
		fc.set("firewall", r.sec, "src", "guest");
		fc.set("firewall", r.sec, "proto", r.proto);
		fc.set("firewall", r.sec, "dest_port", r.port);
		fc.set("firewall", r.sec, "target", "ACCEPT");
		fc.set("firewall", r.sec, "family", "ipv4");
		fc.set("firewall", r.sec, "enabled", "1");
	}

	let is_sap = state.cfg.role == "sap";
	/* 主AP 走 wan 出口；子AP 是二层桥接 AP，没有自己的 wan，改由
	   guest→lan 转发 + SNAT。不用的 forwarding 直接删除，避免 fw4 每次
	   reload 报「section is disabled」 */
	if (!is_sap) {
		if (fc.get("firewall", GUEST_FWD_WAN) == null)
			fc.set("firewall", GUEST_FWD_WAN, "forwarding");
		fc.set("firewall", GUEST_FWD_WAN, "src", "guest");
		fc.set("firewall", GUEST_FWD_WAN, "dest", "wan");
		fc.set("firewall", GUEST_FWD_WAN, "enabled", "1");
	} else {
		fc.delete("firewall", GUEST_FWD_WAN);
	}

	if (is_sap || cfg.allow_lan) {
		if (fc.get("firewall", GUEST_FWD_LAN) == null)
			fc.set("firewall", GUEST_FWD_LAN, "forwarding");
		fc.set("firewall", GUEST_FWD_LAN, "src", "guest");
		fc.set("firewall", GUEST_FWD_LAN, "dest", "lan");
		fc.set("firewall", GUEST_FWD_LAN, "enabled", "1");
	} else {
		fc.delete("firewall", GUEST_FWD_LAN);
	}

	// 子AP 的“外网”其实走 lan 桥到主AP，必须放行 guest→lan 并做 SNAT，
	// 否则主AP 没有访客子网的回程路由。
	// 不能用 uci 的 nat 段：fw4 按出接口归 zone，src=guest 的规则只会出现在
	// "oifname br-guest" 的 srcnat_guest 链里，反而会把去访客的下行包 SNAT 掉。
	// SNAT 改由 guest_nft_apply 写在自建表（oifname 为 lan 侧）。
	fc.delete("firewall", GUEST_SNAT);
	fc.commit("firewall");
}

// 独立 nft 表做访客→内网的兜底拦截（fw4 的 accept 规则之前生效）。
// 允许访客访问内网资源时整表删除。
// 注意：本机 nft 的 -f 文件模式不能解析 table/chain 声明，必须先建表与链。
function guest_nft_apply(cfg) {
	let info = cfg.enabled ? guest_lan_info() : { ip: "", cidr: "" };
	let snat_ip = info.ip;
	let sig = (cfg.enabled ? "1" : "0") + "|" + (cfg.allow_lan ? "1" : "0") + "|" +
	          (state.cfg.role ?? "") + "|" + snat_ip + "|" + info.cidr;
	if (sig == state._guest_nft_sig) return;
	state._guest_nft_sig = sig;

	cmd_output(sprintf("nft delete table inet %s 2>/dev/null", GUEST_NFT_TABLE));
	if (!cfg.enabled) return;
	cmd_output(sprintf("nft add table inet %s 2>/dev/null", GUEST_NFT_TABLE));

	/* 子AP 没有独立 wan：访客流量经 br-lan 送主AP，必须在本机 SNAT 成 lan
	   地址，主AP 才能把回包按访客子网送回。fw4 的 nat 段按出接口归 zone，
	   覆盖不到这个方向，所以放在自建表里做。 */
	if (state.cfg.role == "sap" && snat_ip != "") {
		cmd_output(sprintf(
			"nft add chain inet %s nat '{ type nat hook postrouting priority srcnat; policy accept; }' 2>/dev/null",
			GUEST_NFT_TABLE));
		cmd_output(sprintf("nft add rule inet %s nat ip saddr %s oifname %s snat ip to %s 2>/dev/null",
			GUEST_NFT_TABLE, GUEST_NET, state.brdev, snat_ip));
	}

	if (cfg.allow_lan) return;
	/* 链名不能用 fwd：nft 把 fwd 当保留字，会报 unexpected fwd */
	cmd_output(sprintf(
		"nft add chain inet %s guard '{ type filter hook forward priority -20; policy accept; }' 2>/dev/null",
		GUEST_NFT_TABLE));
	cmd_output(sprintf("nft add rule inet %s guard iifname %s ip daddr %s drop 2>/dev/null",
		GUEST_NFT_TABLE, GUEST_BRIDGE, info.cidr));
}

function guest_client_ips() {
	let out = [], seen = {};
	let netprefix = split(GUEST_NET, "/")[0];
	netprefix = substr(netprefix, 0, length(netprefix) - length(split(netprefix, ".")[3]) - 1) + ".";
	let data = fs.readfile("/tmp/dhcp.leases") ?? "";
	for (let line in split(data, "\n")) {
		let f = split(trim(line), " ");
		if (length(f) < 4) continue;
		let ip = f[2];
		if (index(ip, netprefix) != 0 || ip == GUEST_IP || seen[ip]) continue;
		seen[ip] = true; push(out, ip);
	}
	let neigh = cmd_output("ip neigh show dev " + GUEST_BRIDGE + " 2>/dev/null");
	for (let line in split(neigh, "\n")) {
		let m = match(line, /^([0-9.]+)\s/);
		if (!m) continue;
		let ip = m[1];
		if (index(ip, netprefix) != 0 || ip == GUEST_IP || seen[ip]) continue;
		seen[ip] = true; push(out, ip);
	}
	return out;
}

// 清理已不需要 qdisc 的访客 netdev；桥上的旧 qdisc 一并删除（历史版本挂在桥上）
function guest_tc_cleanup(keep) {
	// reload 后原接口名可能已分配给别的 VAP，清旧规则也要重新核对。
	let owned = length(state.guest_tc_devs) ? guest_netdevs(null) : [];
	for (let d in state.guest_tc_devs) {
		if (index(owned, d) < 0 || (keep != null && index(keep, d) >= 0)) continue;
		cmd_output("tc qdisc del dev " + d + " root 2>/dev/null");
	}
	cmd_output("tc qdisc del dev " + GUEST_BRIDGE + " root 2>/dev/null");
	state.guest_tc_devs = keep ?? [];
}

// 每台访客设备下行限速：qdisc 必须挂在具体的访客 netdev 上。
// 挂在 br-guest 上的方案实测无效——桥转发（br_dev_xmit）发出的报文不经过
// 桥设备自身的根 qdisc，桥端口才是真正的出队点，所以限制完全不生效。
function guest_tc_apply(cfg) {
	let bw = cfg.bandwidth ?? 0;
	let ports = (cfg.enabled && bw > 0) ? guest_netdevs(cfg.ssid) : [];

	if (length(ports) == 0) {
		// 关闭/时段外/无线还没起来：清掉旧规则，等下一轮再建
		if (length(state.guest_tc_devs) > 0 ||
		    match(cmd_output("tc qdisc show dev " + GUEST_BRIDGE + " 2>/dev/null"), /htb/)) {
			state.guest_tc_sig = "";
			guest_tc_cleanup([]);
		}
		return;
	}

	let ips = guest_client_ips();
	let sig = "" + bw;
	for (let p in ports) sig += "|d" + p;
	for (let ip in ips) sig += "|" + ip;

	let have = true;
	for (let p in ports) {
		if (index(cmd_output("tc qdisc show dev " + p + " 2>/dev/null"), "htb") < 0) {
			have = false;
			break;
		}
	}
	if (sig == state.guest_tc_sig && have) return;
	state.guest_tc_sig = sig;
	guest_tc_cleanup(ports);

	for (let p in ports) {
		cmd_output(sprintf("tc qdisc add dev %s root handle 1: htb default 20 2>/dev/null", p));
		// 默认类同样按限速值：拿不到终端 IP（静态 IP、租约未落盘、刚入网）时
		// 流量会落到这里，若仍给 2Gbit 就等于完全不限
		cmd_output(sprintf("tc class add dev %s parent 1: classid 1:20 htb rate %dkbit ceil %dkbit 2>/dev/null",
			p, bw * 1000, bw * 1000));
		let i = 20;
		for (let ip in ips) {
			i++;
			let cid = "1:" + i;
			cmd_output(sprintf("tc class add dev %s parent 1: classid %s htb rate %dkbit ceil %dkbit 2>/dev/null",
				p, cid, bw * 1000, bw * 1000));
			cmd_output(sprintf("tc filter add dev %s parent 1: protocol ip prio 1 u32 match ip dst %s/32 flowid %s 2>/dev/null",
				p, ip, cid));
		}
	}
}

// 无线重启后 netdev 才会出现，等 netifd 给出访客口映射再挂到 br-guest
guest_port_sync = function(cfg, cb, tries, generation) {
	if (generation != state.guest_generation) return;
	tries = tries ?? 0;
	let open = guest_open_now(cfg);
	if (!cfg.enabled) {
		let nc = uci.cursor();
		nc.load("network");
		nc.delete("network", GUEST_DEV);
		nc.commit("network");
		if (cb) cb();
		return;
	}
	let ports = (cfg.enabled && open) ? guest_netdevs(cfg.ssid) : [];
	if (length(ports) == 0 && cfg.enabled && open && tries < 10) {
		later(1000, function() { guest_port_sync(cfg, cb, tries + 1, generation); });
		return;
	}
	let nc = uci.cursor();
	nc.load("network");
	if (nc.get("network", GUEST_DEV) == null)
		nc.set("network", GUEST_DEV, "device");
	nc.set("network", GUEST_DEV, "type", "bridge");
	nc.set("network", GUEST_DEV, "name", GUEST_BRIDGE);
	if (length(ports) > 0)
		nc.set("network", GUEST_DEV, "ports", ports);
	else
		nc.delete("network", GUEST_DEV, "ports");
	nc.commit("network");
	if (cb) cb();
};

guest_after_reload = function(cfg, generation) {
	if (generation != state.guest_generation) return;
	uloop.process("/etc/init.d/dnsmasq", [ "reload" ], null,
		function() {});
	uloop.process("/etc/init.d/firewall", [ "reload" ], null, function() {
		if (generation != state.guest_generation) return;
		guest_nft_apply(cfg);
		state.guest_tc_sig = "";
		guest_tc_apply(cfg);
	});
};

// 保存或定时切换可在上轮等待网卡时发生。只让最新一轮补写桥端口和规则。
function guest_reload(cfg) {
	let generation = state.guest_generation = (state.guest_generation ?? 0) + 1;
	uloop.process("/sbin/wifi", [ "reload" ], null, function(res) {
		log("guest wifi reload rc=" + res);
		guest_port_sync(cfg, function() {
			uloop.process("/etc/init.d/network", [ "reload" ], null, function() {
				guest_after_reload(cfg, generation);
			});
		}, 0, generation);
	});
}

// 本机落地：写 wireless / network / dhcp / firewall，再异步重启无线并补齐桥端口
apply_guest_local = function(cfg) {
	state.guest_open = guest_open_now(cfg);
	guest_write_wireless(cfg);
	if (cfg.enabled)
		guest_write_infra(cfg);
	else
		guest_remove_infra();

	uloop.process("/etc/init.d/network", [ "reload" ], null, function() {});
	guest_reload(cfg);
	return { ok: true };
};

// 校验并写入本机 wifiroam.guest（主AP/子AP 都走这里）
guest_save_local = function(g) {
	let enabled = g.enabled ? true : false;
	let ssid = trim(g.ssid ?? "");
	let key = g.open ? "" : (g.key ?? "");
	let start = trim(g.start ?? "08:00");
	let end = trim(g.end ?? "23:00");
	if (enabled && (length(ssid) < 1 || length(ssid) > 32)) return false;
	if (key != "" && (length(key) < 8 || length(key) > 64)) return false;
	if (hhmm_minutes(start) == null || hhmm_minutes(end) == null) return false;

	let cur = uci.cursor();
	cur.load("wifiroam");
	if (cur.get("wifiroam", GUEST_SECTION) == null)
		cur.set("wifiroam", GUEST_SECTION, "guest");
	cur.set("wifiroam", GUEST_SECTION, "enabled", enabled ? "1" : "0");
	cur.set("wifiroam", GUEST_SECTION, "ssid",
		ssid != "" ? ssid : GUEST_DEFAULT_SSID);
	cur.set("wifiroam", GUEST_SECTION, "key", key);
	cur.set("wifiroam", GUEST_SECTION, "bandwidth", "" + int(g.bandwidth ?? 0));
	cur.set("wifiroam", GUEST_SECTION, "schedule", g.schedule ? "1" : "0");
	cur.set("wifiroam", GUEST_SECTION, "start", start);
	cur.set("wifiroam", GUEST_SECTION, "end", end);
	cur.set("wifiroam", GUEST_SECTION, "allow_lan", g.allow_lan ? "1" : "0");
	return cur.set("wifiroam", GUEST_SECTION, "config_ver", "" + int(g.ver ?? 0)) && cur.commit("wifiroam");
};

// 定时检查开放时段；只在跨过边界时重启无线。限速规则每轮同步一次
guest_tick = function() {
	if (state.cfg.role == "unconfigured") return;
	let g = guest_cfg();
	if (!g.enabled) {
		state.guest_open = false;
		state.guest_tc_sig = "";
		guest_nft_apply(g);
		return;
	}
	/* 旧版本访客区用 option network / subnet 定义（会让 vif 进 flowtable、
	   并给 DHCP 加上 saddr 限制），子AP 还留着无效的 uci nat 段；
	   进程升级后做一次性迁移 */
	if (state._guest_zone_migrated != true) {
		let mc = uci.cursor();
		mc.load("firewall");
		state._guest_zone_migrated = true;
		if (mc.get("firewall", GUEST_ZONE, "network") != null ||
		    mc.get("firewall", GUEST_ZONE, "subnet") != null ||
		    (state.cfg.role == "sap" && mc.get("firewall", GUEST_SNAT) != null)) {
			guest_write_infra(g);
			cmd_output("/etc/init.d/firewall reload 2>/dev/null");
			state._guest_nft_sig = "";
		}
	}
	/* 进程重启后内核里的 nft 表可能丢失（设备重启），按需补建/清理 */
	guest_nft_apply(g);
	let open = guest_open_now(g);
	if (open === state.guest_open) { guest_tc_apply(g); return; }

	// 首轮也要比对落盘状态，关机期间可能已经跨过开放时段边界。
	let wc = uci.cursor();
	if (!wc.load("wireless")) return;
	let changed = false, failed = false;
	wc.foreach("wireless", "wifi-iface", function(s) {
		if (s.wifiroam_guest != "1") return;
		if ((s.disabled != "1") == open) return;
		changed = true;
		if (!wc.set("wireless", s[".name"], "disabled", open ? "0" : "1")) failed = true;
	});
	if (failed || (changed && !wc.commit("wireless"))) return;
	state.guest_open = open;
	if (!changed) { guest_tc_apply(g); return; }
	push_event("guest_schedule", "", open ? "open" : "closed");
	guest_reload(g);
};

// ------------------------------------------------------- client collection
function freq_band(f) {
	if (!f) return null;
	if (f < 3000) return "2g";
	if (f < 5900) return "5g";
	return "6g";
}

function parse_leases() {
	let out = {};
	let data = fs.readfile("/tmp/dhcp.leases");
	if (!data) return out;
	for (let line in split(data, "\n")) {
		let f = split(trim(line), " ");
		if (length(f) < 4) continue;
		let mn = macnorm(f[1]);
		if (length(mn) != 12) continue;
		out[mn] = {
			ip: f[2], hostname: f[3] != "*" ? f[3] : null,
			expires: int(f[0]) ?? 0,
			clientid: length(f) >= 5 && f[4] != "*" ? f[4] : null,
		};
	}
	return out;
}

function parse_neigh() {
	let out = {};
	let data = cmd_output(`ip neigh show dev ${state.brdev} 2>/dev/null`);
	for (let line in split(data, "\n")) {
		let f = split(trim(line), " ");
		if (length(f) < 3) continue;
		let ip = f[0];
		let mac = field_after(f, "lladdr");
		let st = f[length(f) - 1];
		if (!mac || index(ip, ":") >= 0) continue;      // ipv4 only
		if (st == "FAILED" || st == "INCOMPLETE") continue;
		out[macnorm(mac)] = { ip };
	}
	return out;
}

// CAP 下发的终端名称表：SAP 上没有 DHCP 服务，/tmp/dhcp.leases 为空，
// 只能由 CAP 把租约里的主机名/IP 同步过来，子 AP 拓扑才能显示名称
function client_names() {
	let out = {}, now = time();
	for (let mn, n in parse_neigh())
		out[mn] = { ip: n.ip };
	for (let mn, l in parse_leases())
		if (!l.expires || l.expires > now) out[mn] = { hostname: l.hostname, ip: l.ip };
	return out;
}

// brctl showstp 输出 "lan6 (7)"：端口号 → 接口名。
// ImmortalWrt 默认不装 iproute2 的 bridge 命令，只能走 brctl 读 MAC 表。
function bridge_port_names() {
	let map = {};
	let data = cmd_output(`brctl showstp ${state.brdev} 2>/dev/null`);
	for (let line in split(data, "\n")) {
		// ucode 的 POSIX 正则在否定字符组里把 \s 当成字母 s，漏掉 wr-wds 和 wr-wds.staN。
		let m = match(trim(line), /^([a-zA-Z0-9_.-]+)[ \t]+\(([0-9]+)\)/);
		if (m) map[m[2]] = m[1];
	}
	return map;
}

function parse_fdb() {
	let out = {};
	let data = cmd_output(`bridge fdb show br ${state.brdev} 2>/dev/null`);
	if (data != "") {
		for (let line in split(data, "\n")) {
			let f = split(trim(line), " ");
			if (length(f) < 3) continue;
			let mn = macnorm(f[0]);
			if (length(mn) != 12) continue;
			if (index(f, "self") >= 0 || index(f, "permanent") >= 0) continue;
			let port = field_after(f, "dev");
			if (!port) continue;
			out[mn] = port;
		}
		return out;
	}

	let pnames = bridge_port_names();
	data = cmd_output(`brctl showmacs ${state.brdev} 2>/dev/null`);
	// brctl 的列分隔符是 TAB（且年龄列前有额外空格），必须按任意空白分割
	for (let line in split(data, "\n")) {
		let f = split(trim(line), /[ \t]+/);
		if (length(f) < 3) continue;
		let mn = macnorm(f[1]);
		if (length(mn) != 12) continue;
		if (f[2] == "yes") continue;   // 网桥自身接口 MAC
		out[mn] = pnames[f[0]] ?? f[0];
	}
	return out;
}

// 控制通道可能已被双路环流阻塞，回切不等下一次 report 回执。
// 检查本地 FDB 和消费其结果必须在同一个定时器回调中完成。
let wd_nudge_at = 0;
function wds_fdb_refresh() {
	if (wd.phase == "verifying") {
		// 无线 STA 已经拆掉，控制通道走有线。把 10 秒一次的 report 提前到 4 秒，
		// 插线后不必再等一个 report 周期才确认有线路径真的能通。
		let now = wds_now();
		if (!wd_wire.verified && state.link?.authed && sap_report && now - wd_nudge_at >= 4) {
			wd_nudge_at = now;
			sap_report();
		}
		return;
	}
	if (wd.phase != "isolating" && wd.phase != "connecting" &&
	    wd.phase != "online" && wd.phase != "reconnecting") return;
	let capmac = macnorm(state.link?.cap_mac ?? state.cfg.cap_mac ?? "");
	if (capmac == "") return;
	let b = wds_bridge(wds_cursor());
	if (type(b?.wr_wds_ports) != "array") return;
	for (let p in b.wr_wds_ports) {
		if (!wds_front_port(b, p)) continue;
		let port = parse_fdb()[capmac];
		if (port && wds_front_port(b, port)) wds_fdb_note(port);
		return;
	}
}

function wds_poll() {
	wds_fdb_refresh();
	wds_tick();
}

// The CAP's MAC in the bridge FDB establishes direction, not adjacency. Only
// accept a single recent LLDP chassis on that same active Ethernet port. An
// unmanaged switch, missing lldpd or ambiguous advertisements stay unknown.
function topology_wired_neighbor(port, text) {
	let prefix = "lldp." + port + ".", chassis = null, recent = false;
	for (let line in split(text, "\n")) {
		if (index(line, prefix) != 0) continue;
		let entry = substr(line, length(prefix));
		if (index(entry, "chassis.mac=") == 0) {
			if (chassis) return null;
			chassis = trim(substr(entry, 12));
		} else if (index(entry, "age=") == 0) {
			let age = match(entry, /^age=0 days?,\s*00:00:([0-9][0-9])$/);
			if (recent || !age || int(age[1]) > PEER_TTL) return null;
			recent = true;
		}
	}
	return recent ? chassis : null;
}

function relay_counter(path) {
	let value = trim(fs.readfile(path) ?? "");
	return match(value, /^[0-9]+$/) ? int(value) : null;
}

// Never use aggregate bridge traffic. The member's monotonic clock measures
// the sample interval even when report delivery to the CAP is delayed.
function relay_counters(u, port) {
	if (!port || !match(port, /^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/)) return;
	let base = `/sys/class/net/${port}`;
	if (fs.access(base + "/bridge")) return;
	u.iface = port;
	u.sample_s = self_uptime();
	u.ifindex = relay_counter(base + "/ifindex");
	u.rx_bytes = relay_counter(base + "/statistics/rx_bytes");
	u.tx_bytes = relay_counter(base + "/statistics/tx_bytes");
	if (u.type == "wired") {
		u.speed = relay_counter(base + "/speed");
		u.duplex = trim(fs.readfile(base + "/duplex") ?? "");
	}
}

function topology_wired_report(u, cap) {
	if (u?.type != "wired" || u.port != state.brdev || !cap) return;
	let port = parse_fdb()[macnorm(cap)];
	if (!port || !match(port, /^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$/) ||
	    !fs.access(`/sys/class/net/${state.brdev}/brif/${port}`) ||
	    fs.access(`/sys/class/net/${port}/phy80211`) || wds_carrier(port) != "1") return;
	relay_counters(u, port);
	if (!fs.access("/usr/sbin/lldpcli")) return;
	let addr = topology_wired_neighbor(port, cmd_output("/usr/sbin/lldpcli -f keyvalue show neighbors 2>/dev/null"));
	if (addr) { u.lldp_chassis = addr; u.lldp_port = port; }
}

// 各站点的累计字节数（iw station dump）：用于由两次采样差分出实时上下行速率。
// hostapd 的 get_clients 只给信号/协商速率，没有字节计数，故单独取一次。
function station_bytes(ifname) {
	let now = time();
	let cache = state.bytes_cache[ifname];
	if (cache && now - cache.ts <= 1) return cache.map;

	let out = {};
	let data = cmd_output(`iw dev ${ifname} station dump 2>/dev/null`);
	let mac = null, rx = 0, tx = 0, signal = null;

	for (let line in split(data, "\n")) {
		let t = trim(line);
		if (substr(t, 0, 8) == "Station ") {
			if (mac) out[mac] = { rx, tx, signal };
			mac = macnorm(substr(t, 8, 17));
			rx = 0; tx = 0; signal = null;
		}
		else if (mac && substr(t, 0, 7) == "signal:") {
			let m = match(t, /^signal:\s*(-[0-9]+)/);
			if (m) signal = int(m[1]);
		}
		else if (mac && substr(t, 0, 9) == "rx bytes:") {
			rx = int(trim(substr(t, 9))) ?? 0;
		}
		else if (mac && substr(t, 0, 9) == "tx bytes:") {
			tx = int(trim(substr(t, 9))) ?? 0;
		}
	}
	if (mac) out[mac] = { rx, tx, signal };

	state.bytes_cache[ifname] = { ts: now, map: out };
	return out;
}

// 只观察受管 WDS 的 per-station 桥口和实际转发中的有线口。
function wds_fdb_diag_port(port, wifi) {
	if (!port || wifi.blocked[port]) return "";
	let portMatch = match(port, /^(wr-(wds|relay))\.sta[0-9]+$/);
	if (portMatch) {
		let name = portMatch[1], ap = wifi.native[name];
		if (wifi.blocked[name] || !ap?.up || !ap.backhaul || ap.section != (name == "wr-relay" ? "wr_relay" : WDS_ID) ||
		    (ap.mode != "ap" && ap.mode != "ap-wds")) return "";
		let path = `/sys/class/net/br-lan/brif/${port}`;
		if (!fs.access(path) || trim(fs.readfile(path + "/state") ?? "") != "3") return "";
		return "wds:" + port;
	}
	return !wifi.native[port] && wds_physical_port(port, true) ? "lan:" + port : "";
}

// 复用终端扫描的 FDB，不改变终端归属，也不把桥口变化当成无线漫游。
function wds_fdb_diagnose(fdb, wifi) {
	if (state.cfg.role != "cap") { wds_fdb_diag.seen = {}; return; }
	if (type(fdb) != "object") fdb = {};
	let now = time(), seen = wds_fdb_diag.seen, known = {}, self = macnorm(state.self.mac);
	if (self) known[self] = self;
	for (let mn in keys(state.self.ifaces ?? {})) known[macnorm(mn)] = self;
	for (let mn, peer in state.peers) {
		if (!peer.authed || peer.info_at == null || now < peer.info_at || now - peer.info_at > PEER_TTL) continue;
		let id = macnorm(mn);
		known[id] = id;
		for (let iface in keys(peer.info?.ifaces ?? {})) known[macnorm(iface)] = id;
	}
	for (let mn, d in state.discovered) {
		if (d.last_seen == null || now < d.last_seen || now - d.last_seen > DISCOVER_TTL) continue;
		let id = macnorm(mn);
		known[id] ??= id;
	}
	let next = {}, ports = {}, count = 0;
	for (let mn, port in fdb) {
		if (count >= 256) break;
		if (type(port) != "string" || mn == "000000000000" || !match(mn, /^[0-9a-f][02468ace][0-9a-f]{10}$/)) continue;
		ports[port] ??= wds_fdb_diag_port(port, wifi);
		let where = ports[port];
		if (!where) continue;
		count++;
		let e = seen[mn];
		if (!e || now < e.last_seen || now - e.last_seen > 120) {
			next[mn] = { port: where, last_seen: now, pending: "", moves: [], logged: null };
			continue;
		}
		next[mn] = e;
		let elapsed = now - e.last_seen;
		e.last_seen = now;
		while (length(e.moves) && now - e.moves[0] > 60) shift(e.moves);
		if (e.port == where) { e.pending = ""; continue; }
		if (e.pending != where || elapsed > 15) { e.pending = where; continue; }
		if (!elapsed) continue;
		let old = e.port;
		e.port = where; e.pending = "";
		push(e.moves, now);
		if (e.logged == null || now - e.logged >= 15) {
			let label = known[mn] ? "AP " + maccolon(known[mn]) : "client " + maccolon(mn);
			log("WDS FDB: " + label + " bridge port " + old + " -> " + where +
			    " (" + length(e.moves) + " moves/60s)");
			e.logged = now;
		}
	}
	// 缺失、脱桥或非转发的样本打断二次确认。只保留尚未过期的历史归属。
	for (let mn, e in seen) {
		if (count >= 256) break;
		if (next[mn] || now < e.last_seen || now - e.last_seen > 120) continue;
		e.pending = "";
		next[mn] = e;
		count++;
	}
	wds_fdb_diag.seen = next;
}

// ------------------------------------------------- local client inventory

function local_clients() {
	let clients = {};
	let now = time();

	// AP 自身接口 MAC（含 STA 上联口）不是终端：对端 AP 的 STA 口会在
	// 本机 hostapd 客户端表里出现，若不排除会与 AP 节点重复计数
	let excl = {};
	for (let m in keys(state.self.ifaces ?? {})) excl[m] = true;
	for (let pmn, p in state.peers)
		for (let m in keys(p.info?.ifaces ?? {})) excl[m] = true;
	// 另一台 SAP 可能收不到 UDP hello，不能把 CAP 名册中的桥地址当终端。
	if (state.cfg.role == "sap" && state.link?.authed && now >= state.link.last_pong && now - state.link.last_pong <= PEER_TTL)
		for (let a in state.roster?.aps ?? []) if (a?.id) excl[macnorm(a.id)] = true;

	// wireless stations via hostapd ubus
	let wifi = wifi_runtime();
	let ifmap = wifi.native;
	let wds_ap = ifmap["wr-wds"];
	let wds_backhaul = !!wds_ap && wds_ap.section == WDS_ID && wds_ap.backhaul;
	let wds_base_ap = wds_backhaul && (wds_ap.mode == "ap" || wds_ap.mode == "ap-wds");
	let relay = ifmap["wr-relay"];
	let relay_ap = relay?.backhaul && relay.section == "wr_relay" && (relay.mode == "ap" || relay.mode == "ap-wds");
	// hostapd ubus 对象名为 hostapd.<ifname>；ubus list(pattern) 在本平台
	// 返回签名表而非名称，故按 ifname 直接拼装
	// 专用回程 BSS 的 hostapd station 是远端 SAP 的 STA，不是本地终端。
	// 热关联后远端 MAC 可能尚未进入 peers.info；同时排除其关联 MAC，
	// 避免本机 FDB 暂时记录时又把它作为有线终端加回来。
	for (let base in ["wr-wds", "wr-relay"]) {
		if (!(base == "wr-wds" ? wds_base_ap : relay_ap)) continue;
		let res = ubusc.call("hostapd." + base, "get_clients");
		for (let mac in keys(res?.clients ?? {})) excl[macnorm(mac)] = true;
	}
	for (let ifname in keys(ifmap)) {
		if ((wds_backhaul && ifname == "wr-wds") || (relay_ap && ifname == "wr-relay")) continue;
		if (ifmap[ifname].mode && ifmap[ifname].mode != "ap" && ifmap[ifname].mode != "ap-wds") continue;
		let res = ubusc.call("hostapd." + ifname, "get_clients");
		if (!res?.clients) continue;
		let bytes = station_bytes(ifname);
		for (let mac, ci in res.clients) {
			let mn = macnorm(mac);
			if (excl[mn]) continue;   // AP 自身接口，不是终端
			clients[mn] = {
				mac: uc(mac), type: "wifi", ifname,
				ssid: ifmap[ifname]?.ssid,
				band: ifmap[ifname]?.band ?? freq_band(res.freq),
				rssi: ci.signal < 0 && ci.signal >= -126 ? ci.signal : (bytes[mn]?.signal ?? null),
				connected_time: ci.connected_time ?? null,
				// hostapd 上报的 rate 单位是 100 kbit/s（驱动速率 ×100），
				// 除以 100000 换算为 Mbps（如 7220000 -> 72.2 Mbps）；
				// 注意 ucode 整数相除会截断，必须用浮点字面量
				tx_rate: ci.rate?.tx != null ? ci.rate.tx / 100000.0 : null,
				rx_rate: ci.rate?.rx != null ? ci.rate.rx / 100000.0 : null,
				// 实时速率（Mbps）：由站点字节计数两次采样差分得到。
				// rx_speed = 终端 → AP（终端发送），tx_speed = AP → 终端（终端接收）
				rx_speed: null, tx_speed: null,
			};

			let b = bytes[mn];
			if (!b) continue;

			let prev = state.client_bytes[mn];
			if (prev && now > prev.ts) {
				let dt = now - prev.ts;
				// 计数回退（终端重连/计数器复位）时本轮不出速率。
				// 关键：ucode 整数相除会截断（全 int 运算时 <1Mbps 的速率
				// 全被截成 0），必须用浮点字面量 8.0 提升精度
				if (b.rx >= prev.rx)
					clients[mn].rx_speed = (b.rx - prev.rx) * 8.0 / dt / 1000000;
				if (b.tx >= prev.tx)
					clients[mn].tx_speed = (b.tx - prev.tx) * 8.0 / dt / 1000000;
			}
			state.client_bytes[mn] = { ts: now, rx: b.rx, tx: b.tx };
		}
	}

	// ip/hostname enrichment + wired clients
	let leases = parse_leases();
	let neigh = parse_neigh();
	let fdb = parse_fdb();
	wds_fdb_diagnose(fdb, wifi);

	for (let mn, l in leases) {
		if (clients[mn]) {
			clients[mn].ip = l.ip;
			clients[mn].hostname = l.hostname;
		}
	}
	for (let mn, n in neigh) {
		if (clients[mn] && !clients[mn].ip) clients[mn].ip = n.ip;
	}
	// SAP：用 CAP 下发的名称表补全主机名/IP（本机无 DHCP 租约）
	for (let mn, n in state.net_names ?? {}) {
		if (!clients[mn]) continue;
		if (clients[mn].hostname == null && n.hostname != null)
			clients[mn].hostname = n.hostname;
		if (clients[mn].ip == null && n.ip != null)
			clients[mn].ip = n.ip;
	}

	let self_mn = macnorm(state.self.mac);

	// 级联/上行口：其他 AP（peers/discovered）的 MAC 在 FDB 中所处的端口，
	// 其下游终端由对端 AP 自行上报，本机不再计为终端
	// （否则对端 WiFi 终端会被本机 FDB 从上行口学成 wired 幻影，漫游后长期挂在旧 AP 下）
	let cascade = {};
	for (let mn, p in state.peers) {
		let pt = fdb[mn];
		if (pt) cascade[pt] = true;
		// 桥接的 SAP 可能只暴露其 STA/AP 接口 MAC，
		// 这些 MAC 所在的网桥端口同样是"通往对端 AP"的级联口
		for (let m in keys(p.info?.ifaces ?? {})) {
			let q = fdb[m];
			if (q) cascade[q] = true;
		}
	}
	for (let mn in keys(state.discovered)) {
		let pt = fdb[mn];
		if (pt) cascade[pt] = true;
	}

	// 有线终端在线依据只用 FDB（帧级存活，~5min 老化）：
	// DHCP lease（12h）与 ARP STALE 长期残留，会把已离线设备算进来；
	// wired_seen 提供 WIRED_TTL 滞后，防止 FDB 老化边缘抖动
	let seen = state.wired_seen;
	let skip_ports = {};
	let sta = wds_backhaul && wds_ap.mode == "sta", uptime = sta ? wds_now() : 0;
	for (let mn, port in fdb) {
		if (mn == self_mn) continue;
		// STA 学到的上游终端不属于本机，即使 CAP 的 FDB 项暂时过期。
		// 受管下联的动态站点口属于远端网段；保留普通 AP-VLAN。
		if ((wds_backhaul && port == "wr-wds") ||
		    (relay_ap && (port == "wr-relay" || (!ifmap[port] && match(port, /^wr-relay\.sta[0-9]+$/)))) ||
		    (wds_base_ap && !ifmap[port] && match(port, /^wr-wds\.sta[0-9]+$/))) {
			delete seen[mn];
			continue;
		}
		// 归属不明接口下的终端不应从 FDB 重新变成有线终端，也不沿用旧缓存。
		skip_ports[port] ??= !native_netdev(wifi, port) || (sta &&
		    wds_uplink_pending(port, uptime, wds_physical_port(port, false)));
		if (skip_ports[port]) { delete seen[mn]; continue; }
		if (excl[mn]) { delete seen[mn]; continue; }      // AP 自身接口
		if (substr(mn, 0, 6) == "01005e" || substr(mn, 0, 4) == "3333") continue;
		if (substr(mn, 0, 6) == "0180c2") continue;       // L2 控制帧（STP/LLDP 等）
		// AP 节点或级联口下游：立即从有线表清除，避免重启初期对端尚未
		// 上报时被记成有线终端后残留 WIRED_TTL 那么久
		if (state.peers[mn] || state.discovered[mn]) { delete seen[mn]; continue; }
		if (cascade[port]) { delete seen[mn]; continue; } // 对端 AP 下游
		seen[mn] = now;
	}
	for (let mn in keys(seen)) {
		if (excl[mn]) { delete seen[mn]; continue; }
		if (now - seen[mn] > WIRED_TTL) {
			delete seen[mn];
			continue;
		}
		if (clients[mn]) continue;                        // already wifi
		clients[mn] = {
			mac: maccolon(mn), type: "wired",
			ip: leases[mn]?.ip ?? neigh[mn]?.ip ?? state.net_names?.[mn]?.ip ?? null,
			hostname: leases[mn]?.hostname ?? state.net_names?.[mn]?.hostname ?? null,
			port: fdb[mn] ?? null,
		};
	}

	// The FDB cache already covers the wired grace period. Do not retain
	// first-seen times or rate samples for every MAC since daemon startup.
	for (let mn in keys(state.client_seen)) if (!clients[mn]) delete state.client_seen[mn];
	for (let mn in keys(state.client_bytes)) if (clients[mn]?.type != "wifi") delete state.client_bytes[mn];
	for (let mn in keys(clients)) {
		if (!state.client_seen[mn]) state.client_seen[mn] = now;
		clients[mn].since = state.client_seen[mn];
	}
	return clients;
}

// ------------------------------------------------- SAP 有线终端 WARM
// 在已确认的四地址回程上，给 CAP 一个学习新挂接有线终端 MAC 的机会。
// 发送成功只代表本地已提交帧，不能证明 CAP 的 FDB、硬件表或 DHCP 正常。
const WARM_REPEAT = 5;     // 同一终端的补发间隔（秒）
const WARM_SPAN = 90;      // 从首次成功发送开始计时（秒）
const WARM_MAX = 64;       // 一轮最多处理多少个终端

let warm_sock = null;
let warm_seen = {};        // mn -> { port, first, at }，不使用拓扑展示缓存
let warm_err_at = null;

function warm_macbin(mn) {
	let s = "";
	for (let i = 0; i < 6; i++) s += chr(int(substr(mn, i * 2, 2), 16));
	return s;
}

function warm_ipbin(ip) {
	if (type(ip) != "string" || ip == "0.0.0.0") return null;
	let parts = split(ip, ".");
	if (length(parts) != 4) return null;
	let out = "";
	for (let p in parts) {
		if (!match(p, /^(0|[1-9][0-9]{0,2})$/)) return null;
		let n = int(p);
		if (n > 255 || (!length(out) && (!n || n == 127 || n >= 224))) return null;
		out += chr(n);
	}
	return out;
}

// 以太帧头 + 补足最小帧长 60 字节（不含 FCS）
function warm_eth(dst, src, et) {
	let f = warm_macbin(dst) + warm_macbin(src) + chr(et >> 8) + chr(et & 0xff);
	while (length(f) < 60) f += chr(0);
	return f;
}

// 两个地址都传文本，在此处且仅在此处编码。未知或冲突时只做二层学习。
function warm_arp(dst, src, sip, tip) {
	let spa = warm_ipbin(sip), tpa = warm_ipbin(tip);
	if (spa == null || tpa == null || sip == tip || sip == state.self.ip) return null;
	let f = warm_macbin(dst) + warm_macbin(src) + chr(8, 6);
	f += chr(0, 1, 8, 0, 6, 4, 0, 2);          // eth/ipv4/6/4/reply
	f += warm_macbin(src) + spa + warm_macbin(dst) + tpa;
	while (length(f) < 60) f += chr(0);
	return f;
}

function warm_reset() {
	if (length(warm_seen)) warm_seen = {};
}

function warm_unicast(mn) {
	return mn != "000000000000" && match(mn, /^[0-9a-f][02468ace][0-9a-f]{10}$/);
}

// native_netdev() 也允许受管无线口，不能用它判定有线终端。只取实时 FDB，
// 排除上行、级联、已断线的端口，以及广播发现失效后仍在 CAP 名册里的其他 AP。
function warm_targets(b, capmac, fdb) {
	let wired = {}, out = {};
	for (let p in b.ports ?? [])
		if (wds_front_port(b, p)) wired[p] = true;
	if (wired[fdb[capmac]]) return out;
	let now = wds_now();
	wds_cap_sample(b, now);
	for (let p in keys(wired)) if (wds_uplink_pending(p, now, true)) delete wired[p];
	let excl = {};
	excl[macnorm(state.self.mac)] = true;
	for (let m in keys(state.self.ifaces ?? {})) excl[m] = true;
	for (let mn, peer in state.peers) {
		delete wired[fdb[mn]];
		for (let m in keys(peer.info?.ifaces ?? {})) delete wired[fdb[m]];
	}
	for (let mn in keys(state.discovered)) delete wired[fdb[mn]];
	let aps = state.roster?.aps;
	for (let ap in type(aps) == "array" ? aps : []) {
		let mn = macnorm(ap?.id ?? ap?.mac);
		if (mn && !excl[mn]) delete wired[fdb[mn]];
	}
	for (let mn, port in fdb) {
		if (!wired[port] || excl[mn] || !warm_unicast(mn)) continue;
		out[mn] = port;
	}
	return out;
}

function warm_error(msg) {
	let now = time();
	if (warm_err_at != null && now >= warm_err_at && now - warm_err_at < 60) return;
	warm_err_at = now;
	log("warm: " + msg);
}

function warm_send(dev, dst, frame, et) {
	if (socket.AF_PACKET == null || socket.SOCK_RAW == null) {
		warm_error("raw socket unavailable");
		return false;
	}
	if (!warm_sock) {
		warm_sock = socket.create(socket.AF_PACKET,
			socket.SOCK_RAW | socket.SOCK_CLOEXEC | socket.SOCK_NONBLOCK, 0);
		if (!warm_sock) {
			warm_error("cannot open raw socket: " + socket.error());
			return false;
		}
	}
	let rv = warm_sock.send(frame, 0, {
		family: socket.AF_PACKET, interface: dev,
		protocol: et, address: maccolon(dst),
	});
	if (rv != length(frame)) {
		warm_error(sprintf("send on %s failed: %s", dev, socket.error()));
		return false;
	}
	return true;
}

// CAP 学到 PC 的新位置，不代表中间父节点与 PC 的管理路径已经双向学习。
// 当前父节点用自己的真实 LAN 地址发标准 ARP 请求，广播绕过旧单播 FDB；
// 只请求 CAP 已知地址的直连下游有线终端，不替任一端写入邻居项。
let warm_children = {};
function warm_downstream(bssid) {
	let elapsed = time() - (state.link?.last_pong ?? 0);
	if (!bssid || state.brdev != "br-lan" || !state.link?.authed || elapsed < 0 || elapsed >= WDS_WIRED_TTL) {
		warm_children = {}; return;
	}
	let occupied = {};
	let children = {}, next = {}, now = wds_now(), count = 0, neigh = null, fdb = null;
	for (let a in state.roster?.aps ?? []) {
		if (a.ip) occupied[a.ip] = "ap";
		let age = a.pin_age, u = a.uplink;
		if (a.role == "sap" && a.online && age != null && age === int(age) && age >= 0 &&
		    age + elapsed <= WDS_WIRED_TTL && u?.type == "wireless" && u.wds && u.bssid == bssid)
			children[a.id] = true;
	}
	let src = macnorm(trim(fs.readfile("/sys/class/net/br-lan/address") ?? "")), spa = warm_ipbin(state.self.ip);
	if (!spa || !warm_unicast(src) || src != macnorm(state.self.mac)) { warm_children = {}; return; }
	for (let mn in keys(state.roster?.stations ?? {})) {
		let s = state.roster.stations[mn], ip = state.net_names?.[mn]?.ip;
		if (!children[s.ap] || s.type != "wired" || !s.port || !warm_unicast(mn) || mn == src ||
		    !ip || ip == state.self.ip || ip == state.cfg.cap_ip || ip == state.bcast) continue;
		let tpa = warm_ipbin(ip);
		if (!tpa) continue;
		let key = s.ap + "/" + mn + "/" + ip, old = warm_children[key];
		if (old) next[key] = old;
		if (count >= 8 || (old && (old.done || now - old.at < WARM_REPEAT))) continue;
		if (!neigh) {
			neigh = parse_neigh();
			for (let table in [state.net_names, neigh]) {
				for (let id in keys(table ?? {})) {
					let addr = table[id]?.ip;
					if (addr) occupied[addr] = (occupied[addr] ?? id) == id ? id : "conflict";
				}
			}
		}
		if (occupied[ip] != mn || (neigh[mn]?.ip && neigh[mn].ip != ip)) continue;
		let dst = "ffffffffffff", f = warm_macbin(dst) + warm_macbin(src) + chr(8,6,0,1,8,0,6,4,0,1);
		f += warm_macbin(src) + spa + warm_macbin("000000000000") + tpa;
		while (length(f) < 60) f += chr(0);
		count++;
		if (!warm_send("br-lan", dst, f, 0x0806)) continue;
		next[key] = { at: now, done: !!old };
		if (!old) {
			fdb ??= parse_fdb();
			log(sprintf("warm: parent ARP for %s via %s, client FDB=%s", maccolon(mn), maccolon(s.ap), fdb[mn] ?? "unknown"));
		}
	}
	warm_children = next;
}

function warm_run() {
	if (state.cfg.role == "sap" && (wd.phase == "wired_ap" || wd.phase == "online")) warm_downstream(wds_down_bssid());
	else warm_children = {};
	if (state.cfg.role != "sap" || wd.phase != "online" || !wd.ack ||
	    !state.link?.authed || !state.link.last_pong || time() - state.link.last_pong >= 25) { warm_reset(); return; }
	let c = wds_cursor(), b = wds_bridge(c), sta = wds_iface();
	// wr_wds_ports 是启动 STA 时保存的快照，并非有线上联的标记。
	if (state.brdev != "br-lan" || !b || !wds_snapshot_ok(b) || !wds_owned(c) ||
	    c.get("wireless", WDS_ID, "mode") != "sta" || c.get("wireless", WDS_ID, "disabled") == "1" ||
	    c.get("wireless", WDS_ID, "wr_return_port") || sta.name != "wr-wds" || !wds_link(sta) ||
	    trim(fs.readfile("/sys/class/net/br-lan/brif/wr-wds/state") ?? "") != "3") { warm_reset(); return; }
	let capmac = macnorm(state.link.cap_mac || state.cfg.cap_mac);
	if (!warm_unicast(capmac) || capmac == macnorm(state.self.mac)) { warm_reset(); return; }
	let capip = state.cfg.cap_ip || state.cap_learned;
	let fdb = parse_fdb(), targets = warm_targets(b, capmac, fdb), now = wds_now(), neigh = null, n = 0;
	for (let mn in keys(warm_seen))
		if (targets[mn] != warm_seen[mn].port) delete warm_seen[mn];
	for (let mn, port in targets) {
		if (n >= WARM_MAX) break;
		let prev = warm_seen[mn];
		if (prev && (now - prev.first >= WARM_SPAN || now - prev.at < WARM_REPEAT)) continue;
		neigh ??= parse_neigh();
		let lease = state.net_names?.[mn]?.ip, local = neigh[mn]?.ip;
		let ip = lease && local && lease != local ? null : (lease || local);
		let arp = warm_arp(capmac, mn, ip, capip);
		let frame = arp ?? warm_eth(capmac, mn, 0x88b5);
		if (!warm_send(sta.name, capmac, frame, arp ? 0x0806 : 0x88b5)) break;
		warm_seen[mn] = { port, first: prev?.first ?? now, at: now };
		n++;
		if (!prev) log(sprintf("warm: %s announced to CAP over %s (%s) from %s, CAP FDB=%s",
			maccolon(mn), sta.name, arp ? "arp" : "raw", port, fdb[capmac] ?? "unknown"));
	}
}

function warm_tick() {
	// 可选学习功能不能因为设备缺少某个 socket 能力而中断主循环。
	try { warm_run(); } catch (e) { warm_error("announcement failed: " + e); }
}

function diff_events(prev, cur, apname) {
	for (let mn in keys(cur))
		if (!prev[mn]) push_event("client_join", maccolon(mn), apname, client_name_of(mn, cur));
	for (let mn in keys(prev))
		if (!cur[mn]) push_event("client_leave", maccolon(mn), apname, client_name_of(mn, prev));
}

// ------------------------------------------------------------- UDP discovery
function udp_send(obj) {
	if (!udp_sock) return;
	let data = sprintf("%.J", obj);
	// 同时发 LAN 定向广播和受限广播：新设备可能以 WAN 口接在主路由
	// 所在的网段（自身 LAN 是 192.168.1.1 等其它地址），只发本机 LAN
	// 广播时主路由收不到；受限广播会走默认路由（通常是 WAN）。
	let targets = {};
	if (state.bcast) targets[state.bcast] = true;
	targets["255.255.255.255"] = true;
	for (let dst in targets)
		udp_sock.send(data, 0, { address: dst, port: UDP_PORT });
}

// 局域网 IP 可能被用户改到别的网段。每次 hello 前刷新一次，否则新设备
// 在「发现新设备」里永远显示第一次搜索到的地址（改了网段也不更新）。
function refresh_self_ip() {
	let st = ubusc.call("network.interface.lan", "status");
	let a = st?.["ipv4-address"]?.[0];
	if (a?.address && a.address != state.self.ip) {
		state.self.ip = a.address;
		state.bcast = lan_broadcast(a.address, a.mask ?? 24);
	}
}

function send_hello() {
	refresh_self_ip();
	udp_send({
		magic: MAGIC, ver: 1, role: state.cfg.role,
		mac: state.self.mac, ip: state.self.ip,
		name: state.self.name, model: state.self.model,
		nonce: state.self.nonce,
		thash: substr(sha256("wifiroam:" + state.cfg.token), 0, 16),
		alias_ver: state.aliases.ver, ts: time(),
	});
}

// 已组网成员（含本机）占用的全部接口 MAC。配对后子 AP 切到中继 AP 模式时
// br-lan 的 MAC 可能变化，发现表里会留下旧 MAC 的条目；只按当前 peer 的
// 单个 MAC 比对时，界面就会再次把已经添加过的子路由当成新设备。
function member_mac_set() {
	let out = {};
	let self_mn = macnorm(state.self.mac);
	if (length(self_mn) == 12) out[self_mn] = true;
	for (let m in keys(state.self.ifaces ?? {})) out[m] = true;
	for (let mn, p in state.peers) {
		out[mn] = true;
		let pm = macnorm(p.mac ?? "");
		if (length(pm) == 12) out[pm] = true;
		for (let m in keys(p.info?.ifaces ?? {})) out[m] = true;
	}
	return out;
}

// 这条报文是不是「本机原先所属的主 AP」发来的：优先比 MAC（配对后由 TCP
// hello 记录并持久化），其次比配对时保存的 CAP 地址。两者都没有记录时
// （旧版本配对、或配对后从未连上过）只能认第一个自称主 AP 的对端，否则
// 子路由永远无法自行退出。
function is_our_cap(mn, ip) {
	let mac = state.link?.cap_mac ?? state.cfg.cap_mac ?? "";
	if (mac != "" && mn == mac) return true;
	let known = state.cfg.cap_ip != "" ? state.cfg.cap_ip : (state.cap_learned ?? "");
	if (known != "" && ip != null && ip != "" && ip == known) return true;
	return mac == "" && known == "";
}

function udp_rx() {
	while (true) {
		let peer = {};
		let data = udp_sock.recv(4096, 0, peer);
		if (!data) break;
		let msg;
		try { msg = json(data); } catch (e) { continue; }
		if (type(msg) != "object" || msg.magic != MAGIC) continue;
		let mn = macnorm(msg.mac);
		if (length(mn) != 12 || mn == macnorm(state.self.mac)) continue;

		// 主路由定向通知本子路由退出组网（重置角色 / 删除该子路由时发送）
		if (msg.type == "leave") {
			let tgt = macnorm(msg.target ?? "");
			if (state.cfg.role == "sap" && tgt == macnorm(state.self.mac) &&
			    is_our_cap(mn, peer.address ?? msg.ip)) {
				log("leave frame from CAP (udp)");
				later(100, sap_leave_network);
			}
			continue;
		}

		// 报文实际来源地址（配对/识别都用它，而不是对方自报的 LAN IP：
		// 新设备常用 WAN 口接主路由，自报地址可能是 192.168.1.1）
		let src_ip = peer.address ?? msg.ip;
		if (src_ip == "0.0.0.0") src_ip = msg.ip;

		// 主AP 已重置为未组网，或已重建了另一个网络（token 变了）：本机
		// 不再是它的成员，跟随退出。必须放在下面的「已组网成员」过滤和
		// token 过滤之前——主AP 的 MAC 也在成员集合里，先过滤就会被跳过，
		// 子路由拿着旧 token 每 10 秒重连一次，永远卡在中继 AP 模式。
		if (state.cfg.role == "sap" && state.cfg.token != "" &&
		    msg.role != "sap" && is_our_cap(mn, src_ip)) {
			let my_th = substr(sha256("wifiroam:" + state.cfg.token), 0, 16);
			if (msg.role == "unconfigured" ||
			    (msg.thash != null && msg.thash != my_th)) {
				log(sprintf("CAP left this network (%s), leaving",
				            msg.role ?? "?"));
				later(100, sap_leave_network);
			}
		}

		if (msg.role == "unconfigured") {
			// 已组网成员（或它配对前用过的旧接口 MAC）不再算「新设备」
			if (member_mac_set()[mn]) continue;
			state.discovered[mn] = {
				mac: uc(msg.mac), ip: src_ip,
				lan_ip: msg.ip ?? null,
				name: msg.name, model: msg.model,
				nonce: msg.nonce, last_seen: time(),
			};
			continue;
		}

		let my_th = substr(sha256("wifiroam:" + state.cfg.token), 0, 16);
		if (state.cfg.token == "" || msg.thash != my_th) continue; // foreign net

		// 设备已配置为本网络的成员：清除配对前遗留的发现记录
		delete state.discovered[mn];

		let p = state.peers[mn] ??= { clients: null }; // null = 未收过 report，首轮 diff 抑制
		p.mac = uc(msg.mac);
		p.ip = msg.ip ?? peer.address;
		p.name = msg.name;
		p.model = msg.model;
		p.role = msg.role;
		p.last_seen = time();
		if (msg.role == "cap" && msg.ip)
			state.cap_learned = msg.ip;
	}
}

// SAP 的 UDP 发现和认证通道是两条独立的路径。只接受当前连接的主 AP，
// 不把其他广播中自称 CAP 的设备或旧连接的回执当成在线证据。
function sap_cap_id(link) {
	let id = link.cap_mac;
	if (!id || !match(id, /^[0-9a-f][02468ace][0-9a-f]{10}$/) || id == "000000000000" ||
	    id == macnorm(state.self.mac ?? "") || (state.cfg.cap_mac && id != macnorm(state.cfg.cap_mac))) return "";
	return id;
}

function sap_current_cap(now) {
	let link = state.link;
	if (state.cfg.role != "sap" || !link?.authed || link.last_pong == null ||
	    now < link.last_pong || now - link.last_pong > PEER_TTL) return "";
	return sap_cap_id(link);
}

function topology_members(now, cap) {
	let members = {};
	if (!cap || type(state.roster?.aps) != "array") return members;
	let self_id = macnorm(state.self.mac), received = state.link.last_pong;
	for (let a in state.roster.aps) {
		if (a?.role != "sap" || !a.id) continue;
		let id = macnorm(a.id), age = a.pin_age;
		if (!match(id, /^[0-9a-f][02468ace][0-9a-f]{10}$/) || id == "000000000000" || id == self_id || id == cap) continue;
		// pin_age 是 CAP 生成名册时距上次上报的秒数。以本机收到回执的时间
		// 换算，而不是每次绘图重新计时。旧版缺少年龄时只显示在线状态。
		let fresh = a.online && (type(age) == "int" || type(age) == "double") &&
		            age >= 0 && now - received + age <= PEER_TTL;
		members[id] = { data: a, online: !!a.online, observed_at: fresh ? received - age : null };
	}
	return members;
}

function expire_tick() {
	let now = time();
	let members = topology_members(now, sap_current_cap(now));
	let dropped = false;
	for (let mn in keys(state.peers)) {
		if (now - (state.peers[mn].last_seen ?? 0) > PEER_TTL) {
			let p = state.peers[mn];
			// 名册仍确认在线时只清理 UDP 缓存，不发虚假的离线事件。
			if (!members[mn]?.online) push_event("ap_offline", maccolon(mn), p.name ?? "");
			drop_config_jobs(p);
			if (p.chan) p.chan.disconnect();
			delete state.peers[mn];
			dropped = true;
		}
	}
	// 子 AP 离线后它广播的 BSS 已不可用，邻居报告需要重算
	if (dropped) schedule_neighbor_sync();
	for (let mn in keys(state.discovered))
		if (now - state.discovered[mn].last_seen > DISCOVER_TTL)
			delete state.discovered[mn];
}

function setup_udp() {
	udp_sock = socket.create(socket.AF_INET,
		socket.SOCK_DGRAM | socket.SOCK_NONBLOCK, 0);
	if (!udp_sock) { log("udp create failed"); return; }
	udp_sock.setopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, true);
	udp_sock.setopt(socket.SOL_SOCKET, socket.SO_BROADCAST, true);
	if (!udp_sock.bind("0.0.0.0:" + UDP_PORT)) {
		log("udp bind failed: " + socket.error());
		udp_sock.close(); udp_sock = null;
		exit(1);   // 传输不可用 = 守护进程无意义，fail-fast 交 procd 处置
	}
	uloop.handle(udp_sock.fileno(), udp_rx, uloop.ULOOP_READ);
}

// ---------------------------------------------------------- topology build
function ap_display(mn) {
	if (mn == macnorm(state.self.mac)) return state.self.name;
	let p = state.peers[mn];
	return p ? (p.info?.name ?? p.name ?? maccolon(mn)) : maccolon(mn);
}

// 终端归属表：同一终端可能被多个 AP 的 FDB 学到（对端 WiFi 终端会被
// SAP 侧报成 wired），按 mac 去重，归属优先级：wifi > wired，本机 > 对端
function compute_owner(my, self_mn, wifi_only) {
	let owner = {}, now = time();
	for (let pass in (wifi_only ? [ "wifi" ] : [ "wifi", "wired" ])) {
		for (let mn, c in my)
			if (!owner[mn] && (c.type ?? "wired") == pass)
				owner[mn] = self_mn;
		for (let pmn, p in state.peers) {
			if (state.cfg.role == "cap" && (!p.authed || p.info_at == null ||
			    now < p.info_at || now - p.info_at > PEER_TTL)) continue;
			for (let mn, c in p.clients ?? {})
				if (!owner[mn] && (c.type ?? "wired") == pass)
					owner[mn] = pmn;
		}
	}
	return owner;
}

// 只在后台进程里等 ICMP。旧版 uloop 缺少 task 或并发已满时跳过采样。
function probe_roam(mn, ap, ip, name, move_id) {
	delete state.roam_probes[mn];
	// A→B→A 时旧探测的归属仍可能匹配，仅保留最新一次迁移的结果。
	for (let probe in state.probe_jobs)
		if (probe.mn == mn) probe.obsolete = true;
	if (!uloop.task || !ip || ip == "0.0.0.0" || !match(ip, /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/)) return;
	state.roam_probes[mn] = move_id;
	let timer = later(2000, function() {
		if (state.roam_probes[mn] != move_id) return;
		delete state.roam_probes[mn];
		if (state.cfg.role != "cap" || state.prev_owner?.[mn] != ap) return;
		state.probe_jobs = filter(state.probe_jobs, function(p) { return !p.job.finished(); });
		if (length(state.probe_jobs) >= MAX_ROAM_PROBES) return;
		let probes = state.roam_probes;
		let probe = { mn, obsolete: false };
		probe.job = uloop.task(function(pipe) {
			let out = cmd_output(sprintf("ping -c 1 -W 1 -q %s 2>/dev/null", ip));
			let m = match(out, /=\s*([0-9.]+)\/([0-9.]+)\/([0-9.]+)/);
			pipe.send(m ? (m[2] + " ms") : "timeout");
		}, function(result) {
			if (result && !probe.obsolete && probes == state.roam_probes && state.prev_owner?.[mn] == ap)
				push_event("roam_ping", maccolon(mn), result, name, move_id);
		});
		if (probe.job) push(state.probe_jobs, probe);
	});
	if (!timer) delete state.roam_probes[mn];
}

// CAP 视角跨 AP 迁移事件：归属从一台 AP 变到另一台 => roam_move
//（各 AP 本地的 join/leave 事件照旧保留，roam_move 是网络视角的结论）
function owner_events(my) {
	if (state.cfg.role != "cap") return;
	// FDB 学习端口变化不能证明发生了无线漫游。
	let self_mn = macnorm(state.self.mac);
	let owner = compute_owner(my, self_mn, true);
	if (state.prev_owner != null)
		for (let mn, ap in owner) {
			let old = state.prev_owner[mn];
			if (old == null || old == ap) continue;
			let name = client_name_of(mn, my);
			let id = ++state.move_seq;
			push_event("roam_move", maccolon(mn),
				sprintf("%s → %s", ap_display(old), ap_display(ap)), name, id);
			let c = ap == self_mn ? my[mn] : state.peers[ap]?.clients?.[mn];
			probe_roam(mn, ap, c?.ip ?? my[mn]?.ip, name, id);
		}
	state.prev_owner = owner;
}

function client_node(mn, c, parent) {
	let key = device_key(mn);
	let al = device_alias_of(key);
	let pin = pin_of(mn);
	let members = [];
	for (let member in device_members_of(key))
		push(members, maccolon(member));
	return {
		id: key, type: "client",
		name: (al?.name != null && al.name != "") ? al.name :
		      (c.hostname ?? maccolon(mn)),
		custom_name: (al?.name != null && al.name != "") ? al.name : null,
		hostname: c.hostname ?? null,
		ip: c.ip ?? null, mac: c.mac ?? maccolon(mn),
		members, grouped: length(members) > 1,
		isolated: state.aliases.isolated[mn] == true,
		parent,
		conn: {
			type: c.type, band: c.band ?? null, ssid: c.ssid ?? null,
			rssi: c.rssi ?? null,
			tx_rate: c.tx_rate ?? null, rx_rate: c.rx_rate ?? null,
			// 实时速率（Mbps），由站点字节计数差分得到；无采样时为 null
			tx_speed: c.tx_speed ?? null, rx_speed: c.rx_speed ?? null,
			port: c.port ?? null, since: c.since ?? null,
		},
		icon: al?.icon ?? null, note: al?.note ?? null,
		pin, pin_name: pin ? ap_display(pin) : null,
	};
}

// UDP hello identifies peers, but only the CAP receives their status reports.
function topology_uplink(u, evidence) {
	if (!u || (u.type != "wired" && u.type != "wireless")) return null;
	let out = { type: u.type, wds: u.type == "wireless" && !!u.wds,
	            port: u.port ?? null, rssi: u.rssi ?? null };
	if (!evidence) return out;
	for (let k in [ "bssid", "lldp_chassis" ])
		if (type(u[k]) == "string" && match(u[k], /^([0-9a-fA-F]{12}|([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})$/))
			out[k] = u[k];
	if (type(u.lldp_port) == "string" && match(u.lldp_port, /^[a-zA-Z0-9_.-]{1,32}$/))
		out.lldp_port = u.lldp_port;
	return out;
}

function topology_bssid_key(addr) {
	if (type(addr) != "string" || !match(addr, /^([0-9a-fA-F]{12}|([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})$/)) return null;
	let key = macnorm(addr);
	// 全零、组播及广播地址都不能标识一个 AP。
	return key == "000000000000" || match(key, /^.[13579bdf]/) ? null : key;
}

function topology_ap_links(aps, self_mn, now, extra, peers) {
	let owners = {}, chassis = {};
	for (let mn, ap in aps) {
		let p = state.peers[mn];
		let info = p?.info;
		let ts = ap.self ? now : (extra && mn in extra ? extra[mn] : p?.info_at);
		let fresh = ap.online && ts != null && ts <= now && now - ts <= PEER_TTL;
		let info_fresh = p?.info_at != null && now >= p.info_at && now - p.info_at <= PEER_TTL;
		ap.observed_at = fresh ? ts : null;
		if (fresh) {
			let addresses = ap.self ? state.self.ifaces : (info_fresh ? info?.ifaces : null);
			for (let id in keys(addresses ?? {}))
				chassis[id] = (chassis[id] ?? mn) === mn ? mn : "";
			chassis[mn] = (chassis[mn] ?? mn) === mn ? mn : "";
		}
		// CAP 心跳证明控制器活着，但不会更新认证时附带的 WAN 上联。
		let remote_cap = !ap.self && ap.role == "cap";
		let u = fresh && (!remote_cap || info_fresh) ? ap.uplink : null;
		if (remote_cap && !u) ap.uplink = null;
		let kind = u?.type == "wireless" ? "wireless" : u?.type == "wired" && u.port ? "wired" : "unknown";
		let active = kind == "wired" || (kind == "wireless" && topology_bssid_key(u.bssid) != null);
		ap.parent_ap_id = null;
		ap.network_link = {
			parent_ap_id: null, type: kind, source: "unknown",
			status: !ap.online ? "offline" : active ? "up" : "unknown",
			rssi: kind == "wireless" ? (u.rssi ?? null) : null,
			last_observed: u ? (remote_cap ? p.info_at : ts) : null,
		};
		// CAP 回执只刷新自己的 BSSID，不延长认证时附带的上行状态有效期。
		let member = peers?.[mn]?.member;
		let bss_ts = ap.self ? now : member ? member.observed_at : (p?.bss_at ?? p?.info_at);
		if (!ap.online || bss_ts == null || bss_ts > now || now - bss_ts > PEER_TTL) continue;
		// 旧版本的成员只会报告自己的 802.11k BSS 列表。
		let bss = mn == self_mn ? topology_bssids() : member ? member.data.ap_bssids : info?.ap_bssids;
		if (type(bss) != "array") {
			bss = [];
			if (!member && type(info?.nr) == "array")
				for (let e in info.nr) push(bss, e?.bssid);
		}
		for (let addr in bss) {
			let key = topology_bssid_key(addr);
			if (!key) continue;
			// 不同 AP 同时声称相同的 BSSID 时，整个快照均视为歧义。
			owners[key] = (owners[key] ?? mn) === mn ? mn : "";
		}
	}
	for (let mn, ap in aps) {
		let link = ap.network_link;
		if (ap.role != "sap" || link.status != "up") continue;
		let wired = link.type == "wired";
		let key = topology_bssid_key(wired ? ap.uplink.lldp_chassis : ap.uplink.bssid);
		let parent = key ? (wired ? chassis[key] : owners[key]) : null;
		if (!parent || parent == mn) continue;
		ap.parent_ap_id = parent;
		link.parent_ap_id = parent;
		link.source = "observed";
		link.evidence = wired ? "lldp" : "bssid";
		if (wired) link.port = ap.uplink.lldp_port;
	}
}

// 首页计数和拓扑使用同一份视图。名册能补齐跨桥收不到 UDP 的成员，
// 但不能往 state.peers 填入虚构的认证连接，也不能靠 UDP 续期认证状态。
function topology_peers(now) {
	let cap = sap_current_cap(now), members = topology_members(now, cap), rows = {};
	for (let mn, p in state.peers) {
		let controller = !!cap && mn == cap;
		let online = state.cfg.role == "sap" ? (controller || !!members[mn]?.online) : !!p.authed;
		rows[mn] = { peer: p, controller, online, member: members[mn] };
	}
	if (cap && !rows[cap])
		rows[cap] = { peer: { ip: state.cfg.cap_ip || state.cap_learned }, controller: true, online: true };
	for (let mn, member in members)
		if (member.online && !rows[mn]) rows[mn] = { peer: {}, member, online: true };
	return rows;
}

// 名册只补充展示所需的远端终端，不创建 peer，也不影响本机漫游和固定 AP 判定。
function topology_owners(my, self_mn, peers, remote) {
	let owner = compute_owner(my, self_mn);
	if (state.cfg.role != "sap" || !state.roster?.stations) return owner;
	for (let mn, s in state.roster.stations) {
		let row = peers[s.ap];
		if (!row?.online || (!row.controller && row.member?.observed_at == null) ||
		    (my[mn] && (my[mn].type == "wifi" || s.type != "wifi"))) continue;
		owner[mn] = s.ap;
		if (remote) remote[s.ap][mn] = { type: s.type, band: s.band, rssi: s.rssi, port: s.port, ssid: s.ssid };
	}
	return owner;
}

function build_topology() {
	let nodes = [];
	let self_mn = macnorm(state.self.mac);
	let myclients = local_clients();

	let ap_nodes = {};
	let self_al = state.aliases.map[self_mn];
	let self_node = {
		id: self_mn, type: "ap", role: state.cfg.role,
		self: true, online: true,
		name: (self_al?.name != null && self_al.name != "") ? self_al.name : state.self.name,
		custom_name: (self_al?.name != null && self_al.name != "") ? self_al.name : null,
		model: state.self.model,
		ip: state.self.ip, mac: state.self.mac,
		parent: null, uplink: detect_uplink(),
		firmware: state.self.firmware, uptime: self_uptime(),
		clients: [],
	};
	push(nodes, self_node);
	ap_nodes[self_mn] = self_node;

	let peer_clients = {}, now = time(), seen = {}, peers = topology_peers(now);
	for (let mn, row in peers) {
		let pal = state.aliases.map[mn];
		let p = row.peer, member = row.member, online = row.online;
		let role = row.controller ? "cap" : member ? "sap" : (p.info?.role ?? p.role ?? "sap");
		if (row.controller) seen[mn] = state.link.last_pong;
		if (member) seen[mn] = member.observed_at;
		let pname = (pal?.name != null && pal.name != "") ? pal.name
		                                                 : (member?.data?.name ?? p.info?.name ?? p.name ?? mn);
		let n = {
			id: mn, type: "ap",
			self: false, online, role,
			name: pname,
			custom_name: (pal?.name != null && pal.name != "") ? pal.name : null,
			model: member?.data?.model ?? p.info?.model ?? p.model ?? null,
			ip: member?.data?.ip ?? p.info?.ip ?? p.ip, mac: p.mac ?? maccolon(mn),
			parent: self_mn, // 兼容旧版的管理归属，物理上游以 network_link 为准
			uplink: member ? (member.observed_at != null ? topology_uplink(member.data.uplink, true) : null) : (p.info?.uplink ?? null),
			firmware: p.info?.firmware ?? null,
			uptime: p.info?.uptime ?? null,
			authed: online,
			clients: [],
		};
		push(nodes, n);
		ap_nodes[mn] = n;
		peer_clients[mn] = state.cfg.role == "sap" ? {} : (p.clients ?? {});
	}
	// Do not replace a sibling's report timestamp with each new CAP heartbeat.
	// Only a fresh authenticated roster can supply a remote observation.
	topology_ap_links(ap_nodes, self_mn, now, seen, peers);

	// 按设备组去重归属：同一物理设备的多个 MAC（随机 MAC/双频）合并为一个节点，
	// 同组内优先无线、同类型优先信号更强者
	let owner = topology_owners(myclients, self_mn, peers, peer_clients);
	// 对端（SAP）无 DHCP 服务，其上报终端可能缺 ip/hostname，
	// 用本机 leases/ARP 补全，保证各 AP 下挂设备信息一致
	let leases = parse_leases();
	let neigh = parse_neigh();
	let grouped = {};
	for (let mn, ap in owner) {
		let c = (ap == self_mn ? myclients : peer_clients[ap])[mn];
		if (!c) continue;
		if (c.ip == null)
			c.ip = leases[mn]?.ip ?? neigh[mn]?.ip ?? state.net_names?.[mn]?.ip ?? null;
		if (c.hostname == null)
			c.hostname = leases[mn]?.hostname ?? state.net_names?.[mn]?.hostname ?? null;
		let key = device_key(mn);
		let old = grouped[key];
		let prefer = !old ||
			(c.type == "wifi" && old.c.type != "wifi") ||
			(c.type == old.c.type && c.rssi != null &&
			 (old.c.rssi == null || int(c.rssi) > int(old.c.rssi)));
		if (prefer) grouped[key] = { mn, c, ap };
	}
	for (let key, item in grouped) {
		push(nodes, client_node(item.mn, item.c, item.ap));
		push(ap_nodes[item.ap].clients, key);
	}
	return { nodes, self: self_mn, role: state.cfg.role, now: time() };
}

// ------------------------------------------------ physical device grouping
// 手机/平板会对每个 SSID 使用随机 MAC，同一台设备在拓扑里会变成多条记录。
// 这里按主机名、DHCP clientid、别名、租约接替等证据把 MAC 合并为设备组，
// 组 ID 形如 g<12hex>，并持久化到 aliases.json。人工拆分的组不再自动合并。
function device_host_key(v) {
	return lc(trim(replace(v ?? "", /[_ ]+/g, "-")));
}

function device_generic_host(v) {
	let h = device_host_key(v);
	return h == "" || index([
		"*", "unknown", "localhost", "android", "iphone", "ipad",
		"windows", "desktop", "laptop", "openwrt", "huawei", "xiaomi", "redmi",
	], h) >= 0;
}

function device_group_auto(g) {
	if (!g) return true;
	for (let mn in keys(g.members ?? {}))
		if (state.aliases.isolated[mn]) return false;
	return true;
}

function device_new_group(mn, salt) {
	let gid = "";
	for (let i = 0; i < 20; i++) {
		gid = "g" + substr(sha256(sprintf("device:%s:%s:%d", mn, salt ?? "", i)), 0, 12);
		if (!state.aliases.groups[gid]) break;
	}
	let now = time();
	let members = {};
	members[mn] = { first_seen: now, last_seen: now };
	state.aliases.groups[gid] = { created: now, members };
	state.device_index[mn] = gid;
	return gid;
}

function device_merge_groups(a, b) {
	// 保留创建较早的组 ID；即使当前代表 MAC 或频段改变，配置键也不变
	if (int(state.aliases.groups[a].created ?? 0) > int(state.aliases.groups[b].created ?? 0)) {
		let t = a; a = b; b = t;
	}
	let ga = state.aliases.groups[a], gb = state.aliases.groups[b];
	for (let mn, meta in (gb.members ?? {})) {
		ga.members[mn] = meta;
		state.device_index[mn] = a;
	}
	if (!state.aliases.map[a] && state.aliases.map[b])
		state.aliases.map[a] = state.aliases.map[b];
	delete state.aliases.map[b];
	delete state.aliases.groups[b];
	state.aliases.redirect[b] = a;
	push_event("device_merge", maccolon(keys(gb.members ?? {})[0] ?? ""),
		"→ " + a, device_alias_of(a)?.name ?? "");
	return a;
}

function device_merge_evidence(a, b) {
	let ga = state.aliases.groups[a], gb = state.aliases.groups[b];
	if (!device_group_auto(ga) || !device_group_auto(gb)) return null;
	let simultaneous = false;
	for (let ma in keys(ga.members ?? {}))
		for (let mb in keys(gb.members ?? {}))
			if (state.device_obs[ma]?.online && state.device_obs[mb]?.online)
				simultaneous = true;
	for (let ma, ma_meta in (ga.members ?? {})) {
		for (let mb, mb_meta in (gb.members ?? {})) {
			// 实时观测缺主机名/IP 时回退到成员元数据（上次在线时的记录）
			let oa = state.device_obs[ma] ?? {}, ob = state.device_obs[mb] ?? {};
			let ha = device_host_key(oa.hostname ?? ma_meta.hostname);
			let hb = device_host_key(ob.hostname ?? mb_meta.hostname);
			let same_host = !device_generic_host(ha) && ha == hb;
			let ca = lc(trim(oa.clientid ?? ma_meta.clientid ?? ""));
			let cb = lc(trim(ob.clientid ?? mb_meta.clientid ?? ""));
			if (same_host && length(ca) >= 4 && ca == cb && ca != "*")
				return "dhcp_clientid";
			let aa = device_alias_of(ma), ab = device_alias_of(mb);
			let an = device_host_key(aa?.name), bn = device_host_key(ab?.name);
			if (!device_generic_host(an) && an == bn) return "custom_alias";
			// 同一台设备的 2.4G/5G 双频：主机名相同但 IP/clientid 不同，
			// 且没有同时在线（换频段时旧连接通常先消失）
			if (same_host && !simultaneous) return "dual_band";
			// 同 IP 在短时间内由旧随机 MAC 交给新随机 MAC
			let ia = oa.ip ?? ma_meta.ip, ib = ob.ip ?? mb_meta.ip;
			if (same_host && !simultaneous && ia && ia == ib) {
				let delta = int(oa.ip_ts ?? ma_meta.ip_ts ?? 0) -
				            int(ob.ip_ts ?? mb_meta.ip_ts ?? 0);
				if (delta < 0) delta = -delta;
				if (delta <= 900) return "lease_handover";
			}
		}
	}
	return null;
}

function device_group_refresh() {
	if (state.cfg.role != "cap") return;
	let now = time();
	let obs = {};
	let changed = false;
	let leases = parse_leases();
	for (let mn, l in leases) {
		// 出厂 MAC 也要进 obs：它可能和同名随机 MAC 组是同一台设备
		obs[mn] = {
			hostname: l.hostname, ip: l.ip, clientid: l.clientid,
			expires: l.expires, ip_ts: now, last_seen: now, online: false,
		};
	}
	let all = local_clients();
	for (let pmn, p in state.peers)
		for (let mn, c in (p.clients ?? {}))
			if (!all[mn]) all[mn] = c;
	for (let mn, c in all) {
		let o = obs[mn] ??= { ip_ts: now };
		if (c.hostname) o.hostname = c.hostname;
		if (c.ip) { o.ip = c.ip; o.ip_ts = now; }
		o.last_seen = now;
		o.online = true;
	}
	// 已持久化成员在离线期间也保留最后一次租约证据
	for (let gid, g in state.aliases.groups) {
		for (let mn, meta in (g.members ?? {})) {
			if (!obs[mn]) {
				obs[mn] = {};
				for (let k, v in meta) obs[mn][k] = v;
				obs[mn].online = false;
			}
		}
	}
	state.device_obs = obs;
	for (let mn, o in obs) {
		if (!mac_is_random(mn)) continue;
		let gid = state.device_index[mn];
		if (!gid || !state.aliases.groups[gid]) {
			gid = device_new_group(mn, "");
			changed = true;
		}
		let meta = state.aliases.groups[gid].members[mn] ??= { first_seen: now };
		for (let k in [ "hostname", "ip", "clientid", "expires", "ip_ts", "last_seen", "online" ])
			if (o[k] != null) meta[k] = o[k];
	}
	// 一轮可能形成 A+B、再与 C 合并；每次只接受强证据，人工拆分组不参与
	let merged = true;
	while (merged) {
		merged = false;
		let gids = sort(keys(state.aliases.groups));
		for (let i = 0; i < length(gids) && !merged; i++) {
			for (let j = i + 1; j < length(gids); j++) {
				let a = device_key(gids[i]), b = device_key(gids[j]);
				if (a == b || !state.aliases.groups[a] || !state.aliases.groups[b]) continue;
				if (!device_merge_evidence(a, b)) continue;
				device_merge_groups(a, b);
				changed = merged = true;
				break;
			}
		}
	}
	// 出厂 MAC 与随机 MAC 的跨频段合并：同名（非通用名）且没有同时在线
	for (let mn, o in obs) {
		if (mac_is_random(mn) || state.device_index[mn]) continue;
		if (state.aliases.isolated[mn]) continue;
		let rh = o.hostname ?? state.net_names?.[mn]?.hostname;
		if (!rh || device_generic_host(rh)) continue;
		let h = device_host_key(rh);
		let best = null, best_online = false;
		for (let gid, g in state.aliases.groups) {
			if (!device_group_auto(g)) continue;
			for (let mb, meta in (g.members ?? {})) {
				if (!mac_is_random(mb)) continue;
				if (device_host_key(obs[mb]?.hostname ?? meta.hostname ?? "") != h) continue;
				let on = !!(obs[mb]?.online);
				if (best == null || (on && !best_online)) {
					best = gid;
					best_online = on;
				}
			}
		}
		// 两端同时在线时可能真是两台同型号设备，宁可不并
		if (best == null || (o.online && best_online)) continue;
		state.aliases.groups[best].members[mn] = {
			first_seen: o.last_seen ?? now, hostname: rh, ip: o.ip,
			last_seen: o.last_seen, online: o.online,
		};
		state.device_index[mn] = best;
		changed = true;
	}
	device_reindex();
	if (changed) {
		state.aliases.ver = now;
		alias_save();
		alias_broadcast();
	}
}

function device_ungroup(mac) {
	let mn = macnorm(mac);
	let old = device_key(mn), g = state.aliases.groups[old];
	if (!g?.members?.[mn]) return { ok: false, error: "not_found" };
	let now = time();
	// 出厂 MAC 只是被自动并入同名随机 MAC 组：移出并标记隔离即可
	if (!mac_is_random(mn)) {
		delete g.members[mn];
		state.aliases.isolated[mn] = true;
		device_reindex();
		state.aliases.ver = now;
		alias_save();
		alias_broadcast();
		return { ok: true, id: mn, mac: maccolon(mn), isolated: true };
	}
	delete g.members[mn];
	state.aliases.isolated[mn] = true;
	let gid = device_new_group(mn, "split:" + now);
	if (!length(keys(g.members))) {
		delete state.aliases.groups[old];
		state.aliases.redirect[old] = gid;
		if (state.aliases.map[old]) {
			state.aliases.map[gid] = state.aliases.map[old];
			delete state.aliases.map[old];
		}
	}
	device_reindex();
	state.aliases.ver = now;
	alias_save();
	alias_broadcast();
	return { ok: true, id: gid, mac: maccolon(mn), isolated: true };
}

// ---------------------------------------------------------- device history
function devlist_load() {
	try {
		let data = json(fs.readfile(DEVICES_PATH));
		if (type(data) != "object") return;
		for (let key, d in data) {
			if (type(d) != "object") continue;
			d.online = false;
			state.devices[key] = d;
		}
	} catch (e) { /* first boot */ }
}

function devlist_save(force) {
	let now = time();
	if (!state.dev_dirty) return;
	if (!force && now - state.dev_saved < DEVICES_FLUSH) return;
	fs.mkdir(ALIAS_DIR);
	fs.writefile(DEVICES_PATH, sprintf("%.J", state.devices));
	state.dev_saved = now;
	state.dev_dirty = false;
}

function devlist_trim() {
	let total = length(keys(state.devices));
	if (total <= DEVICES_MAX) return;
	let cand = [];
	for (let key, d in state.devices) {
		if (d.online) continue;
		if (state.aliases.map?.[key] || state.aliases.groups?.[key]) continue;
		push(cand, { key, ts: d.last_online ?? d.first_seen ?? 0 });
	}
	// 简单的插入排序，候选通常很少
	for (let i = 1; i < length(cand); i++) {
		let x = cand[i], j = i - 1;
		while (j >= 0 && cand[j].ts > x.ts) { cand[j + 1] = cand[j]; j--; }
		cand[j + 1] = x;
	}
	for (let i = 0; i < length(cand) && total > DEVICES_MAX; i++, total--)
		delete state.devices[cand[i].key];
}

function devlist_merge_entry(dstk, src) {
	let dst = state.devices[dstk];
	if (!dst) { state.devices[dstk] = src; return; }
	if (src.first_seen && (!dst.first_seen || src.first_seen < dst.first_seen))
		dst.first_seen = src.first_seen;
	if (int(src.last_online ?? 0) > int(dst.last_online ?? 0)) {
		dst.last_online = src.last_online;
		dst.mac = src.mac ?? dst.mac;
		dst.ip = src.ip ?? dst.ip;
		dst.hostname = src.hostname ?? dst.hostname;
		dst.ap = src.ap ?? dst.ap;
		dst.conn = src.conn ?? dst.conn;
	} else {
		dst.ip ??= src.ip;
		dst.hostname ??= src.hostname;
	}
	if (int(src.last_offline ?? 0) > int(dst.last_offline ?? 0))
		dst.last_offline = src.last_offline;
	dst.online = dst.online || src.online;
}

function devlist_normalize() {
	let changed = false;
	for (let key in keys(state.devices)) {
		let nk = device_key(key);
		if (nk == key) continue;
		devlist_merge_entry(nk, state.devices[key]);
		delete state.devices[key];
		changed = true;
	}
	if (changed) state.dev_dirty = true;
	return changed;
}

// 全网络当前在线的终端表（与 build_topology 相同的归属与信息补全规则）
function devlist_live() {
	let my = local_clients();
	let self_mn = macnorm(state.self.mac);
	let live = {};
	for (let mn, ap in compute_owner(my, self_mn)) {
		let c = (ap == self_mn ? my : (state.peers[ap]?.clients ?? {}))[mn];
		if (!c) continue;
		let key = device_key(mn);
		let old = live[key];
		let prefer = !old ||
			(c.type == "wifi" && old.c.type != "wifi") ||
			(c.type == old.c.type && c.rssi != null &&
			 (old.c.rssi == null || int(c.rssi) > int(old.c.rssi)));
		if (prefer) live[key] = { mn, c, ap };
	}
	let leases = parse_leases();
	let neigh = parse_neigh();
	for (let key, it in live) {
		if (it.c.ip == null)
			it.c.ip = leases[it.mn]?.ip ?? neigh[it.mn]?.ip ?? state.net_names?.[it.mn]?.ip ?? null;
		if (it.c.hostname == null)
			it.c.hostname = leases[it.mn]?.hostname ?? state.net_names?.[it.mn]?.hostname ?? null;
	}
	return live;
}

function devlist_tick() {
	devlist_normalize();
	let now = time();
	let live = devlist_live();
	for (let key, it in live) {
		let d = state.devices[key];
		if (!d) d = state.devices[key] = { first_seen: now };
		if (!d.first_seen) d.first_seen = now;
		if (!d.online) d.online = true;
		d.last_online = now;
		d.mac = maccolon(it.mn);
		d.ip = it.c.ip ?? d.ip ?? null;
		d.hostname = it.c.hostname ?? d.hostname ?? null;
		d.ap = it.ap;
		d.conn = it.c.type ?? null;
		state.dev_dirty = true;
	}
	for (let key, d in state.devices) {
		if (!live[key] && d.online) {
			d.online = false;
			d.last_offline = now;
			state.dev_dirty = true;
		}
	}
	devlist_trim();
	devlist_save(false);
	return live;
}

function devlist_view() {
	let live = devlist_tick();
	let now = time();
	let out = [];
	for (let key, d in state.devices) {
		let it = live[key];
		let node = it ? client_node(it.mn, it.c, it.ap) : null;
		let al = state.aliases.map[key] ?? device_alias_of(key);
		let custom = (al?.name != null && al.name != "") ? al.name : null;
		let name = custom ?? node?.hostname ?? d.hostname ??
			node?.mac ?? d.mac ?? maccolon(macnorm(key));
		let ap = it?.ap ?? d.ap ?? null;
		let pin = pin_of(key);
		push(out, {
			id: key,
			mac: node?.mac ?? d.mac ?? key,
			members: node?.members ?? [],
			grouped: node?.grouped ?? false,
			name, custom_name: custom,
			hostname: node?.hostname ?? d.hostname ?? null,
			ip: node?.ip ?? d.ip ?? null,
			online: !!it,
			first_seen: d.first_seen ?? null,
			last_online: it ? now : (d.last_online ?? null),
			last_offline: d.last_offline ?? null,
			ap, ap_name: ap ? ap_display(ap) : null,
			conn: node?.conn ?? null,
			icon: al?.icon ?? null, note: al?.note ?? null,
			isolated: node?.isolated ?? false,
			pin, pin_name: pin ? ap_display(pin) : null,
			can_wake: !it,
		});
	}
	// 在线优先、最近在线靠前
	for (let i = 1; i < length(out); i++) {
		let x = out[i], j = i - 1;
		while (j >= 0 && ((out[j].online != x.online) ? (x.online && !out[j].online)
		       : (int(out[j].last_online ?? 0) < int(x.last_online ?? 0)))) {
			out[j + 1] = out[j];
			j--;
		}
		out[j + 1] = x;
	}
	let aps = [ { id: macnorm(state.self.mac), name: state.self.name } ];
	for (let mn in state.peers)
		push(aps, { id: mn, name: ap_display(mn) });
	for (let i = 1; i < length(aps); i++) {
		let x = aps[i], j = i - 1;
		while (j >= 0 && aps[j].name > x.name) { aps[j + 1] = aps[j]; j--; }
		aps[j + 1] = x;
	}
	return { now, devices: out, aps, role: state.cfg.role };
}

// --------------------------------------------------------------- Wake-on-LAN
// 直接发魔术包（6×0xFF + 16×目标 MAC），不依赖 etherwake/wakeonlan
function wol_packet(mn) {
	let raw = "";
	for (let i = 0; i < 12; i += 2)
		raw += chr(hex(substr(mn, i, 2)) ?? 0);
	let pkt = "\xff\xff\xff\xff\xff\xff";
	for (let i = 0; i < 16; i++) pkt += raw;
	return pkt;
}

function wol_send(mn) {
	let sock = socket.create(socket.AF_INET,
		socket.SOCK_DGRAM | socket.SOCK_NONBLOCK, 0);
	if (!sock) return 0;
	try { sock.setopt(socket.SOL_SOCKET, socket.SO_BROADCAST, true); } catch (e) { }
	let pkt = wol_packet(mn);
	let targets = [
		{ address: "255.255.255.255", port: 9 },
		{ address: "255.255.255.255", port: 7 },
	];
	if (state.bcast && state.bcast != "255.255.255.255")
		push(targets, { address: state.bcast, port: 9 });
	let sent = 0;
	for (let t in targets) {
		try {
			if (sock.send(pkt, 0, t) > 0) sent++;
		} catch (e) { }
	}
	sock.close();
	return sent;
}

// ---------------------------------------------------------- internet schedule
// 定时断网规则存放在 wifiroam 的 ban section：
//   mac(原始 MAC 或设备组 ID) / name / timeon(HH:MM) / timeoff(HH:MM) / weekdays
// weekdays 为 "1 2 3"，1=周一 … 7=周日；timeon > timeoff 表示跨午夜。
function ban_hm(v) {
	let m = match(sprintf("%s", v ?? ""), /^([0-9]{1,2}):([0-9]{1,2})$/);
	if (!m) return null;
	let h = int(m[1]), mi = int(m[2]);
	if (h > 23 || mi > 59) return null;
	return h * 60 + mi;
}

function ban_hm_str(mins) {
	return sprintf("%02d:%02d", int(mins / 60), mins % 60);
}

function ban_weekdays(v) {
	let s = "";
	if (type(v) == "array") {
		for (let x in v) s += sprintf("%s", x);
	} else {
		s = replace(sprintf("%s", v ?? ""), /[^0-9]/g, "");
	}
	let out = [];
	for (let i = 0; i < length(s); i++) {
		let d = int(substr(s, i, 1));
		if (d >= 1 && d <= 7 && index(out, d) < 0) push(out, d);
	}
	return sort(out);
}

function ban_read() {
	let cur = uci.cursor();
	cur.load("wifiroam");
	let leases = parse_leases();
	let list = [], seen = {};
	cur.foreach("wifiroam", "ban", function(s) {
		let raw = sprintf("%s", s.mac ?? "");
		let global = raw == "*";
		let mn = global ? "*" : device_key(raw);
		if (!global && (length(mn) != 12 && !match(mn, /^g[0-9a-f]{12}$/))) return;
		if (seen[mn]) return;
		seen[mn] = true;
		let on = ban_hm(s.timeon), off = ban_hm(s.timeoff);
		let days = ban_weekdays(s.weekdays);
		let name = "";
		if (!global) {
			let members = device_members_of(mn);
			let lease_name = length(members) ? leases[members[0]]?.hostname : null;
			name = (s.name ?? "") != "" ? s.name
				: (device_alias_of(mn)?.name ?? lease_name ?? "");
		}
		push(list, {
			sid: s[".name"], mac: mn, global, name,
			timeon: on == null ? BAN_DEFAULT_ON : ban_hm_str(on),
			timeoff: off == null ? BAN_DEFAULT_OFF : ban_hm_str(off),
			weekdays: length(days) ? days : [ 1, 2, 3, 4, 5, 6, 7 ],
		});
	});
	state.ban.list = list;
	return list;
}

function ban_in_window(b, lt, nowmin) {
	if (!length(b.weekdays)) return false;
	let on = ban_hm(b.timeon), off = ban_hm(b.timeoff);
	if (on == null || off == null) return false;
	let wd = lt.wday == 0 ? 7 : lt.wday;
	if (on == off) return index(b.weekdays, wd) >= 0;
	if (on < off) return index(b.weekdays, wd) >= 0 && nowmin >= on && nowmin < off;
	let prev = wd == 1 ? 7 : wd - 1;
	return (index(b.weekdays, wd) >= 0 && nowmin >= on) ||
	       (index(b.weekdays, prev) >= 0 && nowmin < off);
}

function ban_flush_flows() {
	let fam = null, tab = null;
	for (let line in split(cmd_output("nft list flowtables 2>/dev/null"), "\n")) {
		let t = match(line, /^[ \t]*table[ \t]+([a-z0-9]+)[ \t]+([a-z0-9_]+)[ \t]*\{/);
		if (t) { fam = t[1]; tab = t[2]; continue; }
		let f = match(line, /^[ \t]*flowtable[ \t]+([a-z0-9_]+)[ \t]*\{/);
		if (f && fam && tab)
			cmd_output(sprintf("nft flush flowtable %s %s %s 2>/dev/null", fam, tab, f[1]));
	}
}

// 当前已连接终端（本机 + 子 AP 上报），全局上网时段用
function ban_connected_macs() {
	let out = {};
	for (let mn in local_clients()) out[mn] = true;
	for (let pk, p in state.peers)
		for (let mn in (p.clients ?? {})) out[mn] = true;
	return out;
}

function ban_apply(force) {
	let blocked = {}, macs = [];
	if (state.cfg.role == "cap" && state.ban.enabled) {
		let lt = localtime(time());
		let nowmin = int(lt.hour) * 60 + int(lt.min);
		for (let b in ban_read()) {
			if (!ban_in_window(b, lt, nowmin)) continue;
			// 全局规则：当前所有已连接终端（新终端在下个 tick 自动纳入）
			if (b.mac == "*") {
				for (let mn in ban_connected_macs()) {
					if (index(macs, mn) < 0) push(macs, mn);
					blocked[mn] = true;
				}
				continue;
			}
			for (let x in device_members_of(b.mac)) {
				if (index(macs, x) < 0) push(macs, x);
				blocked[x] = true;
			}
		}
	}
	sort(macs);
	state.ban.active = blocked;
	if (state.cfg.role != "cap") {
		if (force || state.ban.sig != "") {
			cmd_output(sprintf("nft delete table inet %s 2>/dev/null", BAN_TABLE));
			state.ban.sig = "";
		}
		return macs;
	}
	let sig = join(",", macs);
	if (!force && sig == state.ban.sig) return macs;
	state.ban.sig = sig;
	cmd_output(sprintf("nft add table inet %s 2>/dev/null", BAN_TABLE));
	cmd_output(sprintf(
		"nft add chain inet %s forward '{ type filter hook forward priority -10; policy accept; }' 2>/dev/null",
		BAN_TABLE));
	cmd_output(sprintf("nft flush chain inet %s forward 2>/dev/null", BAN_TABLE));
	if (length(macs)) {
		let script = "";
		for (let mn in macs)
			script += sprintf("add rule inet %s forward ether saddr %s counter drop\n",
			                  BAN_TABLE, maccolon(mn));
		fs.writefile(BAN_NFT_FILE, script);
		cmd_output(sprintf("nft -f %s 2>/dev/null", BAN_NFT_FILE));
		fs.unlink(BAN_NFT_FILE);
		ban_flush_flows();
	}
	log(sprintf("ban: %d device(s) blocked", length(macs)));
	return macs;
}

function ban_rule_count() {
	let cur = uci.cursor();
	cur.load("wifiroam");
	let n = 0;
	cur.foreach("wifiroam", "ban", function(s) { n++; });
	return n;
}

function ban_reload_enabled() {
	let cur = uci.cursor();
	cur.load("wifiroam");
	let configured = cur.get("wifiroam", "schedule", "enabled");
	state.ban.enabled = configured == null ? ban_rule_count() > 0 : configured == "1";
	return state.ban.enabled;
}

function ban_load() {
	ban_reload_enabled();
	ban_apply(true);
}

function ban_tick() {
	if (state.cfg.role != "cap") return;
	ban_apply(false);
}

// --------------------------------------------------------- roam configurator
function roam_md(ssid) { return substr(sha256("md:" + ssid), 0, 4); }
function roam_key0(mac) { return substr(sha256(state.cfg.token + ":r0:" + macnorm(mac)), 0, 32); }
function roam_key1(mac) { return substr(sha256(state.cfg.token + ":r1:" + macnorm(mac)), 0, 32); }

function member_list() {
	let members = [ { mac: state.self.mac, name: state.self.name } ];
	for (let mn, p in state.peers)
		if (p.authed)
			push(members, { mac: p.mac ?? maccolon(mn),
			                name: p.info?.name ?? p.name ?? mn });
	return members;
}

function apply_roam_local(roam, members) {
	let cur = uci.cursor();
	let wc = uci.cursor();
	if (!cur.load("wireless") || !wc.load("wifiroam")) return { ok: false, error: "commit" };
	let touched = [], changes = [], failed = false;
	let self_nasid = uc(macnorm(state.self.mac));
	// 只记录本次变动的原生漫游字段，第二包提交失败时按原值补偿。
	function change(sid, key, value) {
		let old = cur.get("wireless", sid, key);
		if (old === value || (old == null && value == null)) return;
		// 显式 FT 每次重建密钥列表，相同内容不应触发无线重载。
		if (type(old) == "array" && type(value) == "array" && length(old) == length(value)) {
			let i = 0;
			while (i < length(old) && old[i] === value[i]) i++;
			if (i == length(old)) return;
		}
		if (value == null ? !cur.delete("wireless", sid, key) : !cur.set("wireless", sid, key, value))
			failed = true;
		else push(changes, { sid, key, old });
	}

	cur.foreach("wireless", "wifi-iface", function(s) {
		if (s.wifiroam_guest == "1" || s.wifiroam_backhaul == "1") return;
		if (s.mode && s.mode != "ap") return;
		let sid = s[".name"];
		let in_group = roam.enabled && index(roam.ssids ?? [], s.ssid) >= 0;

		if (in_group) {
			// R（802.11r）可单独关闭：关闭时移除全部 FT 相关键，只保留 K/V
			if (roam.r_fast) {
				change(sid, "ieee80211r", "1");
				change(sid, "mobility_domain", roam_md(s.ssid));
				change(sid, "ft_over_ds", roam.ft_over_ds ? "1" : "0");
				change(sid, "reassociation_deadline", "2000");
				if (roam.ft_mode == "explicit") {
					change(sid, "ft_psk_generate_local", "0");
					change(sid, "nas_identifier", self_nasid + "-" + s.ssid);
					change(sid, "pmk_r1_push", "1");
					let r0 = [], r1 = [];
					for (let m in members) {
						let mm = m.mac;
						push(r0, sprintf("%s,%s-%s,%s", mm, uc(macnorm(mm)), s.ssid, roam_key0(mm)));
						push(r1, sprintf("%s,%s,%s", mm, mm, roam_key1(mm)));
					}
					change(sid, "r0kh", r0);
					change(sid, "r1kh", r1);
				} else {
					change(sid, "ft_psk_generate_local", "1");
					for (let k in [ "nas_identifier", "pmk_r1_push", "r0kh", "r1kh" ])
						change(sid, k, null);
				}
			} else {
				for (let k in [ "ieee80211r", "mobility_domain", "ft_over_ds",
				                "ft_psk_generate_local", "reassociation_deadline",
				                "nas_identifier", "pmk_r1_push", "r0kh", "r1kh" ])
					change(sid, k, null);
			}
			change(sid, "ieee80211k", "1");
			change(sid, "rrm_neighbor_report", roam.k_neighbor ? "1" : "0");
			change(sid, "rrm_beacon_report", roam.k_beacon ? "1" : "0");
			change(sid, "ieee80211v", "1");
			change(sid, "bss_transition", roam.v_bss_transition ? "1" : "0");
			push(touched, s.ssid);
		} else {
			// only strip keys we manage, and only if present
			if (cur.get("wireless", sid, "ieee80211r") != null ||
			    cur.get("wireless", sid, "ieee80211k") != null ||
			    cur.get("wireless", sid, "ieee80211v") != null) {
				for (let k in ROAM_KEYS)
					change(sid, k, null);
			}
		}
	});

	if (failed) return { ok: false, error: "commit" };
	let ver = roam.config_ver ?? state.roam_ver_applied;
	// 整份漫游配置落盘：SAP 的设置页读取本地 uci，只写 ver/enabled 会让
	// 子 AP 显示与主 AP 不一致（SSID 组、FT 模式、k/v 开关等仍是默认值）
	let dirty = false;
	let want_ssids = roam.ssids ?? [];
	if (type(want_ssids) != "array") want_ssids = want_ssids == "" ? [] : [ want_ssids ];
	let cur_ssids = wc.get("wifiroam", "roam", "ssids") ?? [];
	if (type(cur_ssids) != "array") cur_ssids = cur_ssids == "" ? [] : [ cur_ssids ];
	let want = {
		enabled: roam.enabled ? "1" : "0",
		r_fast: roam.r_fast ? "1" : "0",
		ft_mode: roam.ft_mode == "explicit" ? "explicit" : "simple",
		ft_over_ds: roam.ft_over_ds ? "1" : "0",
		k_neighbor: roam.k_neighbor ? "1" : "0",
		k_beacon: roam.k_beacon ? "1" : "0",
		v_bss_transition: roam.v_bss_transition ? "1" : "0",
		rssi_profile: roam.rssi_profile ?? "balanced",
		rssi_threshold: "" + (roam.rssi_threshold ?? rssi_preset(roam.rssi_profile)),
		config_ver: "" + ver,
	};
	if (join("\n", cur_ssids) != join("\n", want_ssids)) {
		if (length(want_ssids) ? !wc.set("wifiroam", "roam", "ssids", want_ssids) :
		    !wc.delete("wifiroam", "roam", "ssids")) return { ok: false, error: "commit" };
		dirty = true;
	}
	for (let k, v in want) {
		if ((wc.get("wifiroam", "roam", k) ?? "") != v) {
			if (!wc.set("wifiroam", "roam", k, v)) return { ok: false, error: "commit" };
			dirty = true;
		}
	}
	if (length(changes) && !cur.commit("wireless")) return { ok: false, error: "commit" };
	if (dirty && !wc.commit("wifiroam")) {
		let restored = true;
		for (let c in changes) {
			if (c.old == null ? !cur.delete("wireless", c.sid, c.key) : !cur.set("wireless", c.sid, c.key, c.old))
				restored = false;
		}
		if (length(changes) && (!cur.commit("wireless") || !restored)) log("roaming rollback incomplete");
		return { ok: false, error: "commit" };
	}
	state.roam_ver_applied = ver;
	if (length(changes)) uloop.process("/sbin/wifi", [ "reload" ], null, function(res) {
		log("wifi reload rc=" + res);
		// netifd 异步重建 AP，稍后先补写一次，后续由周期任务兜底。
		if (roam.enabled && state.roam_ver_applied == ver) later(2000, neighbor_keepalive);
	});
	push_event("roam_apply", "",
		sprintf("ver=%d ssids=%d", roam.config_ver ?? 0, length(touched)));
	return { ok: true, touched, ver: state.roam_ver_applied };
}

// 本机实际落盘的 K/V/R：随 push_roam_config 回执上报，主AP可显示各 AP 生效状态
function applied_kvr(ssids) {
	let r = true, k = true, v = true, seen = 0;
	let cur = uci.cursor();
	cur.load("wireless");
	cur.foreach("wireless", "wifi-iface", function(s) {
		if (s.wifiroam_guest == "1" || s.wifiroam_backhaul == "1") return;
		if (s.mode && s.mode != "ap") return;
		if (s.disabled == "1") return;
		if (index(ssids ?? [], s.ssid) < 0) return;
		seen++;
		if (s.ieee80211r != "1" || (s.mobility_domain ?? "") == "") r = false;
		if (s.ieee80211k != "1" || (s.rrm_neighbor_report ?? "0") != "1") k = false;
		if (s.ieee80211v != "1" || (s.bss_transition ?? "0") != "1") v = false;
	});
	return { r: seen > 0 && r, k: seen > 0 && k, v: seen > 0 && v, seen };
}

// 旧版本（<= r33）的无线回程遗留清理：删掉隐藏的 wifiroam_bh 接口、
// 已废弃的回程配置段和能力缓存。只在升级后第一次启动时产生动作。
function legacy_uplink_cleanup() {
	let cur = uci.cursor();
	cur.load("wireless");
	let changed = false;
	if (cur.get("wireless", "wifiroam_bh") != null) {
		cur.delete("wireless", "wifiroam_bh");
		cur.commit("wireless");
		changed = true;
		log("legacy: removed obsolete hidden uplink interface");
	}
	let wc = uci.cursor();
	wc.load("wifiroam");
	let stale = [];
	for (let sid, sec in wc.get_all("wifiroam") ?? {})
		if (sec[".type"] == "backhaul") push(stale, sid);
	if (length(stale)) {
		for (let sid in stale) wc.delete("wifiroam", sid);
		wc.commit("wifiroam");
		log("legacy: removed obsolete uplink configuration");
	}
	let caps = ALIAS_DIR + "/caps.json";
	if (fs.access(caps)) {
		fs.unlink(caps);
		changed = true;
	}
	if (changed)
		uloop.process("/sbin/wifi", [ "reload" ], null, function() {});
}


// --------------------------------------------------------------- prechecks
function ssid_groups(local) {
	let groups = {}, now = time();
	// AP 数量按设备去重，加密方式按各个频段收集，避免同机后一个接口覆盖前者。
	function collect(mn, ifaces) {
		for (let w in ifaces) {
			if (!w?.ssid || w.disabled || w.active === false) continue;
			let g = groups[w.ssid] ??= { ssid: w.ssid, aps: {}, encs: {}, bands: {} };
			g.aps[mn] = true;
			g.encs[w.encryption ?? "none"] = true;
			g.bands[w.band] = true;
		}
	}
	collect(macnorm(state.self.mac), local ?? wifi_ifaces());
	for (let mn, p in state.peers) {
		if (!p.authed || p.info_at == null || now < p.info_at || now - p.info_at > PEER_TTL) continue;
		collect(mn, p.info?.wifi ?? []);
	}
	let out = [];
	for (let ssid, g in groups) {
		let enc_list = keys(g.encs);
		let enc_ok = true;
		for (let e in enc_list)
			if (index(e, "psk") < 0 && index(e, "sae") < 0) enc_ok = false;
		push(out, {
			ssid, ap_count: length(keys(g.aps)),
			bands: keys(g.bands), encryptions: enc_list,
			consistent: length(enc_list) == 1,
			enc_ok,
		});
	}
	return out;
}

// 固定 AP 只认 netifd 实际运行的同名原生接口。旧节点没有运行标记时不踢人。
function pin_ssids(ifaces) {
	let list = [];
	for (let w in (ifaces ?? []))
		if (w?.active && w.ifname && w.ssid && !w.disabled && index(list, w.ssid) < 0) push(list, w.ssid);
	return list;
}

// 全网络 AP 概览：CAP 汇总后下发给 SAP，子 AP 的“开启前检查”与主 AP 保持一致
function ap_overview(sample) {
	let self_mn = macnorm(state.self.mac);
	let local = wifi_ifaces(), now = time();
	let aps = [ {
		id: self_mn, name: state.self.name, role: state.cfg.role,
		ip: state.self.ip, online: true, self: true,
		ssids: map(local, function(w) { return w.ssid; }),
		pin_ssids: pin_ssids(local), pin_age: 0,
		// 本机实际落盘的 K/V/R，便于主 AP 与子 AP 看到一致的生效状态
		kvr: applied_kvr(current_roam_cfg().ssids),
	} ];
	for (let mn, p in state.peers) {
		let list = [];
		let age = p.authed && p.info_at != null ? now - p.info_at : -1;
		for (let w in p.info?.wifi ?? [])
			if (index(list, w.ssid) < 0) push(list, w.ssid);
		push(aps, {
			id: mn, name: p.info?.name ?? p.name ?? maccolon(mn),
			role: p.info?.role ?? p.role ?? "sap",
			ip: p.info?.ip ?? p.ip, online: !!p.authed, self: false,
			model: p.info?.model ?? p.model ?? null,
			ap_bssids: age >= 0 && age <= PEER_TTL ? p.info?.ap_bssids : null,
			uplink: age >= 0 && age <= PEER_TTL ? topology_uplink(p.info?.uplink, true) : null,
			ssids: list,
			pin_ssids: age >= 0 && age <= PEER_TTL ? pin_ssids(p.info?.wifi) : [], pin_age: age,
			kvr: p.kvr ?? null,
		});
	}
	let roster = { groups: ssid_groups(local), aps };
	if (sample && state.cfg.role == "cap") {
		let owners = compute_owner(sample, self_mn), stations = {}, count = 0;
		for (let mn, ap in owners) {
			let c = ap == self_mn ? sample[mn] : state.peers[ap]?.clients?.[mn];
			if (!c || !topology_bssid_key(mn) || mn == self_mn || state.peers[mn]) continue;
			if (++count > 256) break;
			stations[mn] = c.type == "wifi" ? { ap, type: "wifi", rssi: c.rssi, band: c.band, ssid: c.ssid }
			                               : { ap, type: "wired", port: c.port };
		}
		roster.stations = stations;
	}
	return roster;
}

function precheck() {
	let checks = [];

	// apk (24.10+) / opkg (legacy) 双栈检测
	let wp = "";
	if (fs.access("/usr/bin/apk") || fs.access("/sbin/apk"))
		wp = trim(cmd_output("apk list --installed 2>/dev/null | awk '{print $1}' | grep -E '^wpad' | head -1"));
	if (wp == "")
		wp = trim(cmd_output("opkg list-installed 2>/dev/null | grep -E '^wpad' | head -1"));
	push(checks, { id: "wpad", ok: wp != "" && index(wp, "basic") < 0,
		info: wp != "" ? wp : "none" });

	// SAP 用 CAP 下发的全网络概览，避免子 AP 只看到本机接口导致计数/状态不一致
	let overview = (state.cfg.role == "sap" && state.roster?.aps) ? state.roster
	                                                               : ap_overview();
	let groups = overview.groups;
	let n_multi = 0;
	for (let g in groups) if (g.ap_count >= 2) n_multi++;
	push(checks, { id: "ssid_group", ok: n_multi > 0,
		info: sprintf("%d", n_multi) });

	for (let g in groups) {
		push(checks, { id: "enc_consistent", ok: g.consistent,
			info: sprintf("%s: %s", g.ssid, join(",", g.encryptions)) });
		push(checks, { id: "enc_allowed", ok: g.enc_ok,
			info: sprintf("%s: %s", g.ssid, join(",", g.encryptions)) });
	}
	push(checks, { id: "role", ok: state.cfg.role == "cap", info: state.cfg.role });

	// 成员 AP 概览：让"开启前检查"能直接看出子路由上报的 SSID/频段是否正确，
	// 而不是只显示一个汇总计数
	// self 标记必须按本机 MAC 重新计算：CAP 下发的 roster 里 "self" 指 CAP 自己
	let self_mn = macnorm(state.self.mac);
	let aps = [];
	for (let a in overview.aps) {
		push(aps, {
			id: a.id, name: a.name, role: a.role, ip: a.ip,
			online: a.online, self: a.id == self_mn, ssids: a.ssids,
			kvr: a.kvr ?? null,
		});
	}
	return { checks, groups, role: state.cfg.role, aps };
}

// ------------------------------------------------------- SAP -> CAP uplink
// 必须定义在 sap_rx 之前：ucode 单遍编译，函数体内的前向引用只会在
// 真正执行到该分支时报 access to undeclared variable（这里是一处回调）。
function sap_disconnect(expected, closed) {
	let link = state.link;
	if (!link || (expected && expected != link)) return;
	// Detach before any callback can re-enter. Never destroy an active
	// libubus channel on its own auth/report callback stack.
	state.link = null;
	state.roster = null;
	state.nr_received = null;
	state.net_names = {};
	link.authed = false;
	link.reporting = null;
	link.relay = null;
	wds_link_lost();
	if (link.map_job) link.map_job.cancel();
	link.map = null;
	log("link to CAP closed");
	if (link.cap_mac && state.peers[link.cap_mac])
		state.peers[link.cap_mac].authed = false;
	later(1, function() {
		if (!closed && link.chan) { try { link.chan.disconnect(); } catch (e) {} }
		try { link.sock.close(); } catch (e) {}
	});
}

// UDP 广播可能过不了回程。认证和每次成功上报都续当前 CAP 的存活时间，
// 但只有携带新数据时才更新 info_at / bss_at，避免把历史链路当成实测。
function sap_cap_ack(link, m, auth) {
	if (state.link != link || !link.authed || !m?.ok || state.cfg.role != "sap") return false;
	let id = sap_cap_id(link);
	if (!id) return false;
	link.last_pong = time();
	state.roster = m.roster ?? null;
	let cp = state.peers[id] ??= { clients: {} };
	cp.role = "cap";
	cp.authed = true;
	cp.last_seen = link.last_pong;
	cp.ip ??= state.cfg.cap_ip || state.cap_learned;
	if (auth) {
		cp.info = m.info ?? { role: "cap" };
		cp.info_at = m.info ? link.last_pong : null;
		cp.bss_at = null;
	} else if (type(m.ap_bssids) == "array") {
		cp.info ??= { role: "cap" };
		cp.info.ap_bssids = m.ap_bssids;
		cp.bss_at = link.last_pong;
	}
	return true;
}

function sap_rx(req) {
	let link = state.link;
	if (!link || !link.chan) return 0;

	if (!link.authed) {
		if (req.type == "hello") {
			link.cap_mac = macnorm(req.args?.mac ?? "");
			// 持久化主AP 的 MAC：子路由重启/断电恢复后靠它识别
			// 「主路由已被重置为未组网」，否则只能靠猜 IP。
			if (state.cfg.role == "sap" && link.cap_mac != "" &&
			    state.cfg.cap_mac != link.cap_mac) {
				state.cfg.cap_mac = link.cap_mac;
				save_config();
			}
			// 主AP 已重置为未组网：不要再用旧 token 认证。认证必然失败，
			// 失败后每 10 秒重连一次，子路由会一直卡在中继 AP 模式。
			if (state.cfg.role == "sap" &&
			    req.args?.role == "unconfigured") {
				log("CAP is unconfigured, leaving network");
				later(100, sap_leave_network);
				return 0;
			}
			let digest = sha256(state.cfg.token + ":" + (req.args?.nonce ?? ""));
			let request = null;
			try { request = link.chan.defer({
				method: "auth",
				data: {
					mac: state.self.mac, role: state.cfg.role,
					name: state.self.name, digest,
					alias_ver: state.aliases.ver,
					roam_ver: state.roam_ver_applied,
					roam_sig: roam_sig(current_roam_cfg()),
					guest_ver: guest_cfg().ver,
				},
				cb: function(rc, m) {
					if (state.link != link) return;
					if (rc != 0 || !m) {
						log("CAP auth request failed");
						sap_disconnect(link);
					} else if (m.ok) {
						link.authed = true;
						if (!sap_cap_ack(link, m, true)) { sap_disconnect(link); return; }
						state.net_names = m.names ?? {};
						sync_apply_results(m, link);
						push_event("cap_connected", "", state.cfg.cap_ip);
						log("link to CAP established");
						later(1, function() {
							if (state.link == link && link.authed) sap_report();
						});
						// 重连时兜底检查中继 AP 模式（旧配对/升级场景）
						later(2000, sap_relay_ensure);
					} else if (m?.error == "revoked") {
						// 主路由已删除本机：立即退出组网并恢复接口，
						// 不用等下一次 leave 广播
						log("CAP removed this AP (revoked)");
						later(100, sap_leave_network);
					} else {
						log("CAP auth rejected");
						sap_disconnect(link);
					}
				},
			}); } catch (e) {}
			if (!request) sap_disconnect(link);
		}
		return 0;
	}

	switch (req.type) {
	case "push_roam_config": {
		let r = apply_roam_local(req.args.roam, req.args.members ?? []);
		if (!r.ok) { req.reply(r); break; }
		let nr_ok = receive_neighbors(req.args.roam?.enabled ? req.args.neighbors : []);
		req.reply({ ok: r.ok, ver: r.ver, nr_ok,
		            kvr: applied_kvr(req.args.roam?.ssids ?? []) });
		break;
	}
	case "push_neighbors": {
		req.reply({ ok: receive_neighbors(req.args.neighbors) });
		break;
	}
	case "set_hostname": {
		// CAP 在拓扑页改了本机名称：同步为系统主机名
		req.reply({ ok: hostname_apply(req.args.name ?? "") });
		break;
	}
	case "push_aliases": {
		let a = req.args.aliases;
		if (a && (a.ver ?? 0) > state.aliases.ver) {
			state.aliases = a;
			state.aliases.groups ??= {};
			state.aliases.redirect ??= {};
			state.aliases.isolated ??= {};
			state.aliases.pin ??= {};
			device_reindex();
			alias_save();
		}
		req.reply({ ok: true, ver: state.aliases.ver });
		break;
	}
	case "push_wifi_config": {
		// CAP 下发的前台 SSID/密码：SAP 按频段改写本地 wireless 并重启无线
		let ssids = [];
		let bad = false;
		for (let it in (req.args.ssids ?? [])) {
			let ssid = trim(it.ssid ?? "");
			let key = it.key ?? "";
			if (length(ssid) < 1 || length(ssid) > 32) bad = true;
			if (key != "" && (length(key) < 8 || length(key) > 64)) bad = true;
			push(ssids, { band: it.band ?? "?", ssid: ssid, key: key });
		}
		let r = { ok: false, error: "ssid_invalid" };
		if (!bad && length(ssids) > 0) {
			let pairs = [];
			for (let it in wifi_summary().ifaces) {
				for (let s in ssids)
					if (s.band == it.band) push(pairs, { old: it.ssid, new: s.ssid });
			}
			r = apply_wifi_local(ssids);
			if (r.ok && !roam_rename_ssids(pairs)) r = { ok: false, error: "commit" };
		}
		req.reply({ ok: r.ok, error: r.error });
		break;
	}
	case "push_guest_config": {
		// CAP 下发的访客网络配置：SAP 本地落盘并重建访客子网
		let g = req.args.guest ?? {};
		if (!guest_save_local(g)) {
			req.reply({ ok: false, error: "invalid" });
			break;
		}
		let r = apply_guest_local(guest_cfg());
		req.reply({ ok: r.ok, error: r.error });
		break;
	}
	case "push_offload": {
		// CAP 广播下来的 flow offload 开关：SAP 本地落盘并重建自己的 flowtable
		let on = req.args.enabled ? true : false;
		req.reply({ ok: offload_apply(on), enabled: on });
		break;
	}
	case "get_client_detail": {
		let mn = macnorm(req.args.mac);
		let c = local_clients()[mn];
		if (c)
			req.reply({ ok: true, client: client_node(mn, c, macnorm(state.self.mac)) });
		else
			req.reply({ ok: false });
		break;
	}
	case "get_topology":
		req.reply(build_topology());
		break;
	case "leave":
		req.reply({ ok: true });
		later(300, sap_leave_network);
		break;
	}
	return 0;
}

// 子AP 退出组网：清掉本地漫游配置并回到未组网状态。
// CAP 重置角色时也会通过 UDP 广播触发，leave 帧丢失也能跟随退出。
sap_leave_network = function(force) {
	if (state.cfg.role != "sap") return false;
	// 刚配对完成的 30s 内忽略退出：此时子路由正在切中继 AP 模式，LAN 会
	// 短暂变成 DHCP/无地址，旧逻辑把它当成「主路由已重置」立刻退网，于是
	// 「加上了又掉了，还得重新加」。真被删除时 CAP 会回 revoked，带 force。
	if (!force && state.paired_ts && time() - state.paired_ts < 30) {
		log("ignore leave right after pairing");
		return false;
	}
	state.role_ready = false;
	// 主路由重置角色/删除本子路由时，关闭中继 AP 模式并恢复配对前接口；
	// 普通断链不会走到这里，中继 AP 模式保持不变
	if (wd.phase != "off") {
		wds_stop();
		if (wd.phase != "off") {
			later(3000, function() { sap_leave_network(true); });
			return false;
		}
	}
	relay_mode_restore();
	legacy_uplink_cleanup();
	push_event("unpaired", "", "");
	apply_roam_local({ enabled: false, ssids: [], config_ver: 0 }, []);
	state.cfg.role = "unconfigured";
	state.cap_last_apply = null;
	state.cap_wds_rows = [];
	wd_seen = wd_failure = "";
	state.cfg.token = "";
	state.cfg.cap_ip = "";
	state.cfg.cap_mac = "";
	save_config();
	apply_role_change();
	return true;
};

function sap_connect(cap_ip) {
	sap_disconnect();
	let addr = socket.sockaddr({ address: cap_ip, port: TCP_PORT });
	if (!addr) return;
	let sock = socket.create(socket.AF_INET,
		socket.SOCK_STREAM | socket.SOCK_NONBLOCK, 0);
	if (!sock) return;
	sock.connect(addr); // nonblocking: completes via channel machinery
	let link = { sock, authed: false, ts: time(), last_pong: time() };
	link.chan = libubus.open_channel(sock, function(req) {
		if (state.link != link) return 0;
		return sap_rx(req);
	}, function() { sap_disconnect(link, true); });
	state.link = link;
	log(sprintf("connecting to CAP %s", cap_ip));
}

// 中继/AP 模式切换后 DHCP 租约可能晚于定时器到达：多探测几次本机
// 地址并重新广播 hello，让 CAP 拓扑及时显示新的管理 IP。
function sap_self_refresh(tries) {
	if (state.cfg.role != "sap") return;
	detect_self();
	send_hello();
	if (tries > 0)
		later(8000, function() { sap_self_refresh(tries - 1); });
}

function sap_tick() {
	if (state.cfg.role != "sap") return;
	if (state.link?.authed) {
		// 心跳看门狗：ucode 通道可能感知不到对端死亡（CLOSE_WAIT 半开），
		// 以 report_status 回执刷新 last_pong，超时主动断开重连
		if (time() - (state.link.last_pong ?? state.link.ts) > 45) {
			log("CAP link timeout, reconnecting");
			sap_disconnect();
		} else {
			return;
		}
	}
	let cap = state.cfg.cap_ip != "" ? state.cfg.cap_ip : state.cap_learned;
	if (cap) sap_connect(cap);
}

sap_report = function() {
	if (state.cfg.role != "sap" || !state.link?.authed) return;
	let link = state.link, generation = wd.generation;
	// The periodic tick, authentication and wired verification can coincide.
	// Never queue a second roster for the same path or reuse an old reply.
	if (link.reporting && link.reporting.generation == generation) return;
	let job = { generation };
	link.reporting = job;
	let stage = "clients";
	try {
		let clients = local_clients();
		if (state.prev_clients != null)
			diff_events(state.prev_clients, clients, state.self.name);
		state.prev_clients = clients;
		stage = "self_info";
		let info = self_info();
		// Optional telemetry must never prevent the regular status report.
		try {
			let u = info.uplink;
			if (u?.type == "wired") topology_wired_report(u, link.cap_mac);
			else if (u?.type == "wireless" && u.bssid) relay_counters(u, u.port);
		} catch (e) {}
		stage = "wds_report";
		let wds = wds_report();
		// The CAP may change ports, or the first wired port may still be unknown.
		// Snapshot device identities, not a route: only the reply-time FDB picks it.
		let sent = {};
		for (let p in fs.lsdir("/sys/class/net/br-lan/brif") ?? []) {
			let idx = wds_ifindex(p);
			if (idx) sent[p] = idx;
		}
		stage = "report_status";
		// These RPCs have a single reply. Let ubus own it until completion;
		// older bindings retain an extra reference on the streaming path.
		let request = link.chan.defer({
			method: "report_status",
			data: {
				info,
				wds,
				clients,
				alias_ver: state.aliases.ver,
				roam_ver: state.roam_ver_applied,
				roam_sig: roam_sig(current_roam_cfg()),
				guest_ver: guest_cfg().ver,
				// 本机落盘的 K/V/R 生效状态，CAP 汇总后展示给用户
				kvr: applied_kvr(current_roam_cfg().ssids),
			},
			cb: function(rc, m) {
				if (link.reporting != job) return;
				link.reporting = null;
				if (state.link != link || !link.authed || generation != wd.generation) return;
				if (rc != 0 || !m) {
					log("CAP link report failed");
					sap_disconnect(link);
					return;
				}
				if (!sap_cap_ack(link, m, false)) return;
				wds_receive(m.wds, link);
				if (generation == wd.generation && link == state.link && link.authed) {
					let port = parse_fdb()[link.cap_mac];
					if (port && (!sent[port] || sent[port] !== wds_ifindex(port))) port = null;
					if (info.uplink?.wds) {
						let sta = sent["wr-wds"];
						wd.ack = !!sta && sta === wds_ifindex("wr-wds");
						if (!wd.ack) port = null;
					}
					wds_confirm_path(port, port ? sent[port] : "");
				}
				if (m?.names) state.net_names = m.names;
				sync_apply_results(m, link);
			},
		});
		if (!request && link.reporting == job) {
			link.reporting = null;
			if (generation == wd.generation) sap_disconnect(link);
		}
	} catch (e) {
		if (link.reporting != job) return;
		link.reporting = null;
		log("CAP link report error at " + stage + ": " + (e?.message ?? e?.type ?? "unknown"));
		// Local collection failures do not imply a dead transport. The next
		// scheduled report retries; sap_tick still detects missing replies.
		if (stage == "report_status" && generation == wd.generation) sap_disconnect(link);
	}
};

// Only the CAP owns a persistent map. A part fits in both a LuCI POST and a
// channel message, even when a JPEG or a UTF-8 name spans several parts.
const MAP_FILE = "/etc/wifiroam_topomap.json";
const MAP_CHUNK = 36864;
const MAP_LIMIT = 6291456;
let map_doc = null, map_upload = null, map_idle = null;

function map_clear_upload() {
	if (map_upload) map_upload.timer.cancel();
	map_upload = null;
}

function map_clear_cache() {
	if (map_idle) map_idle.cancel();
	map_idle = null;
	map_doc = null;
	if (state.link) {
		state.link.map = null;
		state.link.map_at = null;
	}
}

// Avoid pinning multi-megabyte floor plans after the last viewer leaves.
function map_touch() {
	if (map_idle) map_idle.set(120000);
	else map_idle = uloop.timer(120000, map_clear_cache);
}

function map_document() {
	map_touch();
	let st = fs.lstat(MAP_FILE);
	if (!st) {
		map_doc = null;
		if (fs.error() != "No such file or directory") return null;
		return { raw: "", rev: sha256("") };
	}
	if (st.type != "file" || st.size > MAP_LIMIT) return null;
	if (map_doc && st.inode == map_doc.st.inode && st.mtime == map_doc.st.mtime &&
	    st.ctime == map_doc.st.ctime && st.size == map_doc.st.size) return map_doc;
	// Pass through pre-schema maps verbatim: the LuCI normalizer upgrades them.
	let raw = fs.readfile(MAP_FILE, MAP_LIMIT + 1);
	if (raw == null || length(raw) != st.size) return null;
	map_doc = { raw, rev: sha256(raw), st };
	return map_doc;
}

function map_part(doc, args) {
	if (!doc) return { ok: false, error: "read" };
	let part = args.part ?? 0;
	if (type(part) != "int" || part < 0 || part > MAP_LIMIT / MAP_CHUNK)
		return { ok: false, error: "part" };
	let offset = part * MAP_CHUNK;
	if (part && (args.rev !== doc.rev || offset >= length(doc.raw)))
		return { ok: false, error: "changed" };
	if (!part && args.rev === doc.rev) return { ok: true, rev: doc.rev, unchanged: true };
	return { ok: true, rev: doc.rev, part, more: offset + MAP_CHUNK < length(doc.raw),
	         data: length(doc.raw) ? b64enc(substr(doc.raw, offset, MAP_CHUNK)) : "" };
}

function map_decode(m, allow_empty) {
	if (type(m.data) != "string" || length(m.data) > 49152 || type(m.more) != "bool") return null;
	if (!length(m.data)) return allow_empty && !m.more ? "" : null;
	let piece = b64dec(m.data);
	if (piece == null || !length(piece) || (m.more && length(piece) != MAP_CHUNK) ||
	    b64enc(piece) !== m.data) return null;
	return piece;
}

function map_save(raw, rev) {
	try {
		let fp = json(raw);
		if (fp?.schema !== 2 || type(fp.floors) != "array" || type(fp.rooms) != "array" || type(fp.aps) != "object")
			return { ok: false, error: "invalid" };
	} catch (e) { return { ok: false, error: "invalid" }; }
	let tmp = MAP_FILE + ".new", file;
	try {
		fs.unlink(tmp); // discard an interrupted save, never follow a stale link
		file = fs.open(tmp, "wx", 0600);
		if (!file) return { ok: false, error: "write" };
		let written = file.write(raw);
		// Older ucode ignores fclose() failures. Check the on-disk length too.
		let closed = file.close();
		file = null;
		if (closed && written === length(raw) && fs.lstat(tmp)?.size === written) {
			// Re-read just before rename, even on a same-size edit within one second.
			map_doc = null;
			if (map_document()?.rev !== rev) {
				fs.unlink(tmp);
				return { ok: false, error: "changed" };
			}
			if (fs.rename(tmp, MAP_FILE)) {
				map_doc = null;
				return { ok: true, rev: sha256(raw) };
			}
		}
	} catch (e) {
		if (file) { try { file.close(); } catch (err) {} }
	}
	fs.unlink(tmp);
	return { ok: false, error: "write" };
}

function map_write(args) {
	if (state.cfg.role != "cap" || state.role_ready == false) return { ok: false, error: "not_cap" };
	if (type(args.part) != "int" || args.part < 0 || args.part > MAP_LIMIT / MAP_CHUNK ||
	    type(args.upload) != "string" || !length(args.upload) || length(args.upload) > 80)
		return { ok: false, error: "part" };
	let piece = map_decode(args, false);
	if (piece == null) return { ok: false, error: "part" };
	if (args.part == 0) {
		if (map_upload || !args.rev || args.rev !== map_document()?.rev) return { ok: false, error: "changed" };
		map_upload = { id: args.upload, rev: args.rev, session: args.ubus_rpc_session, pieces: [], size: 0,
		               timer: uloop.timer(120000, map_clear_upload) };
	}
	let u = map_upload;
	if (!u || u.id !== args.upload || u.session !== args.ubus_rpc_session || length(u.pieces) != args.part)
		return { ok: false, error: "part" };
	if (u.rev !== args.rev) return { ok: false, error: "changed" };
	u.size += length(piece);
	if (u.size > MAP_LIMIT || (args.more && u.size == MAP_LIMIT)) {
		map_clear_upload();
		return { ok: false, error: "part" };
	}
	push(u.pieces, piece);
	if (args.more) return { ok: true, more: true };
	map_clear_upload();
	let raw = join("", u.pieces);
	u.pieces = null;
	return map_save(raw, u.rev);
}

// Do not replicate device notes, history or raw peer reports to satellites.
function map_live(relay, source) {
	let topo = source ?? build_topology(), nodes = [];
	for (let n in topo.nodes) {
		if (n.type == "ap") {
			let uplink = topology_uplink(n.uplink);
			if (relay && uplink && n.role == "sap" && n.observed_at != null && n.network_link?.status == "up") {
				for (let k in ["iface", "ifindex", "sample_s", "rx_bytes", "tx_bytes", "speed", "duplex", "tx", "rx", "freq", "bssid"]) {
					let v = n.uplink[k];
					if (type(v) == "int" || type(v) == "double" || (type(v) == "string" && length(v) <= 32)) uplink[k] = v;
				}
			}
			push(nodes, { type: "ap", id: n.id, role: n.role, name: n.name, model: n.model,
				mac: n.mac, ip: n.ip, firmware: n.firmware, uptime: n.uptime, online: n.online,
				uplink, network_link: n.network_link,
				observed_at: n.observed_at, clients: n.clients });
		} else if (n.type == "client" && n.conn?.type == "wifi") {
			push(nodes, { type: "client", id: n.id, name: n.name, parent: n.parent,
				conn: { type: "wifi", rssi: n.conn.rssi, band: n.conn.band } });
		}
	}
	return { nodes, now: topo.now };
}

// A replica belongs to one authenticated connection. Never persist it on a
// satellite or reuse callbacks after a role change or a reconnection.
function map_online(link) {
	return state.cfg.role == "sap" && state.role_ready != false && state.link == link && link?.authed &&
	       link.last_pong != null && time() - link.last_pong <= PEER_TTL;
}

// On-demand CAP snapshot. No floor-plan transfer and no persistent history.
function relay_read() {
	if (state.cfg.role == "cap" && state.role_ready != false) return map_live(true);
	let link = state.link;
	if (!map_online(link)) return { error: "offline" };
	let now = time(), job = link.relay;
	if (job && now >= job.start && now - job.start < (job.reply ? 3 : 5))
		return job.reply ?? { pending: true };
	job = { start: now };
	link.relay = job;
	function finish(reply) {
		if (link.relay != job || job.reply || !map_online(link)) return;
		// Older CAPs ignore the relay flag and return their entire topology.
		// Never pass the remote role to LuCI's local role-change watcher.
		if (type(reply?.nodes) != "array" || reply.now == null || (reply.role != null && reply.role != "cap"))
			job.reply = { error: "unavailable" };
		else job.reply = map_live(true, reply);
		job.start = time();
	}
	try {
		let request = link.chan.defer({
			method: "get_topology", data: { relay: true },
			cb: function(rc, m) { finish(rc == 0 ? m : null); },
		});
		if (!request) finish(null);
	} catch (e) { finish(null); }
	return job.reply ?? { pending: true };
}

function map_pull(link) {
	let job = { pieces: [], size: 0, rev: link.map?.rev ?? "" };
	link.map_job = job;
	job.cancel = function() {
		if (link.map_job != job) return;
		link.map_job = null;
		job.pieces = null;
		job.live = null;
		job.timer.cancel();
		job.deadline.cancel();
	};
	function current() {
		if (link.map_job != job) return false;
		if (map_online(link)) return true;
		job.cancel();
		link.map = null;
		return false;
	}
	function finish(doc, error) {
		if (!current()) return;
		job.cancel();
		link.map = doc;
		link.map_error = error ?? "sync";
		link.map_at = time();
	}
	function next() {
		if (!current()) return;
		let part = length(job.pieces);
		try {
			let request = link.chan.defer({
				method: "get_topomap", data: { part, rev: job.rev },
				cb: function(rc, m) {
					if (!current() || length(job.pieces) != part) return;
					if (rc != 0) return finish(null);
					if (!m?.ok || type(m.rev) != "string" || !m.rev || (part && m.rev !== job.rev)) return finish(null);
					if (!part) {
						if (type(m.live?.nodes) != "array") return finish(null);
						job.live = m.live;
						if (m.unchanged && link.map && m.rev === link.map.rev)
							return finish({ raw: link.map.raw, rev: m.rev, live: job.live });
						job.rev = m.rev;
					}
					if (m.part !== part || m.unchanged) return finish(null);
					let chunk = map_decode(m, !part);
					if (chunk == null) return finish(null);
					job.size += length(chunk);
					if (job.size > MAP_LIMIT) return finish(null);
					push(job.pieces, chunk);
					if (m.more) { job.timer.set(1); return; }
					let raw = join("", job.pieces);
					finish(sha256(raw) === job.rev ? { raw, rev: job.rev, live: job.live } : null);
				},
			});
			if (!request) finish(null);
		} catch (e) { finish(null); }
	}
	// uloop keeps timer callbacks alive until cancelled. Reuse one timer for
	// all parts, and bound the job even if the browser stops polling.
	job.timer = uloop.timer(-1, next);
	job.deadline = uloop.timer(20000, function() { finish(null, "timeout"); });
	next();
}

function map_read(args) {
	if (state.cfg.role == "cap" && state.role_ready != false) return map_part(map_document(), args);
	let link = state.link;
	if (!map_online(link)) {
		if (link?.map_job) link.map_job.cancel();
		map_clear_cache();
		return { ok: false, error: "offline" };
	}
	map_touch();
	if (!args.part && (!link.map_at || time() - link.map_at >= 3)) {
		if (!link.map_job) map_pull(link);
		return { pending: true };
	}
	if (!link.map) return { ok: false, error: link.map_error ?? "sync" };
	let reply = map_part(link.map, args);
	if (!args.part && reply.ok) reply.live = link.map.live;
	return reply;
}

// ------------------------------------------------------- TCP server (all)
conn_close = function(conn) {
	if (conn.chan) { try { conn.chan.disconnect(); } catch (e) {} }
	if (conn.sock) { try { conn.sock.close(); } catch (e) {} }
	if (conn.mac) {
		let mn = macnorm(conn.mac);
		let p = state.peers[mn];
		if (p && p.conn == conn) {
			drop_config_jobs(p);
			p.conn = null;
			p.wds_node = null;
			p.chan = null;
			p.authed = false;
			schedule_neighbor_sync();
		}
	}
};

function srv_rx(conn, req) {
	let args = req.args ?? {};

	if (!conn.authed) {
		if (req.type == "join" && state.cfg.role == "unconfigured") {
			if (state.role_ready == false) {
				req.reply({ ok: false, error: "busy" });
				return 0;
			}
			// pairing: CAP pushes credentials to an unconfigured device
			if (args.nonce_echo != state.self.nonce || !args.token) {
				req.reply({ ok: false, error: "bad_nonce" });
				return 0;
			}
			if (!save_config({ role: "sap", token: args.token, cap_ip: args.cap_ip ?? "",
			                   cap_mac: "", name: state.cfg.name, enabled: state.cfg.enabled })) {
				req.reply({ ok: false, error: "commit" });
				return 0;
			}
			state.role_ready = false;
			state.paired_ts = time();
			req.reply({ ok: true });
			push_event("paired", "", args.cap_ip ?? "");
			// 配对成为 SAP 后同样补齐运行态初始化，无需重启守护进程
			later(300, apply_role_change);
			if (args.relay_ap) {
				// 等 join 回执发出后再切网络模式；切换会短时断开连接，
				// 子AP 会按 sap_tick 自动重连
				later(1500, relay_mode_apply);
				later(8000, function() { sap_self_refresh(3); });
			}
			return 0;
		}
		if (req.type == "auth") {
			let expect = sha256(state.cfg.token + ":" + conn.nonce);
			if (state.cfg.token == "" || args.digest != expect) {
				req.reply({ ok: false, error: "auth" });
				conn_close(conn);
				return 0;
			}
			let mn = macnorm(args.mac);
			// 已被主路由删除的子AP：拒绝重新认证，让它回到未组网状态。
			// 先让回执写出去再断开，避免子AP只看到断链而不知道原因。
			if (state.revoked[mn]) {
				req.reply({ ok: false, error: "revoked" });
				later(300, function() { conn_close(conn); });
				return 0;
			}
			conn.authed = true;
			conn.mac = uc(args.mac ?? "");
			conn.name = args.name;
			let p = state.peers[mn] ??= { clients: null }; // null = 未收过 report，首轮 diff 抑制
			if (p.chan != conn.chan) drop_config_jobs(p);
			p.mac = conn.mac;
			if (args.name) p.name = args.name;
			p.authed = true;
			p.wds_node = null;
			p.info_at = null; // 直到当前连接首次上报前，不复用上次会话的链路
			p.last_seen = time();
			p.chan = conn.chan;   // 存 channel 本体，conn 仅用于关闭时清理
			p.conn = conn;
			push_event("ap_online", conn.mac, conn.name ?? "");
			req.reply({
				ok: true, role: state.cfg.role,
				info: state.cfg.role == "cap" ? self_info() : null,
				alias_ver: state.aliases.ver,
				roam_ver: current_roam_cfg().config_ver,
				// CAP 的 DHCP 租约表：SAP 无 DHCP，借此在子 AP 拓扑显示主机名
				names: state.cfg.role == "cap" ? client_names() : {},
				// 全网络 AP/SSID 概览：子 AP 的开启前检查与主 AP 保持一致
				roster: state.cfg.role == "cap" ? ap_overview() : null,
				// 应用结果同步：子 AP 页面展示与主 AP 相同的漫游结果表
				last_apply: state.cfg.role == "cap" ? state.last_apply : null,
				wds_results: state.cfg.role == "cap" ? wds_rows() : null,
			});
			if ((args.alias_ver ?? 0) < state.aliases.ver)
				push_aliases_to(mn);
			let roam = current_roam_cfg();
			let rsig = roam_sig(roam);
			// ver 落后或内容签名不一致都重新下发：后者用于修复历史遗留的
			// SAP 本地配置与主 AP 不一致（例如只同步了 enabled/ver）
			if (state.cfg.role == "cap" &&
			    ((args.roam_ver ?? -1) < roam.config_ver ||
			     (args.roam_sig && args.roam_sig != rsig)))
				push_roam_to(mn);
			/* 访客配置也要在这里补发：只在保存那一刻推送的话，
			   子 AP 重连后仍会保留本地旧配置（旧密码/旧限速） */
			let ga = guest_cfg();
			if (state.cfg.role == "cap" && (args.guest_ver ?? -1) < ga.ver)
				push_guest_to(mn, ga);
			if (state.cfg.role == "cap")
				push_offload_to(mn);
			// 重连的子 AP 补齐 802.11k 邻居列表（配置版本没变也可能缺失）
			if (state.cfg.role == "cap" && current_roam_cfg().enabled)
				push_neighbors_to(mn);
			// 拓扑页设置过的名称同时作为该 AP 的主机名，重连时补下发
			let al_nm = state.aliases.map[mn]?.name;
			if (state.cfg.role == "cap" && al_nm)
				push_hostname_to(mn, al_nm);
			return 0;
		}
		return 0;
	}

	// authed dispatch
	let mn = macnorm(conn.mac);
	// 重连、移除成员或切换角色后，旧连接的迟到上报不能再改写当前状态。
	if (state.cfg.role != "cap" || state.role_ready == false || state.revoked[mn] ||
	    state.peers[mn]?.conn != conn || !state.peers[mn]?.authed) {
		req.reply({ ok: false, error: "unavailable" });
		return 0;
	}
	switch (req.type) {
	case "get_topomap": {
		let reply = map_part(map_document(), args);
		if (reply.ok && !args.part) {
			try { reply.live = map_live(); }
			catch (e) { reply = { ok: false, error: "unavailable" }; }
		}
		req.reply(reply);
		break;
	}
	case "report_status": {
		let p = state.peers[mn];
		let prev = p.clients;
		p.info = args.info;
		p.info_at = time(); // UDP hello 只更新 last_seen，不能延长链路观测有效期
		// 设备已成为成员：清掉配对前遗留的「新设备」条目。中继 AP 模式切换
		// 后接口 MAC 可能变化，旧条目会以另一个 MAC 继续留在发现列表里。
		delete state.discovered[mn];
		for (let fm in keys(p.info?.ifaces ?? {}))
			delete state.discovered[fm];
		// 成员集合变化会影响全网邻居报告，去抖后统一下发
		schedule_neighbor_sync();
		// 新配对/恢复出厂的子 AP 若没有统一 SSID（或 AP 口被禁用），补发一次；
		// 限频并限制次数，避免对无法应用的设备反复重启无线
		if (state.cfg.role == "cap") {
			if (wifi_ssid_mismatch(p.info?.wifi_all)) {
				if (int(p.wifi_sync_tries ?? 0) < 3 &&
				    time() - (p.wifi_sync_ts ?? 0) >= 300) {
					p.wifi_sync_ts = time();
					p.wifi_sync_tries = int(p.wifi_sync_tries ?? 0) + 1;
					push_wifi_to(mn, wifi_push_list());
				}
			} else {
				p.wifi_sync_tries = 0;
			}
		}
		p.clients = args.clients ?? {};
		p.alias_ver = args.alias_ver ?? 0;
		p.roam_ver = args.roam_ver ?? 0;
		p.roam_sig = args.roam_sig ?? "";
		p.guest_ver = args.guest_ver ?? 0;
		p.kvr = args.kvr ?? null;
		p.last_seen = time();
		if (prev != null) // 首轮 report 不产 join/leave 事件
			diff_events(prev, p.clients, p.info?.name ?? conn.name ?? mn);
		let sample = local_clients();
		owner_events(sample); // SAP 终端表更新后立即重算归属（含跨 AP 迁移）
		if (p.alias_ver < state.aliases.ver)
			push_aliases_to(mn);
		let roam = current_roam_cfg();
		if (p.roam_ver < roam.config_ver ||
		    (p.roam_sig != "" && p.roam_sig != roam_sig(roam)))
			push_roam_to(mn);
		let ga = guest_cfg();
		if (state.cfg.role == "cap" && p.guest_ver < ga.ver)
			push_guest_to(mn, ga);
		let policy = wds_reply(mn, p, conn, args.wds);
		req.reply({ ok: true, alias_ver: state.aliases.ver,
		            wds: policy, wds_results: state.cfg.role == "cap" ? wds_rows() : null,
		            roam_ver: roam.config_ver,
		            ap_bssids: state.cfg.role == "cap" ? topology_bssids() : null,
		            names: state.cfg.role == "cap" ? client_names() : {},
		            roster: state.cfg.role == "cap" ? ap_overview(sample) : null,
		            last_apply: state.cfg.role == "cap" ? state.last_apply : null });
		break;
	}
	case "report_event":
		push_event(args.etype ?? "peer_event", args.mac ?? "", args.info ?? "", args.name ?? "");
		req.reply({ ok: true });
		break;
	case "get_topology":
		if (args.relay) {
			req.reply(map_live(true));
			break;
		}
		req.reply(build_topology());
		break;
	case "get_client_detail": {
		let cmn = macnorm(args.mac);
		let c = local_clients()[cmn];
		if (c)
			req.reply({ ok: true, client: client_node(cmn, c, mn) });
		else
			req.reply({ ok: false });
		break;
	}
	case "alias_update":
		if (state.cfg.role == "cap" &&
		    alias_apply(args.mac, args.name, args.icon, args.note)) {
			alias_broadcast();
			req.reply({ ok: true, ver: state.aliases.ver });
		} else {
			req.reply({ ok: false });
		}
		break;
	case "pin_update": {
		if (state.cfg.role != "cap") { req.reply({ ok: false }); break; }
		let r = pin_apply(args.mac, args.ap ?? "");
		if (r.ok) alias_broadcast();
		req.reply(r);
		break;
	}
	default:
		req.reply({ ok: false, error: "unknown_method" });
	}
	return 0;
}

function srv_accept() {
	while (true) {
		let addr = {};
		let cs = tcp_srv.accept(addr);
		if (!cs) break;
		let conn = { sock: cs, authed: false, nonce: randhex(16) };
		conn.chan = libubus.open_channel(
			cs,
			function(req) { return srv_rx(conn, req); },
			function() { conn_close(conn); });
		conn.chan.request({
			method: "hello",
			data: { mac: state.self.mac, role: state.cfg.role,
			        nonce: conn.nonce },
			return: "ignore",
		});
	}
}

function setup_tcp() {
	tcp_srv = socket.create(socket.AF_INET,
		socket.SOCK_STREAM | socket.SOCK_NONBLOCK, 0);
	if (!tcp_srv) { log("tcp create failed"); return; }
	tcp_srv.setopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, true);
	if (!tcp_srv.bind("0.0.0.0:" + TCP_PORT) || !tcp_srv.listen(8)) {
		log("tcp bind/listen failed: " + socket.error());
		tcp_srv.close(); tcp_srv = null;
		exit(1);   // fail-fast：避免僵尸实例与正常实例竞争
	}
	uloop.handle(tcp_srv.fileno(), srv_accept, uloop.ULOOP_READ);
}

// ------------------------------------------------------- push helpers (CAP)
// 通道写失败时清理对端状态，避免僵尸连接导致守护进程崩溃
function peer_link_dead(mn, what) {
	let p = state.peers[mn];
	log(sprintf("%s to %s failed, marking peer offline", what, mn));
	if (!p) return;
	drop_config_jobs(p);
	p.authed = false;
	p.chan = null;
	if (p.conn) { let c = p.conn; p.conn = null; conn_close(c); }
}

// UDP 定向 leave：TCP 控制通道断开/半开时作为兜底，
// 只有主路由重置角色或删除该子路由才会发送，普通断链不发。
function send_leave_frame(mn) {
	udp_send({
		magic: MAGIC, ver: 1, type: "leave", role: state.cfg.role,
		mac: state.self.mac, ip: state.self.ip, name: state.self.name,
		target: maccolon(mn), nonce: state.self.nonce, ts: time(),
	});
}

// CAP 重置角色前通知所有已认证子AP退出组网，避免它们继续守着
// 已经不存在的 token/CAP
leave_all_peers = function() {
	let sent = 0;
	wds_forget_member(null); // 包括离线或已从内存中老化的成员
	for (let mn, p in state.peers) {
		revoked_add(mn);
		send_leave_frame(mn);
		if (!p.authed || !p.chan) continue;
		try {
			p.chan.defer({
				method: "leave", data: {},
				cb: function() {},
			});
			sent++;
		} catch (e) {}
	}
	return sent;
};

push_aliases_to = function(mn) {
	let p = state.peers[mn];
	if (!p?.authed || !p.chan) return;
	try {
		p.chan.defer({
			method: "push_aliases",
			data: { aliases: state.aliases },
			cb: function() {},
		});
	} catch (e) {
		peer_link_dead(mn, "push_aliases");
	}
};

// 同一秒也可能保存多次。回执只保留操作编号和结果，不保留含口令的配置。
let receipt_seq = 0;
function config_receipt(results) {
	receipt_seq++;
	return { ts: time(), op: sprintf("%d-%d", daemon_started, receipt_seq), results };
}

function member_receipt(results, mn, p) {
	let row = { ap: p.mac ?? maccolon(mn), name: p.info?.name ?? p.name ?? mn,
	            ok: null, error: "pending" };
	push(results, row);
	return row;
}

// 仅合并 auth/report 触发的重复同步。用户主动保存一定发送，并将回调绑定到
// 本次保存的那一行，避免在途旧请求的回执或超时改写下一次保存的结果。
function push_config(mn, method, data, row) {
	let p = state.peers[mn];
	if (!p?.authed || !p.chan) {
		if (row) { row.ok = false; row.error = "offline"; }
		return false;
	}
	p.config_jobs ??= {};
	if (!row && p.config_jobs[method]?.chan == p.chan) return true;
	let job = { chan: p.chan, row };
	p.config_jobs[method] = job;
	function finish(m) {
		if (p.config_jobs?.[method] != job) return;
		delete p.config_jobs[method];
		if (!row) return;
		if (state.peers[mn] != p || !p.authed || p.chan != job.chan)
			m = { ok: false, error: "offline" };
		row.ok = m?.ok === true;
		row.error = m?.error ?? null;
		if (method == "push_roam_config") {
			row.ver = m?.ver ?? null;
			if (m?.kvr) row.kvr = m.kvr;
			if (data.roam.enabled && m?.nr_ok != null) row.nr_ok = m.nr_ok;
		}
	}
	try {
		let request = p.chan.defer({
			method, data,
			cb: function(rc, m) { finish(rc == 0 && m ? m : { ok: false, error: "timeout" }); },
		});
		if (request) return true;
		finish({ ok: false, error: "offline" });
	} catch (e) {
		finish({ ok: false, error: "offline" });
		peer_link_dead(mn, method);
	}
	return false;
}

push_roam_to = function(mn, row) {
	return push_config(mn, "push_roam_config", {
		roam: current_roam_cfg(), members: member_list(), neighbors: member_nr(),
	}, row);
};

push_wifi_to = function(mn, ssids, row) {
	return push_config(mn, "push_wifi_config", { ssids }, row);
};

push_guest_to = function(mn, cfg, row) {
	return push_config(mn, "push_guest_config", { guest: cfg }, row);
};

push_offload_to = function(mn, on, row) {
	if (on == null) {
		let cur = uci.cursor();
		cur.load("firewall");
		on = cur.get("firewall", "@defaults[0]", "flow_offloading") == "1";
	}
	return push_config(mn, "push_offload", { enabled: !!on }, row);
};

// ------------------------------------------------------------------ ubus API
function find_client(key) {
	let local = local_clients();
	let leases = parse_leases();
	let neigh = parse_neigh();
	let best = null;
	for (let mn in device_members_of(key)) {
		let c = local[mn], pmn = macnorm(state.self.mac), ap = state.self.name;
		if (!c) {
			for (let pk, p in state.peers) {
				if (!p.clients?.[mn]) continue;
				c = p.clients[mn]; pmn = pk;
				ap = p.info?.name ?? p.name ?? pk;
				break;
			}
		}
		if (!c) continue;
		if (c.ip == null) c.ip = leases[mn]?.ip ?? neigh[mn]?.ip ?? null;
		if (c.hostname == null) c.hostname = leases[mn]?.hostname ?? null;
		if (!best || (c.type == "wifi" && best.c.type != "wifi") ||
		    (c.rssi != null && (best.c.rssi == null || int(c.rssi) > int(best.c.rssi))))
			best = { mn, c, pmn, ap };
	}
	if (!best) return null;
	return { node: client_node(best.mn, best.c, best.pmn), ap: best.ap };
}

// 按需查两端的实时软件转发表。不能用拓扑的 wired_seen 缓存或 warm 发送
// 成功替代本次采样，也不要为了查询而触发状态机、学习帧或端口修复。
function wds_client_path(mac) {
	let id = topology_bssid_key(mac);
	if (!id) return { error: "invalid_mac" };
	if (state.brdev != "br-lan") return { error: "bridge" };
	let fdb = parse_fdb(), port = fdb[id] ?? null, ports = {}, reports = [];
	let now = time(), lease = parse_leases()[id];
	let names = [ "wr-wds" ];
	let relay = wds_relay_owned(wds_cursor());
	if (relay) push(names, "wr-relay");
	if (port && port != "wr-wds" && match(port, /^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$/)) push(names, port);
	for (let path in fs.glob("/sys/class/net/br-lan/brif/wr-*.sta*/state") ?? []) {
		let m = match(path, /^\/sys\/class\/net\/br-lan\/brif\/(wr-(wds|relay)\.sta[0-9]+)\/state$/);
		if (m && (m[2] == "wds" || relay)) push(names, m[1]);
	}
	for (let name in names) {
		let base = "/sys/class/net/br-lan/brif/" + name;
		if (!fs.access(base)) continue;
		let flags = {};
		for (let k in [ "state", "learning", "unicast_flood", "broadcast_flood", "multicast_flood",
		                "hairpin_mode", "isolated", "multicast_to_unicast", "neigh_suppress", "proxyarp_wifi" ]) {
			let v = trim(fs.readfile(base + "/" + k) ?? "");
			flags[k] = match(v, /^[0-9]+$/) ? int(v) : null;
		}
		ports[name] = flags;
	}
	// UCI 的 wds=1 只是配置意图。部分 iw/驱动会省略 4addr，不能按 off 报。
	if (state.cfg.role == "sap" && ports["wr-wds"]) {
		let info = cmd_output("iw dev wr-wds info 2>/dev/null");
		ports["wr-wds"].four_addr = null;
		for (let line in split(info, "\n")) {
			let mode = match(trim(line), /^4addr:[ \t]*(on|off)$/);
			if (mode) { ports["wr-wds"].four_addr = mode[1]; break; }
		}
	}
	if (state.cfg.role == "cap") {
		for (let mn, p in state.peers) {
			let c = p.clients?.[id];
			if (!p.authed || p.info?.role != "sap" || p.info_at == null || now < p.info_at ||
			    now - p.info_at > PEER_TTL || c?.type != "wired" || !c.port) continue;
			push(reports, { ap: maccolon(mn), age: now - p.info_at, port: c.port,
			                wds: !!p.info.uplink?.wds, ap_fdb_port: fdb[mn] ?? null });
		}
	}
	let cap = state.cfg.role == "sap" ? macnorm(state.link?.cap_mac || state.cfg.cap_mac || "") : "";
	return { mac: maccolon(id), fdb_port: port, cap_fdb_port: cap ? (fdb[cap] ?? null) : null, ports, reports,
	         lease_ip: lease && (!lease.expires || lease.expires > now) ? lease.ip : null,
	         neighbor_ip: parse_neigh()[id]?.ip ?? null };
}

// 决定原生自动 steering 是否接管：外部 usteer/DAWN 优先，本机配置和已落盘能力其次。
function native_steering_owner(roam, kvr) {
	let objects = ubusc.list();
	if (type(objects) != "array") return "unknown";
	if (index(objects, "usteer") >= 0) return "usteer";
	if (index(objects, "dawn") >= 0) return "dawn";
	if (state.role_ready == false) return "unknown";
	if (state.cfg.role != "cap" && state.cfg.role != "sap") return "none";
	if (!roam.enabled || !roam.v_bss_transition || !length(roam.ssids) ||
	    roam.rssi_threshold == null || roam.rssi_threshold >= 0) return "none";
	// 单 AP 无处分流。还要核实选中 SSID 的 11v 和 BSS Transition 已落盘。
	for (let mn, p in state.peers) {
		if (p.authed) return (kvr ?? applied_kvr(roam.ssids)).v ? "wifiroam" : "none";
	}
	return "none";
}

let api_obj = {
	get_topomap: {
		args: { ubus_rpc_session: "", rev: "", part: 0 },
		call: function(req) { return map_read(req.args); },
	},
	set_topomap: {
		args: { ubus_rpc_session: "", rev: "", part: 0, more: false, upload: "", data: "" },
		call: function(req) { return map_write(req.args); },
	},
	get_wds: {
		args: { ubus_rpc_session: "", mac: "" },
		call: function(req) {
			let result = wds_get();
			if (req.args?.mac) result.client_path = wds_client_path(req.args.mac);
			return result;
		},
	},
	set_wds: {
		args: { ubus_rpc_session: "", enabled: false, radio: "", ssid: "", key: "", auto: false, member: "", parent: "" },
		call: function(req) { return wds_set(req.args); },
	},
	status: {
		args: { ubus_rpc_session: "" },
		call: function(req) {
			let peers = topology_peers(time()), peers_total = length(keys(peers));
			let online = 0, devices = {};
			for (let mn, row in peers) if (row.online) online++;
			let owners = topology_owners(local_clients(), macnorm(state.self.mac), peers);
			for (let mn in keys(owners)) devices[device_key(mn)] = true;
			let nclients = length(keys(devices));
			let roam = current_roam_cfg();
			let kvr = applied_kvr(roam.ssids);
			return {
				version: DAEMON_VERSION,
				daemon_started: daemon_started,
				kvr, steering_owner: native_steering_owner(roam, kvr),
				role: state.cfg.role,
				role_ready: state.role_ready != false,
				name: state.self.name,
				mac: state.self.mac, ip: state.self.ip,
				cap_ip: state.cfg.cap_ip != "" ? state.cfg.cap_ip : state.cap_learned,
				model: state.self.model, firmware: state.self.firmware,
				uptime: self_uptime(),
				peers_online: online, peers_total,
				clients_total: nclients,
				roam,
				alias_ver: state.aliases.ver,
				// SAP 自身不产生这些结果，用 CAP 下发的同一份数据展示
				last_apply: state.cfg.role == "sap"
					? state.cap_last_apply : state.last_apply,
				results_from_cap: state.cfg.role == "sap" &&
					state.cap_last_apply != null,
			};
		},
	},
	topology: {
		args: { ubus_rpc_session: "", relay: false },
		call: function(req) {
			if (req.args.relay) return relay_read();
			device_group_refresh();
			return build_topology();
		},
	},
	device_history: {
		args: { ubus_rpc_session: "" },
		call: function(req) {
			device_group_refresh();
			return devlist_view();
		},
	},
	wake: {
		args: { ubus_rpc_session: "", mac: "" },
		call: function(req) {
			let key = device_key(req.args.mac ?? "");
			if (!state.devices[key]) {
				key = macnorm(req.args.mac ?? "");
				if (!state.devices[key])
					return { ok: false, error: "unknown_device" };
			}
			if (state.devices[key].online)
				return { ok: false, error: "already_online" };
			let members = device_members_of(key);
			if (!length(members))
				return { ok: false, error: "invalid_mac" };
			let sent = 0;
			for (let mn in members)
				if (length(mn) == 12) sent += wol_send(mn);
			if (!sent) return { ok: false, error: "send_failed" };
			return { ok: true, sent, mac: maccolon(members[0]) };
		},
	},
	client_detail: {
		args: { ubus_rpc_session: "", mac: "" },
		call: function(req) {
			let mac = req.args.mac;
			if (!mac) return libubus.STATUS_INVALID_ARGUMENT;
			let r = find_client(devnorm(mac));
			if (!r) return libubus.STATUS_NOT_FOUND;
			return { ok: true, client: r.node, ap: r.ap };
		},
	},
	set_alias: {
		args: { ubus_rpc_session: "", mac: "", name: "", icon: "", note: "" },
		call: function(req) {
			let a = req.args;
			if (!a.mac) return libubus.STATUS_INVALID_ARGUMENT;
			if (state.cfg.role == "sap" && state.link?.authed) {
				// forward to CAP; CAP broadcasts the new alias table
				try {
					state.link.chan.defer({
						method: "alias_update",
						data: { mac: a.mac, name: a.name, icon: a.icon, note: a.note },
						cb: function() {},
					});
				} catch (e) {
					sap_disconnect();
					return { ok: false, error: "link_down" };
				}
				return { ok: true, forwarded: true };
			}
			if (!alias_apply(a.mac, a.name, a.icon, a.note))
				return { ok: false, error: "invalid_mac" };
			alias_broadcast();
			return { ok: true, ver: state.aliases.ver };
		},
	},
	set_pin: {
		args: { ubus_rpc_session: "", mac: "", ap: "" },
		call: function(req) {
			let a = req.args;
			if (!a.mac) return libubus.STATUS_INVALID_ARGUMENT;
			// SAP 侧改动交给 CAP 统一保存并广播，避免各 AP 记录不一致
			if (state.cfg.role == "sap" && state.link?.authed) {
				try {
					state.link.chan.defer({
						method: "pin_update",
						data: { mac: a.mac, ap: a.ap ?? "" },
						cb: function() {},
					});
				} catch (e) {
					sap_disconnect();
					return { ok: false, error: "link_down" };
				}
				return { ok: true, forwarded: true };
			}
			let r = pin_apply(a.mac, a.ap ?? "");
			if (r.ok) alias_broadcast();
			return r;
		},
	},
	ungroup_device: {
		args: { ubus_rpc_session: "", mac: "" },
		call: function(req) {
			if (state.cfg.role != "cap")
				return { ok: false, error: "not_cap" };
			let mn = macnorm(req.args.mac ?? "");
			if (length(mn) != 12)
				return { ok: false, error: "invalid_mac" };
			let r = device_ungroup(mn);
			if (r.ok) {
				ban_apply(true);
			}
			return r;
		},
	},
	set_role: {
		args: { ubus_rpc_session: "", role: "" },
		call: function(req) {
			let r = req.args.role;
			if (index([ "cap", "sap", "unconfigured" ], r) < 0)
				return libubus.STATUS_INVALID_ARGUMENT;
			if (r == "sap")
				return { ok: false, error: "sap_via_pairing" };
			if (state.role_ready == false) return { ok: false, error: "busy" };
			if (r == state.cfg.role) return { ok: true, role: r };
			let was_cap = state.cfg.role == "cap";
			if (wd.phase != "off")
				return { ok: false, error: "disable_wds_first" };
			let token = r == "cap" ? new_network_token() : "";
			if (token == null) return { ok: false, error: "random" };
			if (!save_config({ role: r, name: state.cfg.name, enabled: state.cfg.enabled,
			                   token, cap_ip: "", cap_mac: "" })) return { ok: false, error: "commit" };
			state.role_ready = false;
			if (r == "unconfigured") {
				// 先让所有在线子AP退出组网，再清理本机；稍等片刻
				// 让 leave 帧写出去，避免连接被立即断开
				if (was_cap) leave_all_peers();
				later(400, apply_role_change);
			} else {
				apply_role_change();
			}
			return { ok: true, role: r };
		},
	},
	get_roam: {
		args: { ubus_rpc_session: "" },
		call: function(req) {
			// SAP 侧用 CAP 下发的全网络概览，避免 SSID 组 AP 数量与成员列表
			// 只看到本机（显示 1 台）而与主AP不一致
			let use_roster = (state.cfg.role == "sap" && state.roster?.groups);
			let members = member_list();
			if (use_roster && type(state.roster.aps) == "array") {
				members = [];
				for (let a in state.roster.aps)
					push(members, { mac: maccolon(a.id), name: a.name ?? a.id });
			}
			return {
				roam: current_roam_cfg(),
				groups: use_roster ? state.roster.groups : ssid_groups(),
				members,
				kvr: applied_kvr(current_roam_cfg().ssids),
			};
		},
	},
	set_roam: {
		args: {
			ubus_rpc_session: "",
			enabled: false, ssids: [], r_fast: true, ft_mode: "",
			ft_over_ds: false, k_neighbor: false,
			k_beacon: false, v_bss_transition: false,
			rssi_profile: "", rssi_threshold: 0,
		},
		call: function(req) {
			let a = req.args;
			if (state.cfg.role != "cap")
				return { ok: false, error: "not_cap" };
			let profile = a.rssi_profile ?? "balanced";
			if (index([ "aggressive", "balanced", "conservative", "custom" ], profile) < 0)
				profile = "balanced";
			let threshold = int(a.rssi_threshold ?? 0);
			if (profile != "custom" || threshold == 0)
				threshold = rssi_preset(profile);
			if (threshold > -30) threshold = -30;
			if (threshold < -95) threshold = -95;
			let cur = uci.cursor();
			if (!cur.load("wifiroam")) return { ok: false, error: "commit" };
			let ver = int(cur.get("wifiroam", "roam", "config_ver") ?? "0") + 1;
			// CAP 与 SAP 共用同一条写入路径，不能提前公布尚未落盘的版本。
			let roam = { enabled: !!a.enabled, ssids: a.ssids ?? [], r_fast: !!a.r_fast,
			             ft_mode: a.ft_mode == "explicit" ? "explicit" : "simple", ft_over_ds: !!a.ft_over_ds,
			             k_neighbor: !!a.k_neighbor, k_beacon: !!a.k_beacon, v_bss_transition: !!a.v_bss_transition,
			             rssi_profile: profile, rssi_threshold: threshold, config_ver: ver };
			let members = member_list();
			let results = [];
			let lr = apply_roam_local(roam, members);
			if (!lr.ok) return lr;
			// 主AP 自己也写一份邻居报告，客户端在 CAP 上同样能收到候选列表
			let nr_ok = null;
			if (roam.enabled) {
				let nr = member_nr();
				nr_ok = apply_neighbors(nr);
				state._nr_sig = neighbor_sig(nr);
			}
			push(results, { ap: state.self.mac, name: state.self.name, role: "cap",
			                ok: lr.ok, ver: lr.ver, nr_ok, kvr: applied_kvr(roam.ssids) });
			// 先落 last_apply，再推送，才能收集到各 SAP 的异步回执
			state.last_apply = { ts: time(), ver, results };
			for (let mn, p in state.peers) {
				if (!p.authed) continue;
				push_roam_to(mn, member_receipt(results, mn, p));
			}
			return { ok: true, ver, results };
		},
	},
	precheck: {
		args: { ubus_rpc_session: "" },
		call: function(req) { return precheck(); },
	},
	// 「无线设置」：读取本机 SSID / 密码状态（SAP 上也返回本机值，仅展示）
	get_wifi: {
		args: { ubus_rpc_session: "" },
		call: function(req) {
			let s = wifi_summary();
			s.role = state.cfg.role;
			s.last = state.last_wifi ?? null;
			return s;
		},
	},
	// 改名 / 改密码：主AP 生效后同步到所有已配对 AP。
	// ifaces = [{ band, ssid, key }]：每个频段一个名称/密码（多频合一时各项相同）
	set_wifi: {
		args: { ubus_rpc_session: "", unified: false, ifaces: [] },
		call: function(req) {
			if (state.cfg.role != "cap")
				return { ok: false, error: "not_cap" };
			let list = req.args.ifaces;
			if (type(list) != "array" || length(list) < 1)
				return { ok: false, error: "ssid_invalid" };

			let ssids = [];
			for (let it in list) {
				let ssid = trim(it.ssid ?? "");
				let key = it.key ?? "";
				if (length(ssid) < 1 || length(ssid) > 32)
					return { ok: false, error: "ssid_invalid" };
				// WPA2/WPA3 的口令为 8-63 字符；64 位十六进制也接受（原始 PSK）
				if (key != "" && (length(key) < 8 || length(key) > 64))
					return { ok: false, error: "key_invalid" };
				push(ssids, { band: it.band ?? "?", ssid: ssid, key: key });
			}

			// 密码留空 = 使用主路由当前密码：按频段读取本机现有口令补全，
			// 统一无线后子 AP 会改成与主路由相同的密码，而不是保留各自旧密码
			let cur0 = uci.cursor();
			cur0.load("wireless");
			let cur_key = {};
			cur0.foreach("wireless", "wifi-iface", function(s) {
				if (s.wifiroam_guest == "1" || s.wifiroam_backhaul == "1") return;
				if (s.mode && s.mode != "ap") return;
				let band = cur0.get("wireless", s.device, "band") ?? "?";
				if (cur_key[band] == null) cur_key[band] = s.key ?? "";
			});
			for (let it in ssids)
				if (it.key == "" && (cur_key[it.band] ?? "") != "")
					it.key = cur_key[it.band];
			// 多频合一：各频段强制使用同一个口令（取第一个非空值），
			// 避免 2.4G/5G 原本密码不同导致合一后终端连不上
			if (req.args.unified) {
				let common = "";
				for (let it in ssids)
					if (it.key != "") { common = it.key; break; }
				if (common != "")
					for (let it in ssids)
						it.key = common;
			}

			// 漫游组记录里的 SSID 跟随改名（两频段同名时按频段逐条映射）
			let pairs = [];
			for (let it in wifi_summary().ifaces) {
				for (let s in ssids)
					if (s.band == it.band) push(pairs, { old: it.ssid, new: s.ssid });
			}
			let lr = apply_wifi_local(ssids);
			if (lr.ok && !roam_rename_ssids(pairs)) lr = { ok: false, error: "commit" };

			let results = [ { ap: state.self.mac, name: state.self.name,
			                 ok: lr.ok, error: lr.ok ? null : lr.error } ];
			state.last_wifi = config_receipt(results);
			if (!lr.ok) return { ok: false, error: lr.error, op: state.last_wifi.op, results };
			for (let mn, p in state.peers) {
				if (!p.authed) continue;
				push_wifi_to(mn, ssids, member_receipt(results, mn, p));
			}
			return { ok: lr.ok, op: state.last_wifi.op, results };
		},
	},
	// 访客网络：读取本机配置（SAP 上也返回本机值）
	get_guest: {
		args: { ubus_rpc_session: "" },
		call: function(req) { return guest_summary(); },
	},
	// 保存访客网络：主AP 生效后同步到所有已配对 AP
	set_guest: {
		args: {
			ubus_rpc_session: "", enabled: false, ssid: "", key: "",
			bandwidth: 0, schedule: false, start: "", end: "",
			allow_lan: false, open: false,
		},
		call: function(req) {
			if (state.cfg.role != "cap")
				return { ok: false, error: "not_cap" };
			let a = req.args;
			let prev = guest_cfg();
			let enabled = a.enabled ? true : false;
			let ssid = trim(a.ssid ?? "");
			let key = a.key ?? "";
			// 开放网络（无密码）：显式标记，避免和「留空沿用旧密码」混淆
			let open_net = a.open ? true : false;

			if (open_net)
				key = "";
			else if (key == "")
				key = prev.key;

			if (enabled) {
				if (length(ssid) < 1 || length(ssid) > 32)
					return { ok: false, error: "ssid_invalid" };
				if (!open_net) {
					// 密码留空沿用旧密码，密码框只改名称时不必重输
					if (key == "") return { ok: false, error: "key_invalid" };
					if (length(key) < 8 || length(key) > 64)
						return { ok: false, error: "key_invalid" };
				}
			}
			if (key != "" && (length(key) < 8 || length(key) > 64))
				return { ok: false, error: "key_invalid" };

			let start = trim(a.start ?? prev.start);
			let end = trim(a.end ?? prev.end);
			if (hhmm_minutes(start) == null || hhmm_minutes(end) == null)
				return { ok: false, error: "time_invalid" };

			let bandwidth = int(a.bandwidth ?? 0);
			if (bandwidth < 0) bandwidth = 0;
			if (bandwidth > 1000) bandwidth = 1000;

			let cfg = {
				enabled: enabled,
				ssid: ssid != "" ? ssid : prev.ssid,
				key: key,
				bandwidth: bandwidth,
				schedule: a.schedule ? true : false,
				start: start, end: end,
				allow_lan: a.allow_lan ? true : false,
				ver: prev.ver + 1,
			};

			if (!guest_save_local(cfg))
				return { ok: false, error: "invalid" };
			let lr = apply_guest_local(guest_cfg());

			let results = [ { ap: state.self.mac, name: state.self.name,
			                 ok: lr.ok, error: lr.ok ? null : "invalid" } ];
			state.last_guest = config_receipt(results);
			for (let mn, p in state.peers) {
				if (!p.authed) continue;
				push_guest_to(mn, cfg, member_receipt(results, mn, p));
			}
			return { ok: lr.ok, op: state.last_guest.op, results };
		},
	},
	discover: {
		args: { ubus_rpc_session: "" },
		call: function(req) {
			let out = [];
			let known = member_mac_set();
			for (let mn, d in state.discovered) {
				if (known[mn]) continue;   // 已配对成员，含其全部接口 MAC
				push(out, {
					mac: d.mac, ip: d.ip, lan_ip: d.lan_ip ?? null,
					name: d.name, model: d.model, last_seen: d.last_seen,
				});          // 不下发 nonce，配对所需凭据仅留在守护进程内
			}
			return { devices: out };
		},
	},
	pair: {
		args: { ubus_rpc_session: "", mac: "" },
		call: function(req) {
			let mac = req.args.mac;
			if (!mac) return libubus.STATUS_INVALID_ARGUMENT;
			if (state.cfg.role != "cap")
				return { ok: false, error: "not_cap" };
			let mn = macnorm(mac);
			let d = state.discovered[mn];
			if (!d) return { ok: false, error: "not_found" };
			if (!d.ip) return { ok: false, error: "no_ip" };
			// 重新配对时解除之前的删除标记
			revoked_del(mn);

			let addr = socket.sockaddr({ address: d.ip, port: TCP_PORT });
			let sock = socket.create(socket.AF_INET,
				socket.SOCK_STREAM | socket.SOCK_NONBLOCK, 0);
			if (!addr || !sock) return { ok: false, error: "socket" };
			sock.connect(addr);
			let done = false, closed = false;
			let chan = null;
			// 不能在 channel 回调里直接 disconnect：ubus 通道还在处理
			// 当前响应，立即释放会踩到已释放的对象，导致守护进程崩溃、
			// procd 5 秒后重新拉起（页面一直转圈）。
			function close_chan() {
				if (closed) return;
				closed = true;
				let c = chan;
				chan = null;
				if (c) { try { c.disconnect(); } catch (e) {} }
			}
			chan = libubus.open_channel(sock,
				function(req2) {
					if (req2.type == "hello" && chan) {
						try {
							let request = chan.defer({
								method: "join",
								data: {
									token: state.cfg.token,
									cap_ip: state.self.ip,
									nonce_echo: d.nonce,
									// 配对成功后把新节点切到中继 AP 模式
									relay_ap: true,
								},
								cb: function(rc, m) {
									if (done) return;
									done = true;
									if (rc == 0 && m?.ok) {
										push_event("paired", d.mac, d.ip);
										// 同一 daemon 实例在切换角色前可能已用另一个接口
										// MAC 发过发现广播，按 nonce 一并清除，避免刚添加
										// 的设备又出现在「发现新设备」列表里
										let drop = [];
										for (let key, item in state.discovered)
											if (key == mn ||
											    (d.nonce != null && item.nonce == d.nonce))
												push(drop, key);
										for (let key in drop)
											delete state.discovered[key];
									}
									later(0, close_chan);
								},
							});
							if (!request) later(0, close_chan);
						} catch (e) {
							later(0, close_chan);
						}
					}
					return 0;
				},
				function() { done = true; closed = true; chan = null; });
			later(8000, function() {
				if (!done) {
					done = true;
					close_chan();
				}
			});
			return { ok: true, ip: d.ip };
		},
	},
	unpair: {
		args: { ubus_rpc_session: "", mac: "" },
		call: function(req) {
			let mac = req.args.mac;
			if (!mac) return libubus.STATUS_INVALID_ARGUMENT;
			if (state.cfg.role != "cap")
				return { ok: false, error: "not_cap" };
			let mn = macnorm(mac);
			let p = state.peers[mn];
			if (!p) return { ok: false, error: "not_found" };
			// TCP 与 UDP 双通道通知：子路由据此关闭中继 AP 模式并恢复接口。
			// 同时记入删除列表，子路由当时离线、错过通知时重连也会被拒绝。
			revoked_add(mn);
			wds_forget_member(mn);
			send_leave_frame(mn);
			drop_config_jobs(p);
			if (p.chan)
				try {
					p.chan.defer({
						method: "leave", data: {},
						cb: function() {},
					});
				} catch (e) {}
			delete state.peers[mn];
			schedule_neighbor_sync();
			push_event("unpaired", maccolon(mn), p.name ?? "");
			return { ok: true };
		},
	},
	roam_log: {
		args: { ubus_rpc_session: "", limit: 0 },
		call: function(req) {
			let limit = int(req.args.limit ?? 50);
			if (limit <= 0) limit = 50;
			if (limit > MAX_EVENTS) limit = MAX_EVENTS;
			let ev = state.events;
			if (length(ev) > limit)
				ev = slice(ev, length(ev) - limit);
			return { events: ev };
		},
	},
	ban_list: {
		args: { ubus_rpc_session: "" },
		call: function(req) {
			let lt = localtime(time());
			let nowmin = int(lt.hour) * 60 + int(lt.min);
			let items = [];
			for (let b in ban_read()) {
				push(items, {
					mac: b.mac, name: b.name, global: b.global == true,
					timeon: b.timeon, timeoff: b.timeoff,
					weekdays: b.weekdays,
					active: state.ban.enabled && ban_in_window(b, lt, nowmin),
				});
			}
			return {
				ok: state.cfg.role == "cap",
				error: state.cfg.role == "cap" ? "" : "not_cap",
				enabled: state.ban.enabled,
				items,
				blocked: sort(keys(state.ban.active)),
			};
		},
	},
	set_ban: {
		args: { ubus_rpc_session: "", enabled: false },
		call: function(req) {
			if (state.cfg.role != "cap")
				return { ok: false, error: "not_cap" };
			let on = req.args.enabled ? true : false;
			let cur = uci.cursor();
			cur.load("wifiroam");
			if (cur.get("wifiroam", "schedule") == null)
				cur.set("wifiroam", "schedule", "schedule");
			cur.set("wifiroam", "schedule", "enabled", on ? "1" : "0");
			cur.commit("wifiroam");
			state.ban.enabled = on;
			ban_apply(true);
			return { ok: true, enabled: on };
		},
	},
	ban_set: {
		args: { ubus_rpc_session: "", mac: "", name: "",
		        timeon: "", timeoff: "", weekdays: "" },
		call: function(req) {
			if (state.cfg.role != "cap")
				return { ok: false, error: "not_cap" };
			let a = req.args;
			let raw = sprintf("%s", a.mac ?? "");
			let global = raw == "*";
			let mn = global ? "*" : device_key(raw);
			if (!global && length(mn) != 12 && !match(mn, /^g[0-9a-f]{12}$/))
				return { ok: false, error: "invalid_mac" };
			let on = ban_hm(a.timeon), off = ban_hm(a.timeoff);
			if (on == null || off == null)
				return { ok: false, error: "invalid_time" };
			let days = ban_weekdays(a.weekdays);
			if (!length(days))
				return { ok: false, error: "invalid_weekdays" };
			let name = a.name ?? "";
			if (name == "" && !global)
				name = find_client(mn)?.node?.name ?? "";

			let cur = uci.cursor();
			cur.load("wifiroam");
			let sid = null, old = [];
			cur.foreach("wifiroam", "ban", function(s) {
				let smac = sprintf("%s", s.mac ?? "");
				let hit = global ? (smac == "*") : (device_key(smac) == mn);
				if (hit) {
					if (!sid) sid = s[".name"];
					push(old, s[".name"]);
				}
			});
			if (!sid) {
				sid = cur.add("wifiroam", "ban");
				cur.set("wifiroam", sid, "mac", mn);
			}
			cur.set("wifiroam", sid, "mac", mn);
			cur.set("wifiroam", sid, "name", name);
			cur.delete("wifiroam", sid, "enabled");
			cur.set("wifiroam", sid, "timeon", ban_hm_str(on));
			cur.set("wifiroam", sid, "timeoff", ban_hm_str(off));
			cur.set("wifiroam", sid, "weekdays", join(" ", days));
			for (let id in old)
				if (id != sid) cur.delete("wifiroam", id);
			cur.commit("wifiroam");
			// 首次保存时段时总开关默认开启（已显式关闭的保持关闭）
			ban_reload_enabled();
			ban_apply(true);
			let blocked = false;
			if (global) {
				blocked = length(keys(state.ban.active)) > 0;
			} else {
				for (let member in device_members_of(mn))
					if (state.ban.active[member]) blocked = true;
			}
			return { ok: true, mac: mn, blocked };
		},
	},
	ban_del: {
		args: { ubus_rpc_session: "", mac: "" },
		call: function(req) {
			if (state.cfg.role != "cap")
				return { ok: false, error: "not_cap" };
			let raw = sprintf("%s", req.args.mac ?? "");
			let global = raw == "*";
			let mn = global ? "*" : device_key(raw);
			let cur = uci.cursor();
			cur.load("wifiroam");
			let old = [];
			cur.foreach("wifiroam", "ban", function(s) {
				let smac = sprintf("%s", s.mac ?? "");
				let hit = global ? (smac == "*") : (device_key(smac) == mn);
				if (hit) push(old, s[".name"]);
			});
			if (!length(old)) return { ok: false, error: "not_found" };
			for (let sid in old) cur.delete("wifiroam", sid);
			cur.commit("wifiroam");
			ban_reload_enabled();
			ban_apply(true);
			return { ok: true };
		},
	},
	/* 硬件/软件 flow offload 状态：fw4 的 flowtable 一旦命中，后续数据包会绕过
	   netfilter 链。这里读 fw4 的实际 forward 链判断是否真的生效。 */
	offload_status: {
		args: { ubus_rpc_session: "" },
		call: function(req) {
			let cur = uci.cursor();
			cur.load("firewall");
			let sw = cur.get("firewall", "@defaults[0]", "flow_offloading") == "1";
			let hw = cur.get("firewall", "@defaults[0]", "flow_offloading_hw") == "1";
			let active = index(cmd_output("nft list chain inet fw4 forward 2>/dev/null"),
				"flow add") >= 0;
			return { enabled: sw, hw: hw, active: active,
			         role: state.cfg.role,
			         last: state.last_offload };
		},
	},
	set_offload: {
		args: { ubus_rpc_session: "", enabled: false },
		call: function(req) {
			// 硬件加速统一由主 AP 控制，子 AP 不接受本机开关操作
			if (state.cfg.role != "cap")
				return { ok: false, error: "not_cap" };
			let on = req.args.enabled ? true : false;
			let ok = offload_apply(on);
			if (!ok)
				return { ok: false, error: "no_firewall_defaults" };
			let results = [ { ap: state.self.mac, name: state.self.name, ok: true } ];
			state.last_offload = config_receipt(results);
			state.last_offload.enabled = on;
			for (let mn, p in state.peers) {
				if (!p.authed) continue;
				push_offload_to(mn, on, member_receipt(results, mn, p));
			}
			return { ok: true, enabled: on, op: state.last_offload.op, results };
		},
	},
};

// ------------------------------------------------------- RSSI steering (11v)
// 信号低于阈值时，通过 hostapd 的 BSS Transition Management 主动引导终端
// 切换到更合适的 AP。CAP/SAP 各自对自己下挂的终端执行，避免跨节点转发。
// 采样只读 hostapd 客户端表，出现弱信号时再按需查询租约、ARP 和邻居报告。
function wifi_stations(ifaces) {
	let out = [];
	ifaces ??= wifi_ifaces();
	// AP 自身接口（STA 上联口等）不是终端，不参与引导
	let excl = {};
	for (let m in keys(state.self.ifaces ?? {})) excl[m] = true;
	for (let pmn, p in state.peers)
		for (let m in keys(p.info?.ifaces ?? {})) excl[m] = true;
	for (let w in ifaces) {
		if (!w.ifname) continue;
		let res = ubusc.call("hostapd." + w.ifname, "get_clients");
		if (!res?.clients) continue;
		for (let mac, ci in res.clients) {
			let mn = macnorm(mac);
			if (length(mn) != 12 || excl[mn] || !ci || ci.authorized === false || ci.authorized === 0) continue;
			push(out, {
				mn, mac: uc(mac), ifname: w.ifname, ssid: w.ssid,
				rssi: ci.signal ?? null,
				connected_time: ci.connected_time ?? null,
			});
		}
	}
	return out;
}

function steer_tick() {
	let roam = current_roam_cfg();
	let now = time();
	// 终端离开后仍保留短期冷却，过期独立清理，避免随机 MAC 长期积累。
	for (let mn in keys(state.steer_last))
		if (now < state.steer_last[mn] || now - state.steer_last[mn] >= STEER_COOLDOWN)
			delete state.steer_last[mn];
	for (let mn in keys(state.steer_mute))
		if (now >= state.steer_mute[mn] || state.steer_mute[mn] - now > STEER_BACKOFF)
			delete state.steer_mute[mn];
	if (native_steering_owner(roam) != "wifiroam") {
		// 交还主导权后重新采样。
		state.steer_assoc = {};
		state.steer_low = {};
		state.steer_tries = {};
		return;
	}
	let threshold = roam.rssi_threshold;

	// 同一 MAC 同时出现在多个 BSS 时无法确定当前关联口，等下次采样。
	let ifaces = wifi_ifaces();
	let stations = wifi_stations(ifaces);
	let stmap = {}, seen = {}, leases, neigh, pool, bssid_of = {};
	for (let s in stations) stmap[s.mn] = (s.mn in stmap) ? null : s;
	for (let s in stations) {
		let mn = s.mn;
		if (!stmap[mn]) continue;
		seen[mn] = true;
		// 关联时刻本机自己记：hostapd 的 get_clients 并不总是带
		// connected_time，旧代码在它为 null 时直接跳过 MIN_STEER_ASSOC，
		// 于是终端入网 1s 就被引导（日志里 AP-STA-CONNECTED 后 1~3s 必出
		// roam_steer），DHCP 还没走完就被建议换 AP，最后被踢下线。
		// 终端消失一拍后由函数末尾的 seen 清理重置，重新入网重新计时。
		let assoc = state.steer_assoc[mn];
		let age = s.connected_time != null ? int(s.connected_time) : null;
		if (!assoc || assoc.ifname != s.ifname || assoc.ssid != s.ssid || now < assoc.last ||
		    now - assoc.last > 2 * STEER_TICK_MS / 1000 ||
		    (age != null && (now - age > assoc.start + 2 || (assoc.age != null && age < assoc.age)))) {
			assoc = { ifname: s.ifname, ssid: s.ssid, start: now };
			state.steer_assoc[mn] = assoc;
			delete state.steer_tries[mn];
			delete state.steer_low[mn];
		}
		assoc.last = now;
		assoc.age = age;
		let rssi = s.rssi;
		if (pin_of(mn) || !s.ssid || index(roam.ssids, s.ssid) < 0 ||
		    type(rssi) != "int" || rssi < -126 || rssi >= threshold ||
		    now - assoc.start < MIN_STEER_ASSOC || (age != null && age < MIN_STEER_ASSOC) ||
		    state.steer_mute[mn] != null) {
			delete state.steer_low[mn];
			delete state.steer_tries[mn];
			continue;
		}
		// 租约只在有效期内作为证据，SAP 仅接受当前连接的新鲜回报。
		leases ??= parse_leases();
		let lease = leases[mn];
		let ip = lease?.expires && lease.expires <= now ? null : lease?.ip;
		if ((!ip || ip == "0.0.0.0") && state.cfg.role == "sap" && state.link?.authed &&
		    state.link.last_pong != null && now >= state.link.last_pong && now - state.link.last_pong <= PEER_TTL)
			ip = state.net_names?.[mn]?.ip;
		if (!ip || ip == "0.0.0.0") {
			neigh ??= parse_neigh();
			ip = neigh[mn]?.ip;
		}
		if (!ip || ip == "0.0.0.0") {
			delete state.steer_low[mn];
			delete state.steer_tries[mn];
			continue;
		}
		// 连续多次采样都低于阈值才动作，避免瞬时抖动导致来回引导
		let low = int(state.steer_low[mn] ?? 0) + 1;
		state.steer_low[mn] = low;
		if (low < STEER_LOW_SAMPLES || state.steer_last[mn] != null) continue;
		if (pool == null) {
			let own = wifi_nr(ifaces);
			for (let e in own) bssid_of[e.ifname] = e.bssid;
			pool = state.cfg.role == "cap" ? member_nr(own) : sap_neighbors(now);
		}
		// 同 SSID、非当前 BSS 的候选列表（含其他频段与其他 AP）
		let cand = [], added = {};
		let cur_bssid = bssid_of[s.ifname] ?? "";
		for (let e in pool) {
			if (!cur_bssid || e?.ssid != s.ssid || !e.bssid || !e.nr) continue;
			let bssid = lc(e.bssid);
			if (bssid == cur_bssid || added[bssid]) continue;
			added[bssid] = true;
			push(cand, e.nr);
		}
		// 一个候选都没有就别发 BTM，更别踢：终端无处可去，收到的只会是一条
		// "该走了"的空建议，很多终端会直接断开关联去扫别的 SSID——用户看到
		// 的就是"卡在获取 IP 一段后自己连到别的 WiFi 上了"。
		if (!length(cand)) {
			delete state.steer_low[mn];
			delete state.steer_tries[mn];
			continue;
		}
		// 调用失败也要限频。只有 hostapd 接受的建议才计入尝试次数。
		state.steer_last[mn] = now;
		try {
			// 不能带 disassociation_imminent：hostapd 会在 timer 到期后
			// 直接断开终端，不管它有没有真的换 AP。终端刚连上还在等 DHCP
			// 时被这样踢掉，就会一直"正在获取 IP 地址"、最后自己换 WiFi。
			// 候选报告无法证明目标更强，连续建议后只暂停，保留当前连接。
			let req = {
				addr: maccolon(mn),
				disassociation_imminent: false,
				validity_period: 5,
				abridged: true,
				neighbors: cand,
			};
			let reply = ubusc.call("hostapd." + s.ifname, "bss_transition_request", req);
			// 部分 hostapd 成功时只回 ubus 状态码，无数据体。
			if ((reply == null && ubusc.error() != null) || reply?.ok === false) {
				log("steer " + mn + " failed");
				continue;
			}
			state.steer_tries[mn] = int(state.steer_tries[mn] ?? 0) + 1;
			if (state.steer_tries[mn] >= STEER_RETRY_LIMIT) {
				state.steer_mute[mn] = now + STEER_BACKOFF;
				delete state.steer_tries[mn];
			}
			push_event("roam_steer", maccolon(mn),
				sprintf("rssi=%d < %d cand=%d", rssi, threshold, length(cand)),
				client_name_of(mn, stmap));
		} catch (e) {
			log("steer " + mn + " failed");
		}
	}
	// 终端已离开本机（漫游成功/离线）：清空引导计数和关联计时，
	// 避免下次关联时继承上一次的计数和被立刻引导。
	for (let mn in keys(state.steer_assoc))
		if (!seen[mn]) {
			delete state.steer_tries[mn];
			delete state.steer_low[mn];
			delete state.steer_assoc[mn];
		}
}

// 固定 AP：把终端钉在某台 AP 上；连到别的 AP 时主动断开并短时禁入，
// 迫使它回到目标 AP（信号差也不放开）。
function pin_tick() {
	if (state.cfg.role == "unconfigured" || state.role_ready == false) return;
	let now = time();
	for (let mn in keys(state.pin_last))
		if (now < state.pin_last[mn] || now - state.pin_last[mn] >= PIN_KICK_COOLDOWN)
			delete state.pin_last[mn];
	let pin = state.aliases.pin;
	if (!pin || !length(keys(pin))) return;
	let self_mn = macnorm(state.self.mac);
	// 固定目标离线、过期或没有同名网络时保留现有连接。SAP 以 CAP 的名单为准。
	let targets = {};
	if (state.cfg.role == "sap") {
		if (!state.link?.authed || state.link.last_pong == null || now < state.link.last_pong ||
		    now - state.link.last_pong > PEER_TTL) return;
		// 传递相对年龄，避免节点间时钟差。收到名单不能给兄弟 AP 的旧状态续期。
		for (let a in state.roster?.aps ?? [])
			if (a?.online && a.id && type(a.pin_ssids) == "array" && type(a.pin_age) == "int" &&
			    a.pin_age >= 0 && a.pin_age + now - state.link.last_pong <= PEER_TTL) targets[a.id] = a.pin_ssids;
	} else {
		for (let id, p in state.peers) {
			if (!p.authed || p.info_at == null || now < p.info_at || now - p.info_at > PEER_TTL) continue;
			targets[id] = pin_ssids(p.info?.wifi);
		}
	}
	let clients = local_clients();
	for (let mn, c in clients) {
		if (c.type != "wifi" || !c.ifname) continue;
		let ap = pin_of(mn);
		if (!ap || ap == self_mn || !c.ssid || index(targets[ap] ?? [], c.ssid) < 0) continue;
		if (state.pin_last[mn] != null) continue;
		state.pin_last[mn] = now;
		try {
			let reply = ubusc.call("hostapd." + c.ifname, "del_client", {
				addr: maccolon(mn), deauth: true, reason: 1,
				ban_time: PIN_BAN_MS,
			});
			if ((reply == null && ubusc.error() != null) || reply?.ok === false) {
				log("pin kick " + mn + " failed");
				continue;
			}
			push_event("pin_kick", maccolon(mn),
				sprintf("%s → %s", ap_display(self_mn), ap_display(ap)),
				client_name_of(mn, clients));
		} catch (e) {
			log("pin kick " + mn + " failed");
		}
	}
}

// ---------------------------------------------------------------- lifecycle
ensure_token = function() {
	if (state.cfg.role == "cap" && state.cfg.token == "") {
		state.cfg.token = new_network_token();
		if (!state.cfg.token || !save_config()) {
			log("cannot initialize network token");
			exit(1);
		}
		log("generated new network token");
	}
};

reconfigure = function() {
	load_config();
	state.self.name = state.cfg.name != "" ? state.cfg.name : state.self.hostname;
	map_clear_upload();
	map_clear_cache();
	sap_disconnect();
	for (let mn, p in state.peers) drop_config_jobs(p);
	state.peers = {};
	state.cap_learned = null;
	state.guest_generation = (state.guest_generation ?? 0) + 1;
	state.guest_open = null;
	state.prev_clients = null;
	state.wired_seen = {};
	state.prev_owner = null;
	state.roam_probes = {};
	state.nr_received = null;
	state._nr_sig = "";
	state.steer_assoc = {};
	state.steer_low = {};
	state.steer_last = {};
	state.steer_tries = {};
	state.steer_mute = {};
	state.pin_last = {};
	send_hello();
	ban_apply(true);
};

// 运行中切换角色（手动设为主AP / 配对被添加为子AP / 重置）时，补齐
// main() 里只在启动时执行且与角色相关的一次性初始化；否则必须重启
// 守护进程才生效。
apply_role_change = function() {
	state.role_ready = false;
	load_config();
	let role = state.cfg.role;
	detect_self();
	if (role == "cap") {
		ban_reload_enabled();
		roam_default_init();
	}
	reconfigure();
	pair_firewall_sync();
	state.role_ready = true;
};

// ---- router-tool relay AP helpers ---------------------------------
// luci-app-router-tool 的中继 AP 模式由前端 enableAp() 写入 network/dhcp/
// firewall/wireless 并生成 ap_state 快照；这里复刻同一流程，便于配对后
// 直接由守护进程下发，而不是只改 ap_mode 开关。
function rt_list(v) {
	if (type(v) == "array") return slice(v);
	if (type(v) == "string" && v != "") return [ v ];
	return [];
}

function rt_sections(cur, config, sectype) {
	let out = [];
	let all = cur.get_all(config) ?? {};
	for (let sid, sec in all)
		if (sec[".type"] == sectype) push(out, { sid, sec });
	return out;
}

function rt_record(rec, cur, config, sid, key) {
	for (let s in rec.created)
		if (s.config == config && s.sid == sid) return;
	for (let o in rec.options)
		if (o.config == config && o.sid == sid && o.key == key) return;
	let old = cur.get(config, sid, key);
	if (old != null) old = json(sprintf("%J", old));
	push(rec.options, {
		config, sid, key, type: cur.get(config, sid), value: old,
	});
}

function rt_set(rec, cur, config, sid, key, value) {
	rt_record(rec, cur, config, sid, key);
	let old = cur.get(config, sid, key);
	if (sprintf("%J", old) == sprintf("%J", value)) return;
	if (value == null) cur.delete(config, sid, key);
	else cur.set(config, sid, key, value);
}

function rt_ensure(rec, cur, config, sectype, sid) {
	let have = cur.get(config, sid);
	if (have != null && have != sectype) return false;
	if (have == null) {
		if (!cur.set(config, sid, sectype)) return false;
		push(rec.created, { config, sid });
	}
	return true;
}

function rt_finish(rec, cur) {
	for (let o in rec.options)
		o.expected = cur.get(o.config, o.sid, o.key);
	for (let c in rec.created) {
		let sec = cur.get_all(c.config, c.sid);
		if (!sec) continue;
		c.type = sec[".type"];
		let vals = {};
		for (let k, v in sec)
			if (substr(k, 0, 1) != ".") vals[k] = v;
		c.values = vals;
	}
	return sprintf("%J", rec);
}

function rt_board_ports(board, name) {
	let net = board.network && board.network[name];
	if (!net) return [];
	return rt_list(net.ports ?? net.device);
}

function rt_run_service(path, args, cb) {
	if (fs.access(path))
		uloop.process(path, args, null, function() { if (cb) cb(); });
	else if (cb) cb();
}

function rt_reload_services() {
	rt_run_service("/etc/init.d/network", [ "reload" ], function() {
		rt_run_service("/etc/init.d/firewall", [ "reload" ], function() {
			rt_run_service("/etc/init.d/odhcpd", [ "reload" ], function() {
				rt_run_service("/etc/init.d/dnsmasq", [ "reload" ], function() {
					rt_run_service("/sbin/wifi", [ "reload" ], null);
				});
			});
		});
	});
}

// 关闭 router-tool 中继 AP 模式并按 ap_state 快照恢复原接口配置。
// 快照由 rt_enable_ap 生成：options 记录被改动前的旧值，created 记录
// 新建的 section。只按快照回滚，不猜测固件默认值。
function rt_disable_ap() {
	let cur = uci.cursor();
	cur.load("router-tool");
	let snap = null;
	try { snap = json(cur.get("router-tool", "main", "ap_state") ?? "null"); } catch (e) {}
	if (type(snap) != "object") return false;

	let cfgs = { network: true, dhcp: true, firewall: true, wireless: true };
	for (let o in snap.options ?? []) cfgs[o.config] = true;
	for (let c in snap.created ?? []) cfgs[c.config] = true;
	for (let c in keys(cfgs)) cur.load(c);

	for (let o in snap.options ?? []) {
		if (o.sid == null || o.key == null) continue;
		if (cur.get(o.config, o.sid) == null) continue;
		if (o.value == null) cur.delete(o.config, o.sid, o.key);
		else cur.set(o.config, o.sid, o.key, o.value);
	}
	for (let c in snap.created ?? []) {
		if (c.sid == null) continue;
		if (cur.get(c.config, c.sid) != null)
			cur.delete(c.config, c.sid);
	}
	if (cur.get("router-tool", "main") == null)
		cur.set("router-tool", "main", "settings");
	cur.set("router-tool", "main", "ap_mode", "0");
	cur.delete("router-tool", "main", "ap_state");

	for (let c in keys(cfgs)) cur.commit(c);
	cur.commit("router-tool");
	rt_reload_services();
	return true;
}

// 记录 lan/wan/wan6 的 DHCP server 配置，退化路径需要一并关闭和恢复，
// 否则子路由会保留自己的 dnsmasq，与主路由在同一二层网段抢答。
function relay_dhcp_snapshot(cur) {
	let map = {};
	cur.foreach("dhcp", "dhcp", function(s) {
		let iface = s.interface ?? s[".name"];
		if (index([ "lan", "wan", "wan6" ], iface) < 0) return;
		let opts = {};
		for (let k in [ "ignore", "dhcpv4", "ra", "dhcpv6", "ndp",
		                "master", "ndproxy_routing" ])
			opts[k] = cur.get("dhcp", s[".name"], k);
		map[s[".name"]] = opts;
	});
	return map;
}

function relay_backup_restore_dhcp(map) {
	if (type(map) != "object") return false;
	let cur = uci.cursor();
	cur.load("dhcp");
	let changed = false;
	for (let sid, opts in map) {
		if (cur.get("dhcp", sid) == null) continue;
		for (let k, v in opts) {
			let old = cur.get("dhcp", sid, k);
			if (v == null) {
				if (old != null) { cur.delete("dhcp", sid, k); changed = true; }
			} else if (sprintf("%J", old) != sprintf("%J", v)) {
				cur.set("dhcp", sid, k, v);
				changed = true;
			}
		}
	}
	if (changed) cur.commit("dhcp");
	return changed;
}

// 无 router-tool 时的退化中继只改 network，按备份恢复这部分字段
function relay_backup_restore_net(map) {
	if (type(map) != "object") return false;
	let cur = uci.cursor();
	cur.load("network");
	let changed = false;
	for (let sid, opts in map) {
		if (cur.get("network", sid) == null) continue;
		for (let k, v in opts) {
			let old = cur.get("network", sid, k);
			if (v == null) {
				if (old != null) { cur.delete("network", sid, k); changed = true; }
			} else if (sprintf("%J", old) != sprintf("%J", v)) {
				cur.set("network", sid, k, v);
				changed = true;
			}
		}
	}
	if (!changed) return true;
	cur.commit("network");
	uloop.process("/etc/init.d/network", [ "reload" ], null, function() {});
	uloop.process("/sbin/wifi", [ "reload" ], null, function() {});
	return true;
}

// 退化中继路径（没有 router-tool）同样要把 WAN 物理口并进 br-lan：
// 只有 WAN 口插线时，LAN 侧的 DHCP 客户端必须经二层桥接到 CAP，
// 端口不在桥里就不通。这里只按 network 里已有的显式桥段操作，不猜端口。
function relay_lan_bridge(cur) {
	let lan_dev = cur.get("network", "lan", "device") ?? "br-lan";
	for (let it in rt_sections(cur, "network", "device"))
		if (it.sec.type == "bridge" && it.sec.name == lan_dev)
			return { sid: it.sid, dev: lan_dev, ports: rt_list(it.sec.ports) };
	return null;
}

function relay_wan_physical(cur) {
	let dev = cur.get("network", "wan", "device");
	if (dev != null && dev != "") return dev;
	let board = {};
	try { board = json(fs.readfile("/etc/board.json") ?? "{}") ?? {}; } catch (e) {}
	if (type(board.network) != "object" || !length(keys(board.network))) {
		try { board = ubusc.call("luci-rpc", "getBoardJSON") ?? {}; } catch (e) {}
	}
	if (type(board.network) != "object") return null;
	return rt_board_ports(board, "wan")[0] ?? null;
}

// 返回落在 br-lan 里的 WAN 口名（含本来就在桥里的情况），做不到时返回 null。
function relay_bridge_merge(cur) {
	let br = relay_lan_bridge(cur);
	if (br == null || !length(br.ports)) return null;
	let wan_dev = relay_wan_physical(cur);
	if (wan_dev == null || wan_dev == "") return null;
	// 与 rt_enable_ap 相同的拒绝规则：@ 别名、VLAN 子口、无线口都不进桥
	if (substr(wan_dev, 0, 1) == "@") return null;
	if (match(wan_dev, /[.@:]/) || wan_dev == br.dev ||
	    match(wan_dev, /^(br-|wlan|phy)/)) return null;
	if (index(br.ports, wan_dev) >= 0) return wan_dev;
	if (length(rt_sections(cur, "network", "switch")) ||
	    length(rt_sections(cur, "network", "switch_vlan"))) return null;
	for (let it in rt_sections(cur, "network", "bridge-vlan"))
		if (it.sec.device == br.dev) return null;
	for (let it in rt_sections(cur, "network", "device")) {
		if (it.sid == br.sid || it.sec.type != "bridge") continue;
		if (index(rt_list(it.sec.ports), wan_dev) >= 0) return null;
	}
	let merged = rt_list(br.ports);
	push(merged, wan_dev);
	cur.set("network", br.sid, "ports", merged);
	return wan_dev;
}

// 并口之后必须能把桥端口改回去，否则 WAN 口既在桥里又挂在 wan 上，
// 插回上级网络立刻成环。
function relay_backup_restore_bridge(br) {
	if (type(br) != "object" || br.sid == null) return false;
	let cur = uci.cursor();
	cur.load("network");
	if (cur.get("network", br.sid) == null) return false;
	let old = cur.get("network", br.sid, "ports");
	if (sprintf("%J", old ?? null) == sprintf("%J", br.ports ?? null)) return false;
	if (br.ports == null) cur.delete("network", br.sid, "ports");
	else cur.set("network", br.sid, "ports", br.ports);
	cur.commit("network");
	uloop.process("/etc/init.d/network", [ "reload" ], null, function() {});
	return true;
}

// 记录配对前的接口状态。kind=router-tool 时快照已由 rt_enable_ap 写进
// /etc/config/router-tool，这里只留一个标记；退化路径必须在改动前调用。
function relay_backup_save(kind) {
	let data = { kind, ts: time() };
	if (kind == "fallback") {
		let cur = uci.cursor();
		cur.load("network");
		cur.load("dhcp");
		// 退化态下守护进程重启会再跑一次；此时 network 已被改过，再存一次
		// 就把“配对前状态”覆盖成“退化状态”，退出组网时无法还原。
		let prev = null;
		try { prev = json(fs.readfile(RELAY_BACKUP_PATH) ?? "null"); } catch (e) {}
		if (prev != null && type(prev) == "object" && prev.kind == "fallback" &&
		    type(prev.network) == "object") {
			// 旧版本快照没有桥端口：用当前值补齐（旧版本不碰桥，当前即配对前）
			if (type(prev.bridge) != "object") {
				let br = relay_lan_bridge(cur);
				if (br != null) prev.bridge = { sid: br.sid, ports: br.ports };
				// 旧版本不删 wan.device，当前值就是配对前的值
				if (type(prev.network.wan) == "object")
					prev.network.wan.device =
						cur.get("network", "wan", "device");
				fs.mkdir(ALIAS_DIR);
				fs.writefile(RELAY_BACKUP_PATH, sprintf("%J", prev));
			}
			return;
		}
		let map = {};
		let specs = [
			{ sid: "lan", fields: [ "proto", "ipaddr", "netmask", "gateway",
			                        "dns", "broadcast", "ip6addr", "ip6gw",
			                        "force_link" ] },
			{ sid: "wan", fields: [ "proto", "device", "disabled" ] },
			{ sid: "wan6", fields: [ "proto", "device", "disabled" ] },
		];
		for (let spec in specs) {
			if (cur.get("network", spec.sid) == null) continue;
			let opts = {};
			for (let k in spec.fields) opts[k] = cur.get("network", spec.sid, k);
			map[spec.sid] = opts;
		}

		data.network = map;
		data.dhcp = relay_dhcp_snapshot(cur);
		// 桥端口也要能还原：relay_bridge_merge 会把 WAN 口并进来
		let br = relay_lan_bridge(cur);
		if (br != null) data.bridge = { sid: br.sid, ports: br.ports };
	}
	fs.mkdir(ALIAS_DIR);
	fs.writefile(RELAY_BACKUP_PATH, sprintf("%J", data));
}

function rt_enable_ap() {
	let board = {};
	try { board = json(fs.readfile("/etc/board.json") ?? "{}") ?? {}; } catch (e) {}
	if (type(board.network) != "object" || !length(keys(board.network))) {
		try { board = ubusc.call("luci-rpc", "getBoardJSON") ?? {}; } catch (e) {}
	}
	if (type(board.network) != "object" || !length(keys(board.network))) return false;
	let presets = {};
	try { presets = json(fs.readfile("/usr/share/router-tool/auto.json") ?? "{}") ?? {}; } catch (e) {}

	let cur = uci.cursor();
	cur.load("network"); cur.load("dhcp"); cur.load("firewall");
	cur.load("wireless"); cur.load("router-tool");

	let lan_dev = cur.get("network", "lan", "device") ?? "br-lan";
	let bridge_sid = null, bridge_ports = [];
	for (let it in rt_sections(cur, "network", "device")) {
		let sec = it.sec;
		if (sec.name == lan_dev && sec.type == "bridge") {
			bridge_sid = it.sid;
			bridge_ports = rt_list(sec.ports);
			break;
		}
	}
	let bridge_name = bridge_sid ? lan_dev : "br-lan";
	let ports = bridge_sid ? bridge_ports
		: rt_list(board.network.lan?.ports ?? board.network.lan?.device);
	if (lan_dev != bridge_name && index(ports, lan_dev) < 0) push(ports, lan_dev);

	let physical = [];
	for (let name in keys(board.network))
		for (let p in rt_board_ports(board, name))
			if (index(physical, p) < 0) push(physical, p);
	let wan_dev = cur.get("network", "wan", "device");
	if (wan_dev == null || wan_dev == "") {
		let wp = rt_board_ports(board, "wan");
		wan_dev = wp[0] ?? null;
	}
	if (!wan_dev) return false;
	for (let p in physical) if (index(ports, p) < 0) push(ports, p);
	if (index(ports, wan_dev) < 0) push(ports, wan_dev);

	// 复杂 VLAN / switch / 非普通网口拓扑交给原固件手动处理
	if (substr(wan_dev, 0, 1) == "@") return false;
	if (length(rt_sections(cur, "network", "switch")) ||
	    length(rt_sections(cur, "network", "switch_vlan"))) return false;
	for (let it in rt_sections(cur, "network", "bridge-vlan"))
		if (it.sec.device == bridge_name) return false;
	for (let p in ports)
		if (match(p, /[.@:]/) || p == bridge_name || match(p, /^(br-|wlan|phy)/))
			return false;
	for (let it in rt_sections(cur, "network", "device")) {
		if (it.sid == bridge_sid || it.sec.type != "bridge") continue;
		for (let p in ports)
			if (index(rt_list(it.sec.ports), p) >= 0) return false;
	}

	let rec = { version: 1, mode: "ap", options: [], created: [], subnet_done: true };
	let managed = [ "lan", "wan", "wan6" ];
	for (let name in managed)
		if (!rt_ensure(rec, cur, "network", "interface", name)) return false;
	if (bridge_sid == null) {
		if (!rt_ensure(rec, cur, "network", "device", "router_tool_bridge")) return false;
		bridge_sid = "router_tool_bridge";
	}
	rt_set(rec, cur, "network", bridge_sid, "name", bridge_name);
	rt_set(rec, cur, "network", bridge_sid, "type", "bridge");
	rt_set(rec, cur, "network", bridge_sid, "ports", ports);

	rt_set(rec, cur, "network", "wan", "proto", "none");
	rt_set(rec, cur, "network", "wan", "device", null);
	rt_set(rec, cur, "network", "wan", "disabled", "1");
	rt_set(rec, cur, "network", "wan", "auto", "0");

	for (let it in rt_sections(cur, "network", "interface")) {
		if (index(managed, it.sid) >= 0) continue;
		let devs = rt_list(it.sec.device ?? it.sec.ifname), hit = false;
		for (let d in devs) if (index(ports, d) >= 0) hit = true;
		if (!hit) continue;
		rt_set(rec, cur, "network", it.sid, "disabled", "1");
		rt_set(rec, cur, "network", it.sid, "auto", "0");
	}

	let lan_opts = {
		device: bridge_name, proto: "dhcp", ipaddr: null, netmask: null,
		gateway: null, dns: null, ip6addr: null, ip6gw: null,
		ip6assign: null, ip6class: null, ip6ifaceid: null,
		ipv6: "0", delegate: "0", disabled: null, peerdns: "1",
		defaultroute: "1", auto: "1", force_link: "1",
	};
	for (let k, v in lan_opts) rt_set(rec, cur, "network", "lan", k, v);
	let wan6_opts = {
		proto: "dhcpv6", device: bridge_name, reqaddress: "try",
		reqprefix: "no", delegate: "0", defaultroute: "1", peerdns: "1",
		noslaaconly: "0", forceprefix: "0", disabled: null, auto: "1",
	};
	for (let k, v in wan6_opts) rt_set(rec, cur, "network", "wan6", k, v);

	for (let it in rt_sections(cur, "dhcp", "dhcp")) {
		let iface = it.sec.interface ?? it.sid;
		if (index(managed, iface) < 0) continue;
		for (let k, v in {
			ignore: "1", dhcpv4: "disabled", ra: "disabled",
			dhcpv6: "disabled", ndp: "disabled", master: "0",
			ndproxy_routing: null,
		}) rt_set(rec, cur, "dhcp", it.sid, k, v);
	}

	for (let it in rt_sections(cur, "wireless", "wifi-iface")) {
		if (it.sec.wifiroam_backhaul == "1") continue;
		let mode = it.sec.mode ?? "ap";
		if (mode != "ap" && mode != "ap-wds") continue;
		let out = [], changed = false;
		for (let n in rt_list(it.sec.network)) {
			let x = index([ "wan", "wan6" ], n) >= 0 ? "lan" : n;
			if (index(out, x) < 0) push(out, x);
			if (x != n) changed = true;
		}
		if (changed) rt_set(rec, cur, "wireless", it.sid, "network", out);
	}

	let zones = {};
	for (let it in rt_sections(cur, "firewall", "zone")) {
		if (it.sec.name == "lan" && zones.lan == null) zones.lan = it.sid;
		if (it.sec.name == "wan" && zones.wan == null) zones.wan = it.sid;
	}
	if (zones.lan == null) {
		if (!rt_ensure(rec, cur, "firewall", "zone", "router_tool_lan")) return false;
		zones.lan = "router_tool_lan";
	}
	if (zones.wan == null) {
		if (!rt_ensure(rec, cur, "firewall", "zone", "router_tool_wan")) return false;
		zones.wan = "router_tool_wan";
	}
	for (let it in rt_sections(cur, "firewall", "zone")) {
		let nets = [];
		for (let n in rt_list(it.sec.network))
			if (index(managed, n) < 0) push(nets, n);
		if (it.sid == zones.lan) {
			if (index(nets, "lan") < 0) push(nets, "lan");
			if (index(nets, "wan6") < 0) push(nets, "wan6");
		}
		rt_set(rec, cur, "firewall", it.sid, "network", length(nets) ? nets : null);
	}
	for (let name in [ "lan", "wan" ]) {
		let zone = (presets.firewall && presets.firewall.zones &&
			presets.firewall.zones[name]) || {};
		rt_set(rec, cur, "firewall", zones[name], "name", name);
		for (let k, v in zone) rt_set(rec, cur, "firewall", zones[name], k, v);
		rt_set(rec, cur, "firewall", zones[name], "masq", "0");
	}
	for (let it in rt_sections(cur, "firewall", "defaults"))
		rt_set(rec, cur, "firewall", it.sid, "disable_ipv6", null);

	let fwd = null;
	for (let it in rt_sections(cur, "firewall", "forwarding"))
		if (it.sec.src == "lan" && it.sec.dest == "wan") { fwd = it.sid; break; }
	if (fwd == null) {
		if (!rt_ensure(rec, cur, "firewall", "forwarding", "router_tool_lan_wan")) return false;
		fwd = "router_tool_lan_wan";
	}
	rt_set(rec, cur, "firewall", fwd, "src", "lan");
	rt_set(rec, cur, "firewall", fwd, "dest", "wan");
	rt_set(rec, cur, "firewall", fwd, "enabled", "0");
	rt_set(rec, cur, "firewall", fwd, "family", null);

	let rules = (presets.firewall && presets.firewall.rules) || {};
	for (let name in keys(rules))
		for (let it in rt_sections(cur, "firewall", "rule"))
			if (it.sec.name == name)
				rt_set(rec, cur, "firewall", it.sid, "enabled", "0");

	if (cur.get("router-tool", "main") == null &&
	    !cur.set("router-tool", "main", "settings")) return false;
	let snapshot = rt_finish(rec, cur);
	cur.set("router-tool", "main", "ap_state", snapshot);
	cur.set("router-tool", "main", "ap_mode", "1");

	for (let cfg in [ "network", "dhcp", "firewall", "wireless", "router-tool" ])
		cur.commit(cfg);
	rt_reload_services();
	return true;
}

// 配对成功后把新节点切到中继 AP 模式：优先调用 luci-app-router-tool
// 的“中继AP模式”；没有对应能力时退化为 LAN 走 DHCP、关闭 WAN。
relay_mode_apply = function() {
	if (state.cfg.role != "sap") return false;

	// 1) luci-app-router-tool：复刻它的 enableAp 流程写入中继 AP 配置
	if ((fs.access("/etc/config/router-tool") ||
	     fs.access("/usr/share/luci/menu.d/luci-app-router-tool.json")) &&
	    rt_enable_ap()) {
		// 快照已由 rt_enable_ap 写入 router-tool 配置，这里只留恢复标记
		relay_backup_save("router-tool");
		log("relay: enabled router-tool relay AP mode");
		return true;
	}

	// 2) 退化配置（与图四一致）：LAN 获取 DHCP，WAN 停用，
	//    wan6 作为 DHCPv6 客户端挂在 br-lan 上
	let cur = uci.cursor();
	cur.load("network");
	if (cur.get("network", "lan") == null) return false;
	// 修改前先备份，退出组网时按此恢复
	relay_backup_save("fallback");
	cur.set("network", "lan", "proto", "dhcp");
	// 中继 AP 模式下 br-lan 可能没有物理口 carrier；force_link 保证
	// lan 的 DHCP 客户端仍会启动，请求经上联口桥接到 CAP。
	cur.set("network", "lan", "force_link", "1");
	for (let k in [ "ipaddr", "netmask", "gateway", "dns",
	                "broadcast", "ip6addr", "ip6gw" ])
		cur.delete("network", "lan", k);
	// 上联口如果插在 WAN 口上，只有把物理口并进 br-lan，LAN 侧的 DHCP
	// 客户端才能经桥接到 CAP；后端按备份把桥端口还原。
	let wan_port = relay_bridge_merge(cur);
	if (wan_port != null)
		log(sprintf("relay: merged WAN port %s into br-lan", wan_port));
	if (cur.get("network", "wan") != null) {
		cur.set("network", "wan", "proto", "none");
		cur.set("network", "wan", "disabled", "1");
		// 物理口已进桥，再从 wan 上引用它就会报设备被占用
		cur.delete("network", "wan", "device");
	}
	if (cur.get("network", "wan6") != null) {
		cur.set("network", "wan6", "proto", "dhcpv6");
		cur.set("network", "wan6", "device", "br-lan");
		cur.delete("network", "wan6", "disabled");
	}
	cur.commit("network");

	// 退化路径同样要关掉本机 DHCP server：lan 变成 DHCP 客户端后，
	// 保留 dnsmasq 会和 CAP 在同一二层网段抢答，终端可能拿不到地址。
	let dc = uci.cursor();
	dc.load("dhcp");
	let dchg = false;
	dc.foreach("dhcp", "dhcp", function(s) {
		let iface = s.interface ?? s[".name"];
		if (index([ "lan", "wan", "wan6" ], iface) < 0) return;
		for (let k, v in { ignore: "1", dhcpv4: "disabled", ra: "disabled",
		                   dhcpv6: "disabled", ndp: "disabled", master: "0" }) {
			if ((dc.get("dhcp", s[".name"], k) ?? "") != v) {
				dc.set("dhcp", s[".name"], k, v);
				dchg = true;
			}
		}
	});
	if (dchg) dc.commit("dhcp");
	log("relay: LAN DHCP fallback applied");
	uloop.process("/etc/init.d/network", [ "reload" ], null, function() {
		uloop.process("/etc/init.d/dnsmasq", [ "reload" ], null, function() {
			uloop.process("/etc/init.d/odhcpd", [ "reload" ], null, function() {
				uloop.process("/sbin/wifi", [ "reload" ], null, function() {});
			});
		});
	});
	return true;
};

// SAP 启动/重连时的幂等兜底：旧版本配对、配对后升级或配对时守护进程
// 重启过的子路由可能仍停在静态 lan，需要补跑中继 AP 模式；已经在中继
// AP 模式的只补齐 DHCP server 关闭，避免和 CAP 在同一网段抢答。
sap_relay_ensure = function() {
	if (state.cfg.role != "sap") return false;
	let cur = uci.cursor();
	cur.load("network");
	if (cur.get("network", "lan") == null) return false;
	if ((cur.get("network", "lan", "proto") ?? "") != "dhcp") {
		log("sap: lan is not a dhcp client, re-applying relay AP mode");
		return relay_mode_apply();
	}
	// 中继 AP 模式下 br-lan 可能没有物理口 carrier；force_link 让 lan 的
	// DHCP 客户端保持运行，请求经上联口桥接到 CAP。
	let net_changed = false;
	if ((cur.get("network", "lan", "force_link") ?? "0") != "1") {
		cur.set("network", "lan", "force_link", "1");
		cur.commit("network");
		net_changed = true;
	}
	let dc = uci.cursor();
	dc.load("dhcp");
	let changed = false;
	dc.foreach("dhcp", "dhcp", function(s) {
		let iface = s.interface ?? s[".name"];
		if (index([ "lan", "wan", "wan6" ], iface) < 0) return;
		for (let k, v in { ignore: "1", dhcpv4: "disabled", ra: "disabled",
		                   dhcpv6: "disabled", ndp: "disabled", master: "0" }) {
			if ((dc.get("dhcp", s[".name"], k) ?? "") != v) {
				dc.set("dhcp", s[".name"], k, v);
				changed = true;
			}
		}
	});
	if (changed) dc.commit("dhcp");
	if (net_changed) {
		log("sap: enabled force_link on lan for relay AP mode");
		uloop.process("/etc/init.d/network", [ "reload" ], null, function() {
			uloop.process("/etc/init.d/dnsmasq", [ "reload" ], null, function() {
				uloop.process("/etc/init.d/odhcpd", [ "reload" ], null, function() {});
			});
		});
	} else if (changed) {
		uloop.process("/etc/init.d/dnsmasq", [ "reload" ], null, function() {});
		uloop.process("/etc/init.d/odhcpd", [ "reload" ], null, function() {});
	}
	if (changed)
		log("sap: disabled local DHCP server for relay AP mode");
	return net_changed || changed;
};

// 退出组网时恢复配对前的接口状态并关闭中继 AP 模式。
// 只有主路由重置角色 / 删除该子路由（leave 帧或定向 UDP leave）会调用；
// 主路由只是断链、离线重连都不会触发，保持中继 AP 模式继续工作。
relay_mode_restore = function() {
	let raw = null;
	try { raw = json(fs.readfile(RELAY_BACKUP_PATH) ?? "null"); } catch (e) {}
	let ok = false;
	if (type(raw) == "object") {
		if (raw.kind == "router-tool") {
			ok = rt_disable_ap();
		} else if (raw.kind == "fallback") {
			// 先摘掉并进桥的 WAN 口，再把 wan.device 还回去，
			// 否则同一物理口同时属于 br-lan 和 wan。
			let bok = relay_backup_restore_bridge(raw.bridge);
			let nok = relay_backup_restore_net(raw.network);
			let dok = relay_backup_restore_dhcp(raw.dhcp);
			ok = bok || nok || dok;
			if (dok) {
				uloop.process("/etc/init.d/dnsmasq", [ "reload" ], null, function() {});
				uloop.process("/etc/init.d/odhcpd", [ "reload" ], null, function() {});
			}
		}
		try { fs.unlink(RELAY_BACKUP_PATH); } catch (e) {}
	}
	if (ok) {
		log("relay: restored pre-pairing interface state");
		return true;
	}

	// 升级前已完成配对、没有备份文件时，只要仍在中继 AP 模式就按快照恢复
	let cur = uci.cursor();
	cur.load("router-tool");
	if (cur.get("router-tool", "main", "ap_mode") == "1" && rt_disable_ap()) {
		log("relay: restored router-tool AP mode from snapshot");
		return true;
	}
	return false;
};

// 插件启用后按默认设置开启漫游：首次启动（从未保存过漫游配置）时，
// 自动选中本机全部主网络 SSID，并按默认 k/v/r 参数下发一次。
// 注意：ucode 的函数声明不做提升，本函数必须定义在 wifi_ifaces /
// member_list / apply_roam_local / applied_kvr 之后。
roam_default_init = function() {
	let cur = uci.cursor();
	cur.load("wifiroam");
	if (int(cur.get("wifiroam", "roam", "config_ver") ?? "0") != 0) return;
	if (cur.get("wifiroam", "roam", "enabled") != "1") return;

	let raw = cur.get("wifiroam", "roam", "ssids");
	if (type(raw) == "array" ? length(raw) > 0 : (raw ?? "") != "") return;

	let ssids = [];
	for (let w in wifi_ifaces())
		if (w.ssid != "" && index(ssids, w.ssid) < 0)
			push(ssids, w.ssid);
	if (!length(ssids)) return;

	let roam = current_roam_cfg();
	roam.ssids = ssids;
	roam.config_ver = 1;
	let result = apply_roam_local(roam, member_list());
	if (!result.ok) {
		log("roam defaults failed: " + result.error);
		return;
	}
	state.last_apply = {
		ts: time(), ver: roam.config_ver,
		results: [ { ap: state.self.mac, name: state.self.name, role: "cap",
		             ok: true, ver: roam.config_ver,
		             kvr: applied_kvr(roam.ssids) } ],
	};
	log(sprintf("roam defaults enabled for %d SSID(s)", length(ssids)));
};

// 旧版本（<= r8）应用统计/管控的升级清理：删除内核里的 nft 表、dnsmasq
// 的 ipset 段与 UCI 残留，并恢复被旧版本挂起的硬件加速与 NSS ECM。
// 全部操作幂等，没有残留时不会产生任何动作。
function legacy_appctl_cleanup() {
	let dhcp = uci.cursor();
	dhcp.load("dhcp");
	let ipsets = [];
	for (let sid, sec in dhcp.get_all("dhcp") ?? {})
		if (sec[".type"] == "ipset" && substr(sid, 0, 9) == "wifiroam_")
			push(ipsets, sid);
	if (length(ipsets)) {
		for (let sid in ipsets) dhcp.delete("dhcp", sid);
		dhcp.commit("dhcp");
		cmd_output("( /etc/init.d/dnsmasq restart >/dev/null 2>&1 ) &");
	}

	let cur = uci.cursor();
	cur.load("wifiroam");
	let restore_hw = cur.get("wifiroam", "appctl", "hw_suspended") == "1";
	let restore_ecm = cur.get("wifiroam", "appctl", "ecm_suspended") == "1";
	let stale = [];
	for (let sid, sec in cur.get_all("wifiroam") ?? {})
		if (sec[".type"] == "appdev" || sec[".type"] == "appctl")
			push(stale, sid);

	// 先恢复运行态再删除标记；命令失败时标记仍在，下次启动会重试
	if (restore_hw) {
		let fw = uci.cursor();
		fw.load("firewall");
		if (fw.get("firewall", "@defaults[0]") != null) {
			fw.set("firewall", "@defaults[0]", "flow_offloading_hw", "1");
			fw.commit("firewall");
			cmd_output("( /etc/init.d/firewall reload >/dev/null 2>&1 ) &");
		}
	}
	if (restore_ecm && fs.access("/etc/init.d/qca-nss-ecm"))
		cmd_output("( /etc/init.d/qca-nss-ecm start >/dev/null 2>&1 ) &");

	for (let sid in stale) cur.delete("wifiroam", sid);
	if (length(stale)) cur.commit("wifiroam");

	cmd_output("nft delete table inet wifiroam 2>/dev/null");
	for (let f in [ "appstats.json", "feature.cfg", "nft_schema" ]) {
		let path = ALIAS_DIR + "/" + f;
		if (fs.access(path)) fs.unlink(path);
	}
}

function main() {
	srand(time());
	uloop.init();

	ubusc = libubus.connect(null, 60);
	if (!ubusc) {
		log("ubus connect failed");
		exit(1);
	}

	load_config();
	legacy_appctl_cleanup();
	legacy_uplink_cleanup();
	wds_init();
	alias_load();
	revoked_load();
	devlist_load();
	detect_self();
	// 启动时兜底：已配对的子路由若仍是静态 lan，补跑中继 AP 模式
	if (state.cfg.role == "sap")
		later(5000, sap_relay_ensure);
	pair_firewall_sync();
	ban_load();
	ensure_token();
	// 首次启用插件：按默认设置开启漫游（自动选中本机 SSID）
	roam_default_init();

	setup_udp();
	setup_tcp();

	ubusc.publish("wifiroam", api_obj);

	uloop.interval(HELLO_INTERVAL, send_hello);
	uloop.interval(2000, wds_poll);
	uloop.interval(TICK_INTERVAL, sap_tick);
	uloop.interval(5000, warm_tick);
	uloop.interval(TICK_INTERVAL, sap_report);
	uloop.interval(TICK_INTERVAL, expire_tick);
	uloop.interval(STEER_TICK_MS, steer_tick);
	uloop.interval(NR_INTERVAL, neighbor_keepalive);
	uloop.interval(TICK_INTERVAL, pin_tick);
	uloop.interval(TICK_INTERVAL, guest_tick);
	uloop.interval(TICK_INTERVAL, ban_tick);
	uloop.interval(TICK_INTERVAL, devlist_tick);
	uloop.interval(TICK_INTERVAL, device_group_refresh);
	uloop.interval(TICK_INTERVAL, function() {
		if (state.cfg.role != "cap") return;
		let cur = local_clients();
		if (state.prev_clients != null)
			diff_events(state.prev_clients, cur, state.self.name);
		state.prev_clients = cur;
		owner_events(cur);
	});

	send_hello();
	log(sprintf("started role=%s", state.cfg.role));
	uloop.run();
}

main();
