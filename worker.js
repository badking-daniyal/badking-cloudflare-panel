/**
 * ============================================================================
 * 👑 BAD_KING All-in-One God Cloudflare Panel, Multi-Location Engine & Sales Bot
 * Version: v3.0 (Eventual Consistency Guard, Idempotency & Audit Log Edition)
 * Developer & Creator: Danial Shahraki (◆ BAD_KING ◆)
 * GitHub: https://github.com/badking-daniyal
 * Official Website & Support: https://badking.ir
 * Prefix: badking-
 * 100% Free & Self-Contained on Cloudflare Workers + Cloudflare KV
 * ============================================================================
 */

const BRAND = {
  name: "BAD_KING",
  prefix: "badking-",
  website: "https://badking.ir",
  github: "https://github.com/badking-daniyal",
  developer: "دانیال شهرکی (◆ BAD_KING ◆)",
};

const encoder = new TextEncoder();

// ============================================================================
// 1. Storage Layer (Cloudflare KV + Revision Versioning + Memory Fallback)
// ============================================================================
const MEMORY_STORE = new Map();

async function kvGetRaw(env, key) {
  try {
    if (env && env.BADKING_KV) {
      return await env.BADKING_KV.get(key);
    }
  } catch {}
  return MEMORY_STORE.has(key) ? MEMORY_STORE.get(key) : null;
}

async function kvGetJson(env, key, fallback = null) {
  const raw = await kvGetRaw(env, key);
  if (!raw) return fallback;
  try {
    return JSON.parse(raw);
  } catch {
    return fallback;
  }
}

async function kvPutRaw(env, key, val) {
  const str = String(val);
  if (env && env.BADKING_KV) {
    await env.BADKING_KV.put(key, str);
    return;
  }
  MEMORY_STORE.set(key, str);
}

async function kvPutJson(env, key, value) {
  await kvPutRaw(env, key, JSON.stringify(value));
}

async function kvDel(env, key) {
  if (env && env.BADKING_KV) {
    await env.BADKING_KV.delete(key);
    return;
  }
  MEMORY_STORE.delete(key);
}

// ============================================================================
// 2. Consistency Guard, Idempotency Lock & Audit Logger
// ============================================================================
async function acquireActionLock(env, lockKey, ttlMs = 15000) {
  const key = `lock:${lockKey}`;
  const existing = await kvGetJson(env, key, null);
  const now = Date.now();
  if (existing && Number(existing.expiresAt || 0) > now) {
    return false;
  }
  await kvPutJson(env, key, { lockedAt: now, expiresAt: now + ttlMs });
  return true;
}

async function releaseActionLock(env, lockKey) {
  await kvDel(env, `lock:${lockKey}`);
}

async function isDuplicateRequest(env, reqId) {
  if (!reqId) return false;
  const key = `idem:${reqId}`;
  const seen = await kvGetRaw(env, key);
  if (seen) return true;
  await kvPutRaw(env, key, String(Math.floor(Date.now() / 1000)));
  return false;
}

async function appendAuditLog(env, actor, action, details = "") {
  const entry = {
    id: randomId("aud"),
    actor: String(actor || "system"),
    action: String(action || ""),
    details: String(details || ""),
    at: new Date().toISOString(),
  };
  const logs = (await kvGetJson(env, "audit:logs", [])) || [];
  logs.unshift(entry);
  await kvPutJson(env, "audit:logs", logs.slice(0, 150));
}

async function createAutoSnapshot(env, reason = "auto") {
  const settings = { ...defaultSettings(), ...(await kvGetJson(env, "settings", {})) };
  const locations = (await kvGetJson(env, "locations", null)) || defaultLocations();
  const plans = (await kvGetJson(env, "plans", null)) || defaultPlans();
  const coupons = (await kvGetJson(env, "coupons", [])) || [];
  const stats = (await kvGetJson(env, "stats", { totalSalesToman: 0, totalOrders: 0, rev: 0 })) || {
    totalSalesToman: 0,
    totalOrders: 0,
    rev: 0,
  };
  const snap = {
    id: randomId("snap"),
    reason,
    createdAt: new Date().toISOString(),
    data: { settings, locations, plans, coupons, stats },
  };
  const snaps = (await kvGetJson(env, "snapshots:list", [])) || [];
  snaps.unshift(snap);
  await kvPutJson(env, "snapshots:list", snaps.slice(0, 10));
  return snap;
}

// ============================================================================
// 3. Crypto, Auth & Security Helpers
// ============================================================================
async function sha256Hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", encoder.encode(String(str)));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function randomId(prefix = "id") {
  const arr = new Uint8Array(6);
  crypto.getRandomValues(arr);
  const hex = Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${prefix}_${hex}`;
}

function randomBase64Key() {
  const arr = new Uint8Array(32);
  crypto.getRandomValues(arr);
  let bin = "";
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin);
}

function toBase64Utf8(text) {
  const bytes = encoder.encode(String(text));
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function parseCookies(request) {
  const header = request.headers.get("Cookie") || "";
  const out = {};
  header.split(";").forEach((part) => {
    const idx = part.indexOf("=");
    if (idx > -1) {
      out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
  });
  return out;
}

async function createSessionToken(settings) {
  const payload = `${settings.adminUser}:${settings.adminPassHash || "default"}:${settings.sessionSecret}`;
  return await sha256Hex(payload);
}

async function isWebAuthenticated(request, settings) {
  const cookies = parseCookies(request);
  const token = cookies["bk_session"] || request.headers.get("X-Admin-Token") || "";
  if (!token) return false;
  const expected = await createSessionToken(settings);
  return token === expected;
}

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

// ============================================================================
// 4. Default Settings, Multi-Locations & Plans (Pasargad + God Features)
// ============================================================================
function defaultLocations() {
  return [
    { id: "loc_de", flag: "🇩🇪", name: "آلمان - فرانکفورت", country: "Germany", host: "de.badking.ir", port: 443, wgPort: 51820, ovpnPort: 1194, protocols: ["v2ray", "wireguard", "openvpn"], ping: "42ms", active: true, vip: true },
    { id: "loc_nl", flag: "🇳🇱", name: "هلند - آمستردام", country: "Netherlands", host: "nl.badking.ir", port: 443, wgPort: 51820, ovpnPort: 1194, protocols: ["v2ray", "wireguard", "openvpn"], ping: "46ms", active: true, vip: true },
    { id: "loc_fi", flag: "🇫🇮", name: "فنلاند - هلسینکی", country: "Finland", host: "fi.badking.ir", port: 443, wgPort: 51820, ovpnPort: 1194, protocols: ["v2ray", "wireguard"], ping: "54ms", active: true, vip: false },
    { id: "loc_fr", flag: "🇫🇷", name: "فرانسه - پاریس", country: "France", host: "fr.badking.ir", port: 443, wgPort: 51820, ovpnPort: 1194, protocols: ["v2ray", "openvpn"], ping: "49ms", active: true, vip: false },
    { id: "loc_uk", flag: "🇬🇧", name: "انگلیس - لندن", country: "United Kingdom", host: "uk.badking.ir", port: 443, wgPort: 51820, ovpnPort: 1194, protocols: ["v2ray", "wireguard"], ping: "52ms", active: true, vip: false },
    { id: "loc_us", flag: "🇺🇸", name: "آمریکا - نیویورک", country: "United States", host: "us.badking.ir", port: 443, wgPort: 51820, ovpnPort: 1194, protocols: ["v2ray"], ping: "118ms", active: true, vip: false },
    { id: "loc_tr", flag: "🇹🇷", name: "ترکیه - استانبول", country: "Turkey", host: "tr.badking.ir", port: 443, wgPort: 51820, ovpnPort: 1194, protocols: ["v2ray", "wireguard", "openvpn"], ping: "35ms", active: true, vip: true },
    { id: "loc_ae", flag: "🇦🇪", name: "امارات - دبی", country: "UAE", host: "ae.badking.ir", port: 443, wgPort: 51820, ovpnPort: 1194, protocols: ["v2ray", "wireguard"], ping: "28ms", active: true, vip: true },
    { id: "loc_sg", flag: "🇸🇬", name: "سنگاپور - گیمینگ", country: "Singapore", host: "sg.badking.ir", port: 443, wgPort: 51820, ovpnPort: 1194, protocols: ["v2ray"], ping: "130ms", active: true, vip: false },
    { id: "loc_jp", flag: "🇯🇵", name: "ژاپن - توکیو", country: "Japan", host: "jp.badking.ir", port: 443, wgPort: 51820, ovpnPort: 1194, protocols: ["v2ray"], ping: "145ms", active: true, vip: false },
  ];
}

function defaultSettings() {
  return {
    adminUser: "admin",
    adminPassHash: "",
    sessionSecret: "bk_sec_2026_god_panel_v3",
    cfToken: "",
    cfAccountId: "",
    cfZoneId: "",
    botPlatform: "bale",
    botToken: "",
    ownerId: "",
    subAdmins: [],
    cardNumber: "XXXX-XXXX-XXXX-XXXX",
    cardHolder: "مدیریت BAD_KING",
    minDepositToman: 20000,
    maxDepositToman: 50000000,
    forceJoinChannels: [],
    subNotice: "پشتیبانی و آموزش اتصال: badking.ir",
    subUpdateHours: 6,
    defaultHost: "badking.ir",
    defaultPort: 443,
    defaultWgPort: 51820,
    defaultOvpnPort: 1194,
    defaultTransport: "ws",
    defaultSecurity: "tls",
    defaultPath: "/",
    defaultSni: "badking.ir",
    defaultFingerprint: "chrome",
    maxIpsPerUser: 2,
    autoResetDays: 0,
    v2rayTemplate: "vless://{UUID}@{HOST}:{PORT}?encryption=none&security={SECURITY}&sni={SNI}&fp={FP}&type={TRANSPORT}&path={PATH}#{NAME}",
    wireguardTemplate: `[Interface]
PrivateKey = {WG_PRIV}
Address = 10.66.66.{OCTET}/32
DNS = 1.1.1.1, 8.8.8.8
MTU = 1280

[Peer]
PublicKey = {WG_PUB}
Endpoint = {HOST}:{WG_PORT}
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25`,
    openvpnTemplate: `client
dev tun
proto udp
remote {HOST} {OVPN_PORT}
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
cipher AES-256-GCM
auth SHA256
verb 3
# Config: {NAME} | Location: {LOCATION} | Support: badking.ir`,
    templateSnapshots: [],
    customScriptHooks: "// Custom metadata or script notes for BAD_KING Studio\nconst PANEL_BRAND = 'BAD_KING';",
  };
}

function defaultPlans() {
  return [
    { id: "plan_1", name: "اقتصادی ۳۰ گیگ (همه لوکیشن‌ها)", protocol: "v2ray", locationId: "all", gb: 30, days: 30, maxIps: 2, priceToman: 85000, active: true },
    { id: "plan_2", name: "حرفه‌ای ۶۰ گیگ VIP", protocol: "v2ray", locationId: "all", gb: 60, days: 30, maxIps: 3, priceToman: 145000, active: true },
    { id: "plan_3", name: "نامحدود زمانی ۱۰۰ گیگ", protocol: "v2ray", locationId: "all", gb: 100, days: 60, maxIps: 4, priceToman: 230000, active: true },
    { id: "plan_4", name: "وایرگارد اختصاصی ۵۰ گیگ", protocol: "wireguard", locationId: "loc_de", gb: 50, days: 30, maxIps: 2, priceToman: 130000, active: true },
    { id: "plan_5", name: "اوپن‌وی‌پی‌ان ۴۰ گیگ", protocol: "openvpn", locationId: "loc_nl", gb: 40, days: 30, maxIps: 2, priceToman: 110000, active: true },
  ];
}

function withBadkingPrefix(name = "node") {
  const clean = String(name || "node").trim();
  return clean.startsWith(BRAND.prefix) ? clean : `${BRAND.prefix}${clean}`;
}

function slugBadking(name = "node") {
  const cleaned = String(name || "node")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-_]+/g, "-")
    .replace(/^-+|-+$/g, "");
  return withBadkingPrefix(cleaned || "node");
}

function formatToman(num) {
  return `${Number(num || 0).toLocaleString("en-US")} تومان`;
}

// ============================================================================
// 5. Cloudflare Token Verification
// ============================================================================
async function verifyCloudflareToken(token) {
  const clean = String(token || "").trim();
  if (!clean) return { valid: false, error: "توکن کلادفلر خالی است." };
  try {
    const res = await fetch("https://api.cloudflare.com/client/v4/user/tokens/verify", {
      headers: {
        Authorization: `Bearer ${clean}`,
        "Content-Type": "application/json",
      },
    });
    const data = await res.json();
    if (res.ok && data?.success) {
      return { valid: true, status: data.result?.status || "active", id: data.result?.id || "" };
    }
    return { valid: false, error: data?.errors?.[0]?.message || "توکن نامعتبر است." };
  } catch (e) {
    return { valid: false, error: e.message };
  }
}

// ============================================================================
// 6. Multi-Location & Port-Configurable Service Generator
// ============================================================================
function renderTemplateString(tpl, vars) {
  let out = String(tpl || "");
  for (const [k, v] of Object.entries(vars)) {
    out = out.replaceAll(`{${k}}`, String(v ?? ""));
  }
  return out;
}

function generateServiceConfig({
  protocol = "v2ray",
  customName = "vip",
  gb = 30,
  days = 30,
  maxIps = 2,
  settings,
  locations = [],
  locationId = "all",
  customPort = null,
  customHost = null,
  orderId,
}) {
  const activeLocs = (locations || []).filter((l) => l && l.active);
  const selectedLoc =
    locationId && locationId !== "all"
      ? activeLocs.find((l) => l.id === locationId) || activeLocs[0]
      : activeLocs[0];

  const finalName = slugBadking(customName || orderId || "vip");
  const uuid = crypto.randomUUID();
  const host = customHost || selectedLoc?.host || settings.defaultHost || "badking.ir";
  const port = Number(customPort || selectedLoc?.port || settings.defaultPort || 443);
  const wgPort = Number(customPort || selectedLoc?.wgPort || settings.defaultWgPort || 51820);
  const ovpnPort = Number(customPort || selectedLoc?.ovpnPort || settings.defaultOvpnPort || 1194);
  const nowSec = Math.floor(Date.now() / 1000);
  const expireSec = nowSec + Number(days || 30) * 86400;
  const totalBytes = Math.round(Number(gb || 30) * 1024 ** 3);
  const octet = (Math.floor(Math.random() * 240) + 10).toString();
  const wgPriv = randomBase64Key();
  const wgPub = randomBase64Key();

  const vars = {
    UUID: uuid,
    HOST: host,
    PORT: port,
    WG_PORT: wgPort,
    OVPN_PORT: ovpnPort,
    SECURITY: settings.defaultSecurity || "tls",
    SNI: settings.defaultSni || host,
    FP: settings.defaultFingerprint || "chrome",
    TRANSPORT: settings.defaultTransport || "ws",
    PATH: encodeURIComponent(settings.defaultPath || "/"),
    NAME: encodeURIComponent(finalName),
    RAW_NAME: finalName,
    WG_PRIV: wgPriv,
    WG_PUB: wgPub,
    OCTET: octet,
    LOCATION: selectedLoc ? `${selectedLoc.flag} ${selectedLoc.name}` : "Global",
  };

  let configText = "";
  let fileExt = "txt";

  if (protocol === "wireguard") {
    fileExt = "conf";
    configText = renderTemplateString(settings.wireguardTemplate || defaultSettings().wireguardTemplate, vars);
  } else if (protocol === "openvpn") {
    fileExt = "ovpn";
    configText = renderTemplateString(settings.openvpnTemplate || defaultSettings().openvpnTemplate, vars);
  } else {
    fileExt = "txt";
    configText = renderTemplateString(settings.v2rayTemplate || defaultSettings().v2rayTemplate, vars);
  }

  return {
    orderId,
    configName: finalName,
    protocol: protocol || "v2ray",
    locationId: locationId || "all",
    locationLabel: locationId === "all" ? "🌍 همه لوکیشن‌ها (Multi-Node)" : `${selectedLoc?.flag || "🌐"} ${selectedLoc?.name || host}`,
    host,
    port: protocol === "wireguard" ? wgPort : protocol === "openvpn" ? ovpnPort : port,
    uuid,
    wgPriv,
    wgPub,
    octet,
    gb: Number(gb || 30),
    days: Number(days || 30),
    maxIps: Number(maxIps || settings.maxIpsPerUser || 2),
    totalBytes,
    usedBytes: 0,
    status: "active",
    createdAt: nowSec,
    expireAt: expireSec,
    configText,
    fileName: `${finalName}.${fileExt}`,
  };
}

// ============================================================================
// 7. God Subscription Engine (Multi-Location Expansion + Client Headers)
// ============================================================================
function expandOrderNodes(ord, settings, locations) {
  if (!ord || ord.status === "disabled") return [];
  const activeLocs = (locations || []).filter((l) => l && l.active);

  if (ord.protocol !== "v2ray") {
    return [
      {
        title: withBadkingPrefix(`${ord.protocol.toUpperCase()} | ${ord.locationLabel || ord.host} | ${ord.configName}`),
        uri: `vless://00000000-0000-4000-8000-000000000099@127.0.0.1:443?encryption=none&security=none#${encodeURIComponent(
          withBadkingPrefix(`${ord.protocol.toUpperCase()}: ${ord.configName} (${ord.host}:${ord.port}) - دریافت فایل در وب/ربات`)
        )}`,
        protocol: ord.protocol,
        location: ord.locationLabel || ord.host,
        host: ord.host,
        port: ord.port,
        rawFile: ord.configText,
        fileName: ord.fileName,
      },
    ];
  }

  const targetLocs =
    ord.locationId === "all"
      ? activeLocs.filter((l) => (l.protocols || ["v2ray"]).includes("v2ray"))
      : activeLocs.filter((l) => l.id === ord.locationId);

  if (!targetLocs.length) {
    const cleanLine = String(ord.configText || "").trim();
    return [
      {
        title: withBadkingPrefix(ord.configName),
        uri: cleanLine,
        protocol: "v2ray",
        location: ord.locationLabel || ord.host,
        host: ord.host,
        port: ord.port,
        rawFile: cleanLine,
        fileName: ord.fileName,
      },
    ];
  }

  return targetLocs.map((loc) => {
    const nodeName = withBadkingPrefix(`${loc.flag} ${loc.name} | ${ord.configName.replace(/^badking-/, "")}`);
    const vars = {
      UUID: ord.uuid,
      HOST: loc.host,
      PORT: loc.port || settings.defaultPort || 443,
      SECURITY: settings.defaultSecurity || "tls",
      SNI: settings.defaultSni || loc.host,
      FP: settings.defaultFingerprint || "chrome",
      TRANSPORT: settings.defaultTransport || "ws",
      PATH: encodeURIComponent(settings.defaultPath || "/"),
      NAME: encodeURIComponent(nodeName),
      RAW_NAME: nodeName,
      LOCATION: `${loc.flag} ${loc.name}`,
    };
    const uri = renderTemplateString(settings.v2rayTemplate || defaultSettings().v2rayTemplate, vars);
    return {
      title: nodeName,
      uri,
      protocol: "v2ray",
      location: `${loc.flag} ${loc.name}`,
      ping: loc.ping || "45ms",
      host: loc.host,
      port: loc.port || settings.defaultPort || 443,
      rawFile: uri,
      fileName: `${slugBadking(`${loc.country}-${ord.configName}`)}.txt`,
    };
  });
}

function buildGodSubscription({ user, orders, settings, locations, origin }) {
  const activeOrders = (orders || []).filter((o) => o && o.status !== "disabled");
  let totalBytes = 0;
  let usedBytes = 0;
  let maxExpire = 0;

  for (const o of activeOrders) {
    totalBytes += Number(o.totalBytes || 0);
    usedBytes += Number(o.usedBytes || 0);
    if (Number(o.expireAt || 0) > maxExpire) maxExpire = Number(o.expireAt || 0);
  }

  const remBytes = Math.max(0, totalBytes - usedBytes);
  const remGb = (remBytes / 1024 ** 3).toFixed(2);
  const totGb = (totalBytes / 1024 ** 3).toFixed(2);
  const daysLeft = maxExpire ? Math.max(0, Math.ceil((maxExpire * 1000 - Date.now()) / 86400000)) : 0;

  const infoNodes = [
    `vless://00000000-0000-4000-8000-000000000001@127.0.0.1:443?encryption=none&security=none#${encodeURIComponent(
      withBadkingPrefix(`حجم باقی‌مانده: ${remGb}GB از ${totGb}GB`)
    )}`,
    `vless://00000000-0000-4000-8000-000000000002@127.0.0.1:443?encryption=none&security=none#${encodeURIComponent(
      withBadkingPrefix(`اعتبار اشتراک: ${daysLeft} روز`)
    )}`,
    `vless://00000000-0000-4000-8000-000000000003@127.0.0.1:443?encryption=none&security=none#${encodeURIComponent(
      withBadkingPrefix(`موجودی کیف پول: ${formatToman(user?.walletToman || 0)}`)
    )}`,
    `vless://00000000-0000-4000-8000-000000000004@127.0.0.1:443?encryption=none&security=none#${encodeURIComponent(
      withBadkingPrefix(`پشتیبانی و سایت: badking.ir`)
    )}`,
  ];

  if (settings.subNotice) {
    infoNodes.push(
      `vless://00000000-0000-4000-8000-000000000005@127.0.0.1:443?encryption=none&security=none#${encodeURIComponent(
        withBadkingPrefix(`اطلاعیه: ${settings.subNotice}`)
      )}`
    );
  }

  const expandedNodes = [];
  for (const ord of activeOrders) {
    expandedNodes.push(...expandOrderNodes(ord, settings, locations));
  }

  const configLines = expandedNodes.map((n) => n.uri);
  const rawPayload = [...infoNodes, ...configLines].join("\n");
  const encodedBody = toBase64Utf8(rawPayload);

  const headers = {
    "Content-Type": "text/plain; charset=utf-8",
    "Profile-Title": `base64:${toBase64Utf8(`${withBadkingPrefix("sub")} | ${BRAND.name}`)}`,
    "Profile-Update-Interval": String(settings.subUpdateHours || 6),
    "Subscription-Userinfo": `upload=0; download=${usedBytes}; total=${totalBytes}; expire=${maxExpire}`,
    "Support-Url": BRAND.website,
    "Profile-Web-Page-Url": `${origin}/sub/${user.subToken}/web`,
  };

  return {
    encodedBody,
    rawPayload,
    headers,
    activeOrders,
    expandedNodes,
    stats: { remGb, totGb, daysLeft, totalBytes, usedBytes, maxExpire },
  };
}

// ============================================================================
// 8. User Record Helpers & Atomic-Style Ledger Mutations
// ============================================================================
async function getUserRecord(env, userId, fromObj = {}) {
  const idStr = String(userId);
  const key = `user:${idStr}`;
  let user = await kvGetJson(env, key, null);
  if (!user) {
    const subToken = randomId("sub");
    user = {
      id: idStr,
      firstName: fromObj.first_name || "کاربر",
      username: fromObj.username || "",
      walletToman: 0,
      ledgerCount: 0,
      subToken,
      banned: false,
      state: null,
      tempData: {},
      createdAt: Math.floor(Date.now() / 1000),
    };
    await kvPutJson(env, key, user);
    await kvPutRaw(env, `subtoken:${subToken}`, idStr);
    const index = (await kvGetJson(env, "users:index", [])) || [];
    if (!index.includes(idStr)) {
      index.push(idStr);
      await kvPutJson(env, "users:index", index);
    }
  } else if (user.subToken) {
    const mapped = await kvGetRaw(env, `subtoken:${user.subToken}`);
    if (!mapped) await kvPutRaw(env, `subtoken:${user.subToken}`, idStr);
  }
  return user;
}

async function saveUserRecord(env, user) {
  await kvPutJson(env, `user:${user.id}`, user);
  if (user.subToken) {
    await kvPutRaw(env, `subtoken:${user.subToken}`, String(user.id));
  }
}

async function adjustUserWalletSafe(env, userId, deltaToman, reason = "adjust") {
  const lockOk = await acquireActionLock(env, `wallet:${userId}`, 12000);
  if (!lockOk) {
    return { ok: false, error: "تراکنش هم‌زمان در حال انجام است؛ چند ثانیه دیگر تلاش کنید." };
  }
  try {
    const user = await getUserRecord(env, userId);
    const current = Number(user.walletToman || 0);
    const delta = Number(deltaToman || 0);
    const next = current + delta;
    if (next < 0) {
      return { ok: false, error: "موجودی کیف پول کافی نیست." };
    }
    user.walletToman = next;
    user.ledgerCount = Number(user.ledgerCount || 0) + 1;
    await saveUserRecord(env, user);

    const tx = {
      id: randomId("tx"),
      userId: String(userId),
      deltaToman: delta,
      balanceAfter: next,
      reason,
      at: Math.floor(Date.now() / 1000),
    };
    const txs = (await kvGetJson(env, `txs:${userId}`, [])) || [];
    txs.unshift(tx);
    await kvPutJson(env, `txs:${userId}`, txs.slice(0, 60));

    return { ok: true, user, tx };
  } finally {
    await releaseActionLock(env, `wallet:${userId}`);
  }
}

async function getUserBySubToken(env, subToken) {
  const clean = String(subToken || "").trim();
  if (!clean) return null;
  const uid = await kvGetRaw(env, `subtoken:${clean}`);
  if (uid) {
    const u = await kvGetJson(env, `user:${uid}`, null);
    if (u && u.subToken === clean) return u;
  }
  const usersIdx = (await kvGetJson(env, "users:index", [])) || [];
  for (const id of usersIdx) {
    const u = await kvGetJson(env, `user:${id}`, null);
    if (u && u.subToken === clean) {
      await kvPutRaw(env, `subtoken:${clean}`, String(id));
      return u;
    }
  }
  return null;
}

// ============================================================================
// 9. Bale & Telegram Unified Bot Adapter + Full God Sales Bot
// ============================================================================
function getBotApiBase(platform, token) {
  return platform === "telegram" ? `https://api.telegram.org/bot${token}` : `https://tapi.bale.ai/bot${token}`;
}

async function botCall(settings, method, payload = {}) {
  if (!settings.botToken) return { ok: false, description: "Bot token not configured" };
  const base = getBotApiBase(settings.botPlatform, settings.botToken);
  try {
    const res = await fetch(`${base}/${method}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    return await res.json();
  } catch (err) {
    return { ok: false, description: err.message };
  }
}

async function setBotWebhook(settings, workerOrigin) {
  const webhookUrl = `${workerOrigin}/webhook/${settings.botPlatform}`;
  return await botCall(settings, "setWebhook", { url: webhookUrl });
}

function inlineKeyboard(rows) {
  return { inline_keyboard: rows };
}

function isOwner(settings, userId) {
  return String(settings.ownerId || "").trim() === String(userId || "").trim();
}

function isAdmin(settings, userId) {
  if (isOwner(settings, userId)) return true;
  return (settings.subAdmins || []).map(String).includes(String(userId));
}

async function checkForceJoin(settings, userId) {
  const channels = settings.forceJoinChannels || [];
  if (!channels.length || isAdmin(settings, userId)) return { ok: true, missing: [] };
  const missing = [];
  for (const ch of channels) {
    if (!ch.id) continue;
    const res = await botCall(settings, "getChatMember", {
      chat_id: ch.id,
      user_id: Number(userId) || userId,
    });
    const status = res?.result?.status;
    if (!res?.ok || ["left", "kicked", "restricted"].includes(status)) {
      missing.push(ch);
    }
  }
  return { ok: missing.length === 0, missing };
}

function mainUserMenu(user, settings, origin) {
  const rows = [
    [
      { text: "🛒 خرید اشتراک (V2Ray / WG / OVPN)", callback_data: "menu:buy" },
      { text: "💳 شارژ کیف پول (کارت به کارت)", callback_data: "menu:deposit" },
    ],
    [
      { text: "🔗 ساب گاد و کانفیگ‌های من", callback_data: "menu:mysubs" },
      { text: "🌍 لیست لوکیشن‌ها و وضعیت سرورها", callback_data: "menu:locations" },
    ],
    [
      { text: "👛 موجودی کیف پول من", callback_data: "menu:wallet" },
      { text: "🎁 اعمال کد تخفیف", callback_data: "menu:coupon" },
    ],
    [
      { text: "🖥 پنل سابسکریپشن وب گرافیکی", url: `${origin}/sub/${user.subToken}/web` },
      { text: "🌐 پشتیبانی (badking.ir)", url: BRAND.website },
    ],
  ];
  if (isAdmin(settings, user.id)) {
    rows.push([{ text: "👑 پنل مدیریت فول‌گاد (Owner God Panel)", callback_data: "god:home" }]);
  }
  return inlineKeyboard(rows);
}

function godPanelMenu(origin) {
  return inlineKeyboard([
    [
      { text: "📦 مدیریت بسته‌ها", callback_data: "god:plans" },
      { text: "➕ افزودن بسته جدید", callback_data: "god:add_plan" },
    ],
    [
      { text: "🌍 مدیریت لوکیشن‌ها", callback_data: "god:locations" },
      { text: "🔌 تغییر پورت‌ها و هاست", callback_data: "god:ports" },
    ],
    [
      { text: "💳 شماره کارت و صاحب کارت", callback_data: "god:card" },
      { text: "💰 شارژ/کسر کیف پول کاربر", callback_data: "god:wallet_edit" },
    ],
    [
      { text: "📢 عضویت اجباری", callback_data: "god:channels" },
      { text: "🎟 ساخت کد تخفیف", callback_data: "god:add_coupon" },
    ],
    [
      { text: "📤 ارسال دستی ساب/کانفیگ", callback_data: "god:send_sub" },
      { text: "📝 اطلاعیه داخل ساب", callback_data: "god:sub_notice" },
    ],
    [
      { text: "📊 آمار کامل فروش و کاربران", callback_data: "god:stats" },
      { text: "🖥 ورود به وب‌پنل گاد", url: origin },
    ],
    [{ text: "🔙 بازگشت به منوی اصلی", callback_data: "menu:home" }],
  ]);
}

async function handleBotUpdate(env, update, origin) {
  const settings = { ...defaultSettings(), ...(await kvGetJson(env, "settings", {})) };
  if (!settings.botToken) return;

  const updateKey = update?.update_id ? `upd:${settings.botPlatform}:${update.update_id}` : null;
  if (updateKey && (await isDuplicateRequest(env, updateKey))) {
    return;
  }

  const msg = update.message;
  const cb = update.callback_query;

  if (cb) {
    const userId = String(cb.from.id);
    const chatId = cb.message?.chat?.id || userId;
    const data = cb.data || "";
    const user = await getUserRecord(env, userId, cb.from);
    await botCall(settings, "answerCallbackQuery", { callback_query_id: cb.id });

    if (user.banned && !isAdmin(settings, userId)) {
      await botCall(settings, "sendMessage", { chat_id: chatId, text: "⛔ حساب کاربری شما مسدود شده است." });
      return;
    }

    if (data !== "check:join") {
      const joinStatus = await checkForceJoin(settings, userId);
      if (!joinStatus.ok) {
        const chBtns = joinStatus.missing.map((c) => [
          { text: `عضویت در ${c.title || c.id}`, url: c.link || BRAND.website },
        ]);
        chBtns.push([{ text: "✅ عضو شدم / بررسی مجدد", callback_data: "check:join" }]);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: "⚠️ برای استفاده از ربات ابتدا در کانال‌های زیر عضو شوید:",
          reply_markup: inlineKeyboard(chBtns),
        });
        return;
      }
    }

    if (data === "menu:home" || data === "check:join") {
      user.state = null;
      await saveUserRecord(env, user);
      await botCall(settings, "sendMessage", {
        chat_id: chatId,
        text: `👑 خوش آمدید به ربات رسمی **${BRAND.name}**\n\n💰 موجودی کیف پول: **${formatToman(
          user.walletToman
        )}**\n🌐 ارتباط و پشتیبانی: ${BRAND.website}`,
        reply_markup: mainUserMenu(user, settings, origin),
      });
      return;
    }

    if (data === "menu:locations") {
      const locs = ((await kvGetJson(env, "locations", null)) || defaultLocations()).filter((l) => l.active);
      const list = locs
        .map((l) => `${l.flag} **${l.name}** — پینگ: \`${l.ping || "45ms"}\` | پورت: \`${l.port}\``)
        .join("\n");
      await botCall(settings, "sendMessage", {
        chat_id: chatId,
        text: `🌍 **لوکیشن‌های فعال شبکه ${BRAND.name} (${locs.length} لوکیشن):**\n\n${list || "موردی ثبت نشده"}`,
        reply_markup: inlineKeyboard([[{ text: "🔙 بازگشت", callback_data: "menu:home" }]]),
      });
      return;
    }

    if (data === "menu:wallet") {
      await botCall(settings, "sendMessage", {
        chat_id: chatId,
        text: `👛 **کیف پول شما**\n\n• آیدی کاربری: \`${user.id}\`\n• موجودی فعلی: **${formatToman(user.walletToman)}**`,
        reply_markup: inlineKeyboard([
          [{ text: "💳 کارت به کارت و ارسال رسید", callback_data: "menu:deposit" }],
          [{ text: "🔙 بازگشت", callback_data: "menu:home" }],
        ]),
      });
      return;
    }

    if (data === "menu:deposit") {
      user.state = "awaiting_deposit_amount";
      await saveUserRecord(env, user);
      await botCall(settings, "sendMessage", {
        chat_id: chatId,
        text: `💳 **شارژ کیف پول (کارت به کارت)**\n\nشماره کارت:\n\`${settings.cardNumber}\`\nبه نام: **${settings.cardHolder}**\n\nمبلغ واریزی را به **تومان** (فقط عدد، مثلاً \`150000\`) ارسال کنید:`,
        reply_markup: inlineKeyboard([[{ text: "❌ انصراف", callback_data: "menu:home" }]]),
      });
      return;
    }

    if (data === "menu:coupon") {
      user.state = "awaiting_coupon_code";
      await saveUserRecord(env, user);
      await botCall(settings, "sendMessage", {
        chat_id: chatId,
        text: "🎁 کد تخفیف خود را وارد کنید:",
        reply_markup: inlineKeyboard([[{ text: "❌ انصراف", callback_data: "menu:home" }]]),
      });
      return;
    }

    if (data === "menu:buy") {
      const plans = ((await kvGetJson(env, "plans", null)) || defaultPlans()).filter((p) => p.active);
      if (!plans.length) {
        await botCall(settings, "sendMessage", { chat_id: chatId, text: "❌ بسته فعالی وجود ندارد." });
        return;
      }
      const discount = user.tempData?.activeCoupon || null;
      const rows = plans.map((p) => {
        const finalPrice = discount
          ? Math.max(0, Math.round(p.priceToman * (1 - discount.percent / 100)))
          : p.priceToman;
        return [
          {
            text: `${p.name} | ${p.gb}GB (${p.days} روز) - ${formatToman(finalPrice)}`,
            callback_data: `buy:plan:${p.id}`,
          },
        ];
      });
      rows.push([{ text: "🔙 بازگشت", callback_data: "menu:home" }]);
      await botCall(settings, "sendMessage", {
        chat_id: chatId,
        text: `🛒 **انتخاب بسته اشتراک**\n💰 موجودی شما: **${formatToman(user.walletToman)}**${
          discount ? `\n🎁 تخفیف فعال: **${discount.code}** (${discount.percent}٪)` : ""
        }`,
        reply_markup: inlineKeyboard(rows),
      });
      return;
    }

    if (data.startsWith("buy:plan:")) {
      const planId = data.replace("buy:plan:", "");
      const plans = (await kvGetJson(env, "plans", null)) || defaultPlans();
      const locations = (await kvGetJson(env, "locations", null)) || defaultLocations();
      const plan = plans.find((p) => p.id === planId);
      if (!plan) return;

      const discount = user.tempData?.activeCoupon || null;
      const finalPrice = discount
        ? Math.max(0, Math.round(plan.priceToman * (1 - discount.percent / 100)))
        : plan.priceToman;

      const chargeRes = await adjustUserWalletSafe(env, user.id, -finalPrice, `buy:${plan.id}`);
      if (!chargeRes.ok) {
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: `⚠️ ${chargeRes.error}\n• مبلغ بسته: **${formatToman(finalPrice)}**\n• موجودی شما: **${formatToman(user.walletToman)}**`,
          reply_markup: inlineKeyboard([
            [{ text: "💳 شارژ کیف پول", callback_data: "menu:deposit" }],
            [{ text: "🔙 بازگشت", callback_data: "menu:home" }],
          ]),
        });
        return;
      }

      const freshUser = chargeRes.user;
      if (discount) {
        const coupons = (await kvGetJson(env, "coupons", [])) || [];
        const cIdx = coupons.findIndex((c) => c.code === discount.code);
        if (cIdx !== -1 && coupons[cIdx].usesLeft > 0) {
          coupons[cIdx].usesLeft -= 1;
          await kvPutJson(env, "coupons", coupons);
        }
        if (freshUser.tempData) delete freshUser.tempData.activeCoupon;
        await saveUserRecord(env, freshUser);
      }

      const orderId = randomId("ord");
      const generated = generateServiceConfig({
        protocol: plan.protocol,
        customName: `${freshUser.firstName || "user"}-${orderId.slice(-4)}`,
        gb: plan.gb,
        days: plan.days,
        maxIps: plan.maxIps || settings.maxIpsPerUser,
        settings,
        locations,
        locationId: plan.locationId || "all",
        orderId,
      });

      const userOrders = (await kvGetJson(env, `orders:${freshUser.id}`, [])) || [];
      userOrders.push(generated);
      await kvPutJson(env, `orders:${freshUser.id}`, userOrders);

      const stats = (await kvGetJson(env, "stats", { totalSalesToman: 0, totalOrders: 0, rev: 0 })) || {
        totalSalesToman: 0,
        totalOrders: 0,
        rev: 0,
      };
      stats.totalSalesToman += finalPrice;
      stats.totalOrders += 1;
      stats.rev = Number(stats.rev || 0) + 1;
      await kvPutJson(env, "stats", stats);

      const subUrl = `${origin}/sub/${freshUser.subToken}`;
      const webSubUrl = `${origin}/sub/${freshUser.subToken}/web`;
      await botCall(settings, "sendMessage", {
        chat_id: chatId,
        text: `✅ **خرید موفق! کانفیگ شما آماده است:**\n\n• سرویس: \`${generated.configName}\`\n• لوکیشن: **${generated.locationLabel}**\n• پروتکل: **${generated.protocol.toUpperCase()}** | پورت: \`${generated.port}\`\n• حجم: **${generated.gb}GB** | اعتبار: **${generated.days} روز**\n• موجودی جدید: **${formatToman(freshUser.walletToman)}**\n\n🔗 **لینک ساب گاد (کلاینت‌ها):**\n\`${subUrl}\`\n\n🖥 **لینک ساب وب گرافیکی:**\n${webSubUrl}\n\n📄 **کانفیگ مستقیم:**\n\`\`\`\n${generated.configText}\n\`\`\``,
        reply_markup: mainUserMenu(freshUser, settings, origin),
      });
      return;
    }

    if (data === "menu:mysubs") {
      const userOrders = (await kvGetJson(env, `orders:${user.id}`, [])) || [];
      const subUrl = `${origin}/sub/${user.subToken}`;
      const webSubUrl = `${origin}/sub/${user.subToken}/web`;
      const listText = userOrders.length
        ? userOrders
            .map(
              (o, i) =>
                `${i + 1}. \`${o.configName}\` (${o.protocol.toUpperCase()} | ${o.locationLabel || o.host}:${o.port}) - ${o.gb}GB`
            )
            .join("\n")
        : "هنوز سرویسی ندارید.";
      await botCall(settings, "sendMessage", {
        chat_id: chatId,
        text: `🔗 **لینک ساب گاد:**\n\`${subUrl}\`\n\n🖥 **پنل ساب وب گرافیکی:**\n${webSubUrl}\n\n📦 **سرویس‌های شما:**\n${listText}`,
        reply_markup: inlineKeyboard([
          [{ text: "🖥 باز کردن ساب وب گرافیکی", url: webSubUrl }],
          [{ text: "🔙 بازگشت", callback_data: "menu:home" }],
        ]),
      });
      return;
    }

    // ==================== ADMIN RECEIPT APPROVAL (LOCKED) ====================
    if (data.startsWith("receipt:approve:") || data.startsWith("receipt:reject:")) {
      if (!isAdmin(settings, userId)) return;
      const isApprove = data.startsWith("receipt:approve:");
      const receiptId = data.split(":")[2];
      const lockOk = await acquireActionLock(env, `receipt:${receiptId}`, 12000);
      if (!lockOk) {
        await botCall(settings, "sendMessage", { chat_id: chatId, text: "⚠️ این رسید در حال پردازش است." });
        return;
      }
      try {
        const receipt = await kvGetJson(env, `receipt:${receiptId}`, null);
        if (!receipt || receipt.status !== "pending") {
          await botCall(settings, "sendMessage", { chat_id: chatId, text: "⚠️ این رسید قبلاً بررسی شده است." });
          return;
        }

        receipt.status = isApprove ? "approved" : "rejected";
        receipt.reviewedBy = userId;
        receipt.reviewedAt = Math.floor(Date.now() / 1000);
        await kvPutJson(env, `receipt:${receiptId}`, receipt);

        const targetUser = await getUserRecord(env, receipt.userId);
        if (isApprove) {
          const adj = await adjustUserWalletSafe(env, targetUser.id, Number(receipt.amountToman || 0), `receipt:${receiptId}`);
          await appendAuditLog(env, `admin:${userId}`, "approve_receipt", `${receiptId} -> ${targetUser.id} (+${receipt.amountToman})`);
          await botCall(settings, "sendMessage", {
            chat_id: targetUser.id,
            text: `✅ **رسید شما تایید شد!**\n• مبلغ شارژ: **${formatToman(receipt.amountToman)}**\n• موجودی جدید: **${formatToman(adj.user?.walletToman || 0)}**`,
            reply_markup: mainUserMenu(adj.user || targetUser, settings, origin),
          });
          await botCall(settings, "sendMessage", {
            chat_id: chatId,
            text: `✅ رسید \`${receiptId}\` تایید شد و **${formatToman(receipt.amountToman)}** به کیف پول \`${targetUser.id}\` اضافه شد.`,
          });
        } else {
          await appendAuditLog(env, `admin:${userId}`, "reject_receipt", `${receiptId} -> ${targetUser.id}`);
          await botCall(settings, "sendMessage", {
            chat_id: targetUser.id,
            text: `❌ **رسید پرداخت شما رد شد.**\nپشتیبانی: ${BRAND.website}`,
          });
          await botCall(settings, "sendMessage", { chat_id: chatId, text: `❌ رسید \`${receiptId}\` رد شد.` });
        }
      } finally {
        await releaseActionLock(env, `receipt:${receiptId}`);
      }
      return;
    }

    // ==================== OWNER FULL GOD PANEL ====================
    if (data.startsWith("god:")) {
      if (!isAdmin(settings, userId)) return;

      if (data === "god:home") {
        user.state = null;
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: `👑 **پنل مدیریت فول‌گاد ${BRAND.name}**\nکنترل کامل لوکیشن‌ها، پورت‌ها، بسته‌ها، کیف پول کاربران و ساب‌ها:`,
          reply_markup: godPanelMenu(origin),
        });
        return;
      }

      if (data === "god:locations") {
        user.state = "god_add_location";
        await saveUserRecord(env, user);
        const locs = (await kvGetJson(env, "locations", null)) || defaultLocations();
        const summary = locs.map((l) => `${l.flag} ${l.name} (${l.host}:${l.port})`).join("\n");
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: `🌍 **لوکیشن‌های فعلی (${locs.length}):**\n${summary}\n\n➕ برای افزودن لوکیشن جدید بفرستید:\n\`پرچم | نام_لوکیشن | دامنه_یا_IP | پورت\`\nمثال: \`🇨🇦 | کانادا - تورنتو | ca.badking.ir | 443\``,
        });
        return;
      }

      if (data === "god:ports") {
        user.state = "god_set_ports";
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: `🔌 تنظیمات فعلی:\n• Host: \`${settings.defaultHost}\`\n• V2Ray Port: \`${settings.defaultPort}\`\n• WireGuard Port: \`${settings.defaultWgPort}\`\n• OpenVPN Port: \`${settings.defaultOvpnPort}\`\n\nبرای تغییر یکجا بفرستید:\n\`Host | V2RayPort | WGPort | OVPNPort\``,
        });
        return;
      }

      if (data === "god:wallet_edit") {
        user.state = "god_wallet_edit";
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: `💰 برای افزایش یا کسر موجودی کاربر بفرستید:\n\`آیدی_عددی_کاربر | مبلغ_تومان\`\n(برای کسر مبلغ منفی بفرستید، مثلاً: \`123456789 | 50000\` یا \`123456789 | -20000\`)`,
        });
        return;
      }

      if (data === "god:card") {
        user.state = "god_set_card";
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: `💳 شماره کارت و نام صاحب کارت را بفرستید:\n\`6037997500000000 | نام صاحب کارت\``,
        });
        return;
      }

      if (data === "god:add_plan") {
        user.state = "god_add_plan";
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: `➕ مشخصات بسته جدید:\n\`نام بسته | پروتکل(v2ray/wireguard/openvpn) | حجم(GB) | روز | قیمت(تومان)\``,
        });
        return;
      }

      if (data === "god:plans") {
        const plans = (await kvGetJson(env, "plans", null)) || defaultPlans();
        const rows = plans.map((p) => [
          { text: `🗑 حذف: ${p.name} (${formatToman(p.priceToman)})`, callback_data: `god:del_plan:${p.id}` },
        ]);
        rows.push([{ text: "🔙 بازگشت", callback_data: "god:home" }]);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: "📦 مدیریت بسته‌های فعال:",
          reply_markup: inlineKeyboard(rows),
        });
        return;
      }

      if (data.startsWith("god:del_plan:")) {
        const pid = data.replace("god:del_plan:", "");
        await createAutoSnapshot(env, "bot_delete_plan");
        let plans = (await kvGetJson(env, "plans", null)) || defaultPlans();
        plans = plans.filter((p) => p.id !== pid);
        await kvPutJson(env, "plans", plans);
        await appendAuditLog(env, `admin:${userId}`, "delete_plan", pid);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: "✅ بسته حذف شد (بکاپ خودکار پیش از حذف ذخیره گردید).",
          reply_markup: godPanelMenu(origin),
        });
        return;
      }

      if (data === "god:channels") {
        user.state = "god_set_channels";
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: `📢 کانال‌های عضویت اجباری (هر خط یک کانال یا \`off\`):\n\`@channel | https://link | نام کانال\``,
        });
        return;
      }

      if (data === "god:add_coupon") {
        user.state = "god_add_coupon";
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: `🎟 ساخت کد تخفیف:\n\`کد | درصد | تعداد_استفاده\``,
        });
        return;
      }

      if (data === "god:sub_notice") {
        user.state = "god_sub_notice";
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", { chat_id: chatId, text: "📝 متن اطلاعیه داخل ساب مشتریان را بفرستید:" });
        return;
      }

      if (data === "god:send_sub") {
        user.state = "god_send_sub";
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: `📤 ارسال دستی ساب و کانفیگ:\n\`آیدی_مشتری | نام_سرویس | پروتکل | حجم(GB) | روز\``,
        });
        return;
      }

      if (data === "god:stats") {
        const usersIdx = (await kvGetJson(env, "users:index", [])) || [];
        const locs = (await kvGetJson(env, "locations", null)) || defaultLocations();
        const stats = (await kvGetJson(env, "stats", { totalSalesToman: 0, totalOrders: 0, rev: 0 })) || {
          totalSalesToman: 0,
          totalOrders: 0,
          rev: 0,
        };
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: `📊 **آمار لحظه‌ای ${BRAND.name}**\n\n• کاربران کل: **${usersIdx.length}** نفر\n• لوکیشن‌های فعال: **${locs.filter((l) => l.active).length}**\n• سفارش‌های ثبت‌شده: **${stats.totalOrders}**\n• مجموع فروش: **${formatToman(stats.totalSalesToman)}**\n• نسخه دیتای آمار (Rev): \`${stats.rev || 0}\``,
          reply_markup: godPanelMenu(origin),
        });
        return;
      }
    }
  }

  // ==================== TEXT & PHOTO MESSAGES ====================
  if (msg) {
    const userId = String(msg.from.id);
    const chatId = msg.chat.id;
    const text = (msg.text || msg.caption || "").trim();
    const user = await getUserRecord(env, userId, msg.from);

    if (user.banned && !isAdmin(settings, userId)) {
      await botCall(settings, "sendMessage", { chat_id: chatId, text: "⛔ حساب شما مسدود شده است." });
      return;
    }

    if (text === "/start" || text === "شروع" || text === "منو") {
      user.state = null;
      await saveUserRecord(env, user);
      const joinStatus = await checkForceJoin(settings, userId);
      if (!joinStatus.ok) {
        const chBtns = joinStatus.missing.map((c) => [
          { text: `عضویت در ${c.title || c.id}`, url: c.link || BRAND.website },
        ]);
        chBtns.push([{ text: "✅ عضو شدم / بررسی مجدد", callback_data: "check:join" }]);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: "⚠️ ابتدا در کانال‌های زیر عضو شوید:",
          reply_markup: inlineKeyboard(chBtns),
        });
        return;
      }
      await botCall(settings, "sendMessage", {
        chat_id: chatId,
        text: `👑 خوش آمدید به ربات فروش **${BRAND.name}**\n\n💰 موجودی کیف پول: **${formatToman(
          user.walletToman
        )}**\n🌐 ارتباط با ما: ${BRAND.website}`,
        reply_markup: mainUserMenu(user, settings, origin),
      });
      return;
    }

    if (user.state === "awaiting_deposit_amount") {
      const amount = Number(text.replace(/[^\d]/g, ""));
      if (!amount || amount < Number(settings.minDepositToman || 10000)) {
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: `⚠️ حداقل مبلغ شارژ **${formatToman(settings.minDepositToman || 10000)}** است. عدد صحیح بفرستید:`,
        });
        return;
      }
      user.tempData.pendingDepositAmount = amount;
      user.state = "awaiting_deposit_receipt";
      await saveUserRecord(env, user);
      await botCall(settings, "sendMessage", {
        chat_id: chatId,
        text: `✅ مبلغ **${formatToman(amount)}** ثبت شد.\n📸 حالا **تصویر/اسکرین‌شات رسید** را ارسال کنید:`,
      });
      return;
    }

    if (user.state === "awaiting_deposit_receipt") {
      const photos = msg.photo || [];
      const doc = msg.document;
      const fileId = photos.length ? photos[photos.length - 1].file_id : doc?.file_id;
      if (!fileId) {
        await botCall(settings, "sendMessage", { chat_id: chatId, text: "⚠️ لطفاً عکس رسید را ارسال کنید." });
        return;
      }

      const amount = Number(user.tempData.pendingDepositAmount || 0);
      const receiptId = randomId("rcp");
      const receiptObj = {
        id: receiptId,
        userId: user.id,
        userName: user.firstName,
        amountToman: amount,
        fileId,
        source: "bot",
        status: "pending",
        createdAt: Math.floor(Date.now() / 1000),
      };
      await kvPutJson(env, `receipt:${receiptId}`, receiptObj);
      const rIdx = (await kvGetJson(env, "receipts:index", [])) || [];
      if (!rIdx.includes(receiptId)) {
        rIdx.unshift(receiptId);
        await kvPutJson(env, "receipts:index", rIdx.slice(0, 200));
      }

      user.state = null;
      delete user.tempData.pendingDepositAmount;
      await saveUserRecord(env, user);

      await botCall(settings, "sendMessage", {
        chat_id: chatId,
        text: `⏳ **رسید شما با کد \`${receiptId}\` ثبت شد.**\nپس از تایید مدیریت، **${formatToman(amount)}** شارژ می‌شود.`,
        reply_markup: mainUserMenu(user, settings, origin),
      });

      const recipients = new Set([settings.ownerId, ...(settings.subAdmins || [])].filter(Boolean));
      for (const adminId of recipients) {
        await botCall(settings, "sendPhoto", {
          chat_id: adminId,
          photo: fileId,
          caption: `🧾 **رسید جدید**\n• کد: \`${receiptId}\`\n• کاربر: ${user.firstName} (\`${user.id}\`)\n• مبلغ: **${formatToman(amount)}**`,
          reply_markup: inlineKeyboard([
            [
              { text: "✅ تایید و شارژ", callback_data: `receipt:approve:${receiptId}` },
              { text: "❌ رد رسید", callback_data: `receipt:reject:${receiptId}` },
            ],
          ]),
        });
      }
      return;
    }

    if (user.state === "awaiting_coupon_code") {
      const code = text.toUpperCase();
      const coupons = (await kvGetJson(env, "coupons", [])) || [];
      const found = coupons.find((c) => c.code === code && Number(c.usesLeft) > 0);
      user.state = null;
      if (!found) {
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: "❌ کد تخفیف نامعتبر یا منقضی است.",
          reply_markup: mainUserMenu(user, settings, origin),
        });
        return;
      }
      user.tempData.activeCoupon = found;
      await saveUserRecord(env, user);
      await botCall(settings, "sendMessage", {
        chat_id: chatId,
        text: `🎁 کد تخفیف **${found.code}** (${found.percent}٪) فعال شد!`,
        reply_markup: mainUserMenu(user, settings, origin),
      });
      return;
    }

    // ==================== GOD PANEL TEXT HANDLERS ====================
    if (isAdmin(settings, userId) && user.state && user.state.startsWith("god_")) {
      if (user.state === "god_add_location") {
        const [flag, name, host, portStr] = text.split("|").map((s) => s.trim());
        if (!name || !host) return;
        const locs = (await kvGetJson(env, "locations", null)) || defaultLocations();
        locs.push({
          id: randomId("loc"),
          flag: flag || "🌐",
          name,
          country: name,
          host,
          port: Number(portStr) || settings.defaultPort || 443,
          wgPort: settings.defaultWgPort || 51820,
          ovpnPort: settings.defaultOvpnPort || 1194,
          protocols: ["v2ray", "wireguard", "openvpn"],
          ping: "45ms",
          active: true,
          vip: true,
        });
        await kvPutJson(env, "locations", locs);
        await appendAuditLog(env, `admin:${userId}`, "add_location", `${name} (${host}:${portStr || settings.defaultPort})`);
        user.state = null;
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: `✅ لوکیشن **${flag || "🌐"} ${name}** اضافه شد.`,
          reply_markup: godPanelMenu(origin),
        });
        return;
      }

      if (user.state === "god_set_ports") {
        const [h, p1, p2, p3] = text.split("|").map((s) => s.trim());
        await createAutoSnapshot(env, "bot_set_ports");
        if (h) settings.defaultHost = h;
        if (p1) settings.defaultPort = Number(p1) || 443;
        if (p2) settings.defaultWgPort = Number(p2) || 51820;
        if (p3) settings.defaultOvpnPort = Number(p3) || 1194;
        await kvPutJson(env, "settings", settings);
        await appendAuditLog(env, `admin:${userId}`, "set_ports", `${h || settings.defaultHost}`);
        user.state = null;
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: "✅ هاست و پورت‌های سیستم به‌روزرسانی شدند (بکاپ خودکار ذخیره شد).",
          reply_markup: godPanelMenu(origin),
        });
        return;
      }

      if (user.state === "god_wallet_edit") {
        const [tid, amtStr] = text.split("|").map((s) => s.trim());
        const delta = Number(amtStr);
        if (!tid || isNaN(delta)) return;
        const adj = await adjustUserWalletSafe(env, tid, delta, `god_bot:${userId}`);
        await appendAuditLog(env, `admin:${userId}`, "wallet_edit", `${tid} (${delta})`);
        user.state = null;
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: adj.ok
            ? `✅ موجودی کاربر \`${tid}\` به **${formatToman(adj.user.walletToman)}** تغییر کرد.`
            : `⚠️ ${adj.error}`,
          reply_markup: godPanelMenu(origin),
        });
        return;
      }

      if (user.state === "god_set_card") {
        const [card, holder] = text.split("|").map((s) => s.trim());
        if (card) settings.cardNumber = card;
        if (holder) settings.cardHolder = holder;
        await kvPutJson(env, "settings", settings);
        user.state = null;
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: `✅ کارت بانکی به‌روزرسانی شد:\n\`${settings.cardNumber}\` - **${settings.cardHolder}**`,
          reply_markup: godPanelMenu(origin),
        });
        return;
      }

      if (user.state === "god_add_plan") {
        const parts = text.split("|").map((s) => s.trim());
        if (parts.length < 5) return;
        const plans = (await kvGetJson(env, "plans", null)) || defaultPlans();
        plans.push({
          id: randomId("plan"),
          name: parts[0],
          protocol: parts[1].toLowerCase(),
          locationId: "all",
          gb: Number(parts[2]) || 30,
          days: Number(parts[3]) || 30,
          maxIps: settings.maxIpsPerUser || 2,
          priceToman: Number(parts[4].replace(/[^\d]/g, "")) || 50000,
          active: true,
        });
        await kvPutJson(env, "plans", plans);
        user.state = null;
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: "✅ بسته جدید اضافه شد.",
          reply_markup: godPanelMenu(origin),
        });
        return;
      }

      if (user.state === "god_set_channels") {
        if (text.toLowerCase() === "off") {
          settings.forceJoinChannels = [];
        } else {
          settings.forceJoinChannels = text
            .split("\n")
            .map((line) => {
              const [id, link, title] = line.split("|").map((s) => s.trim());
              return id ? { id, link: link || BRAND.website, title: title || id } : null;
            })
            .filter(Boolean);
        }
        await kvPutJson(env, "settings", settings);
        user.state = null;
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: "✅ تنظیمات عضویت اجباری ذخیره شد.",
          reply_markup: godPanelMenu(origin),
        });
        return;
      }

      if (user.state === "god_add_coupon") {
        const [codeRaw, pctRaw, usesRaw] = text.split("|").map((s) => s.trim());
        const coupons = (await kvGetJson(env, "coupons", [])) || [];
        coupons.push({
          code: (codeRaw || "BADKING").toUpperCase(),
          percent: Math.min(100, Math.max(1, Number(pctRaw) || 10)),
          usesLeft: Math.max(1, Number(usesRaw) || 10),
        });
        await kvPutJson(env, "coupons", coupons);
        user.state = null;
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: `✅ کد تخفیف **${(codeRaw || "BADKING").toUpperCase()}** ساخته شد.`,
          reply_markup: godPanelMenu(origin),
        });
        return;
      }

      if (user.state === "god_sub_notice") {
        settings.subNotice = text;
        await kvPutJson(env, "settings", settings);
        user.state = null;
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: "✅ اطلاعیه ساب به‌روزرسانی شد.",
          reply_markup: godPanelMenu(origin),
        });
        return;
      }

      if (user.state === "god_send_sub") {
        const [targetId, cfgName, proto, gbStr, daysStr] = text.split("|").map((s) => s.trim());
        if (!targetId) return;
        const locations = (await kvGetJson(env, "locations", null)) || defaultLocations();
        const targetUser = await getUserRecord(env, targetId);
        const orderId = randomId("ord");
        const generated = generateServiceConfig({
          protocol: (proto || "v2ray").toLowerCase(),
          customName: cfgName || "vip",
          gb: Number(gbStr) || 50,
          days: Number(daysStr) || 30,
          settings,
          locations,
          locationId: "all",
          orderId,
        });
        const userOrders = (await kvGetJson(env, `orders:${targetUser.id}`, [])) || [];
        userOrders.push(generated);
        await kvPutJson(env, `orders:${targetUser.id}`, userOrders);
        await appendAuditLog(env, `admin:${userId}`, "issue_service", `${targetUser.id} -> ${generated.configName}`);

        const subUrl = `${origin}/sub/${targetUser.subToken}`;
        const webSubUrl = `${origin}/sub/${targetUser.subToken}/web`;
        await botCall(settings, "sendMessage", {
          chat_id: targetUser.id,
          text: `🎁 **یک اشتراک جدید برای شما فعال شد!**\n\n• سرویس: \`${generated.configName}\`\n• لینک ساب گاد:\n\`${subUrl}\`\n• پنل ساب وب:\n${webSubUrl}`,
        });

        user.state = null;
        await saveUserRecord(env, user);
        await botCall(settings, "sendMessage", {
          chat_id: chatId,
          text: `✅ سرویس \`${generated.configName}\` برای \`${targetUser.id}\` ارسال شد.`,
          reply_markup: godPanelMenu(origin),
        });
        return;
      }
    }
  }
}

// ============================================================================
// 10. Graphical Web Subscription Portal (/sub/<token>/web)
// ============================================================================
function renderWebSubHtml({ user, subData, settings, locations, plans, origin }) {
  const subUrl = `${origin}/sub/${user.subToken}`;
  const activeLocs = (locations || []).filter((l) => l.active);
  const activePlans = (plans || []).filter((p) => p.active);
  const remPct =
    subData.stats.totalBytes > 0
      ? Math.max(0, Math.min(100, Math.round(((subData.stats.totalBytes - subData.stats.usedBytes) / subData.stats.totalBytes) * 100)))
      : 0;

  return `<!doctype html>
<html lang="fa" dir="rtl">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>BAD_KING Web Subscription | ${escapeHtml(user.firstName)}</title>
  <style>
    :root {
      --bg:#0a0a0f; --card:#11131e; --card2:#161929; --border:#24293e;
      --green:#00ffc8; --pink:#ff006e; --purple:#8338ec; --cyan:#00d4ff;
      --text:#eef2f7; --muted:#94a3b8;
    }
    * { box-sizing:border-box; }
    body { margin:0; font-family:Tahoma,sans-serif; background:radial-gradient(circle at top right,#17132c,var(--bg) 55%); color:var(--text); padding:18px; }
    .wrap { max-width:1120px; margin:0 auto; }
    .topbar { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; background:var(--card); border:1px solid var(--border); border-radius:18px; padding:16px 22px; box-shadow:0 0 30px rgba(131,56,236,.15); }
    .brand { display:flex; align-items:center; gap:10px; font-size:19px; font-weight:bold; color:var(--green); }
    .links { display:flex; gap:8px; flex-wrap:wrap; }
    .pill { background:#181d30; color:var(--text); border:1px solid var(--border); padding:7px 14px; border-radius:999px; font-size:12px; text-decoration:none; }
    .pill:hover { border-color:var(--green); color:var(--green); }
    .hero { display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:14px; margin-top:18px; }
    .stat { background:var(--card); border:1px solid var(--border); border-radius:16px; padding:18px; position:relative; overflow:hidden; }
    .stat::after { content:""; position:absolute; inset:auto 0 0 0; height:3px; background:linear-gradient(90deg,var(--purple),var(--green)); }
    .stat .lbl { font-size:12px; color:var(--muted); }
    .stat .val { font-size:21px; font-weight:bold; margin-top:8px; color:#fff; }
    .bar { height:9px; background:#090b12; border-radius:99px; overflow:hidden; margin-top:10px; border:1px solid #1e2438; }
    .bar > i { display:block; height:100%; background:linear-gradient(90deg,var(--pink),var(--purple),var(--green)); width:${remPct}%; }
    .box { background:var(--card); border:1px solid var(--border); border-radius:18px; padding:20px; margin-top:18px; }
    .box h2 { margin:0 0 14px; font-size:16px; color:var(--green); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; }
    .subrow { display:flex; gap:10px; flex-wrap:wrap; }
    .subinput { flex:1; min-width:240px; background:#090a10; border:1px solid #2b324c; color:var(--green); padding:11px 14px; border-radius:12px; font-family:monospace; direction:ltr; }
    .btn { padding:10px 16px; border:0; border-radius:12px; font-weight:bold; cursor:pointer; font-family:inherit; font-size:13px; transition:.2s; }
    .btn-green { background:var(--green); color:#041210; }
    .btn-purple { background:var(--purple); color:#fff; }
    .btn-pink { background:var(--pink); color:#fff; }
    .btn-dark { background:#1b2034; color:#fff; border:1px solid #2c3554; }
    .tabs { display:flex; gap:8px; flex-wrap:wrap; margin-top:18px; }
    .tab { padding:9px 16px; border-radius:12px; background:var(--card); border:1px solid var(--border); color:var(--muted); cursor:pointer; font-weight:bold; }
    .tab.active { background:linear-gradient(135deg,var(--purple),#4c1d95); color:#fff; border-color:var(--green); }
    .sec { display:none; }
    .sec.active { display:block; }
    .grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(290px,1fr)); gap:14px; margin-top:14px; }
    .node { background:var(--card2); border:1px solid var(--border); border-radius:15px; padding:15px; display:flex; flex-direction:column; gap:10px; }
    .node:hover { border-color:var(--cyan); }
    .node-top { display:flex; justify-content:space-between; align-items:center; gap:8px; }
    .tag { font-size:11px; padding:3px 9px; border-radius:99px; background:#0d1322; color:var(--cyan); border:1px solid #203252; }
    .uri { background:#08090e; border:1px solid #1f253b; padding:9px; border-radius:10px; font-family:monospace; font-size:11px; color:#cbd5e1; direction:ltr; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
    .actions { display:flex; gap:6px; flex-wrap:wrap; }
    .actions .btn { flex:1; padding:8px 10px; font-size:12px; }
    input, select { width:100%; padding:10px 12px; border-radius:11px; border:1px solid #2b324c; background:#090a10; color:#fff; font-family:inherit; margin-top:6px; }
    .notice { background:linear-gradient(90deg,rgba(255,0,110,.15),rgba(0,255,200,.1)); border:1px solid rgba(0,255,200,.3); padding:12px 16px; border-radius:14px; margin-top:16px; font-size:13px; }
    .modal { display:none; position:fixed; inset:0; background:rgba(0,0,0,.78); align-items:center; justify-content:center; z-index:99; padding:16px; }
    .modal.open { display:flex; }
    .modal-card { background:var(--card); border:1px solid var(--green); border-radius:18px; padding:22px; max-width:380px; width:100%; text-align:center; }
    .footer { text-align:center; margin-top:28px; color:var(--muted); font-size:12px; line-height:1.9; }
    .footer a { color:var(--green); text-decoration:none; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="topbar">
      <div class="brand">👑 BAD_KING Web Subscription Portal</div>
      <div class="links">
        <span class="pill">👤 ${escapeHtml(user.firstName)} (${escapeHtml(user.id)})</span>
        <a class="pill" href="${BRAND.website}" target="_blank">🌐 badking.ir</a>
        <a class="pill" href="${BRAND.github}" target="_blank">💻 GitHub سازنده</a>
      </div>
    </div>

    ${settings.subNotice ? `<div class="notice">📢 <b>اطلاعیه مدیریت:</b> ${escapeHtml(settings.subNotice)}</div>` : ""}

    <div class="hero">
      <div class="stat">
        <div class="lbl">📊 حجم باقی‌مانده کل</div>
        <div class="val" style="color:var(--green)">${subData.stats.remGb} GB <span style="font-size:13px;color:var(--muted)">/ ${subData.stats.totGb} GB</span></div>
        <div class="bar"><i></i></div>
      </div>
      <div class="stat">
        <div class="lbl">⏳ اعتبار زمانی باقی‌مانده</div>
        <div class="val">${subData.stats.daysLeft} <span style="font-size:14px;color:var(--muted)">روز</span></div>
      </div>
      <div class="stat">
        <div class="lbl">👛 موجودی کیف پول</div>
        <div class="val" style="color:var(--cyan)">${formatToman(user.walletToman)}</div>
      </div>
      <div class="stat">
        <div class="lbl">🌍 لوکیشن‌های متصل</div>
        <div class="val">${activeLocs.length} <span style="font-size:14px;color:var(--muted)">لوکیشن فعال</span></div>
      </div>
    </div>

    <div class="box">
      <h2>
        <span>🔗 لینک اشتراک هوشمند (God Subscription Link)</span>
        <span style="font-size:12px;color:var(--muted)">قابل استفاده در v2rayNG, Hiddify, Streisand, Nekobox</span>
      </h2>
      <div class="subrow">
        <input class="subinput" id="subLink" readonly value="${escapeHtml(subUrl)}" />
        <button class="btn btn-green" onclick="copyText('${escapeHtml(subUrl)}')">📋 کپی لینک ساب</button>
        <button class="btn btn-purple" onclick="showQr('${escapeHtml(subUrl)}','لینک اشتراک گاد')">📱 نمایش QR Code</button>
        <a class="btn btn-dark" style="text-decoration:none;display:inline-flex;align-items:center" href="${escapeHtml(subUrl)}?raw=1" target="_blank">📄 مشاهده Raw</a>
      </div>
    </div>

    <div class="tabs">
      <button class="tab active" onclick="switchTab('nodes',this)">🚀 کانفیگ‌ها و لوکیشن‌ها (${subData.expandedNodes.length})</button>
      <button class="tab" onclick="switchTab('locs',this)">🌍 نقشه و وضعیت لوکیشن‌ها (${activeLocs.length})</button>
      <button class="tab" onclick="switchTab('store',this)">🛒 خرید اشتراک و شارژ کیف پول</button>
    </div>

    <div id="tab-nodes" class="sec active">
      <div class="grid">
        ${
          subData.expandedNodes.length
            ? subData.expandedNodes
                .map(
                  (n, idx) => `
          <div class="node">
            <div class="node-top">
              <strong style="font-size:13px">${escapeHtml(n.title)}</strong>
              <span class="tag">${escapeHtml(n.protocol.toUpperCase())}</span>
            </div>
            <div style="font-size:12px;color:var(--muted)">📍 ${escapeHtml(n.location)} | 🔌 پورت: <b>${escapeHtml(n.port)}</b></div>
            <div class="uri">${escapeHtml(n.rawFile)}</div>
            <div class="actions">
              <button class="btn btn-green" onclick="copyNode(${idx})">📋 کپی کانفیگ</button>
              <button class="btn btn-purple" onclick="qrNode(${idx})">📱 QR</button>
              <button class="btn btn-dark" onclick="dlNode(${idx})">⬇️ دانلود</button>
            </div>
          </div>`
                )
                .join("")
            : `<div class="box" style="grid-column:1/-1;text-align:center;color:var(--muted)">هنوز اشتراک فعالی ندارید. از تب «خرید اشتراک» سرویس خود را فعال کنید.</div>`
        }
      </div>
    </div>

    <div id="tab-locs" class="sec">
      <div class="grid">
        ${activeLocs
          .map(
            (l) => `
          <div class="node">
            <div class="node-top">
              <strong style="font-size:15px">${escapeHtml(l.flag)} ${escapeHtml(l.name)}</strong>
              <span class="tag" style="color:var(--green)">● آنلاین (${escapeHtml(l.ping || "45ms")})</span>
            </div>
            <div style="font-size:12px;color:var(--muted)">هاست: <b style="color:#fff">${escapeHtml(l.host)}</b> | پورت: <b>${escapeHtml(l.port)}</b></div>
            <div style="font-size:12px;color:var(--cyan)">پروتکل‌ها: ${(l.protocols || []).join(", ").toUpperCase()}</div>
          </div>`
          )
          .join("")}
      </div>
    </div>

    <div id="tab-store" class="sec">
      <div class="grid">
        <div class="box" style="margin-top:0">
          <h2>🛒 خرید سریع از موجودی کیف پول</h2>
          <p style="font-size:13px;color:var(--muted)">موجودی فعلی: <b style="color:var(--green)">${formatToman(user.walletToman)}</b></p>
          <select id="buyPlanSelect">
            ${activePlans
              .map(
                (p) =>
                  `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)} — ${p.gb}GB / ${p.days} روز (${formatToman(p.priceToman)})</option>`
              )
              .join("")}
          </select>
          <button class="btn btn-green" style="width:100%;margin-top:12px" onclick="webBuyPlan()">✅ خرید آنی و اضافه شدن به ساب</button>
        </div>

        <div class="box" style="margin-top:0">
          <h2>💳 ثبت درخواست شارژ کارت‌به‌کارت</h2>
          <p style="font-size:13px;color:var(--muted)">شماره کارت: <b style="color:var(--cyan);direction:ltr;display:inline-block">${escapeHtml(settings.cardNumber)}</b><br/>به نام: <b>${escapeHtml(settings.cardHolder)}</b></p>
          <input id="depAmount" type="number" placeholder="مبلغ واریزی به تومان (مثلاً 150000)" />
          <input id="depRef" placeholder="شماره پیگیری یا ۴ رقم آخر کارت واریزی" />
          <button class="btn btn-pink" style="width:100%;margin-top:12px" onclick="webSubmitDeposit()">📤 ثبت رسید برای تایید مدیریت</button>
        </div>
      </div>
    </div>

    <div id="toast" class="notice" style="display:none;text-align:center"></div>

    <div class="footer">
      توسعه‌دهنده و سازنده: <b>${BRAND.developer}</b> | گیت‌هاب: <a href="${BRAND.github}" target="_blank">github.com/badking-daniyal</a> | وب‌سایت: <a href="${BRAND.website}" target="_blank">badking.ir</a>
    </div>
  </div>

  <div id="qrModal" class="modal" onclick="this.classList.remove('open')">
    <div class="modal-card" onclick="event.stopPropagation()">
      <h3 id="qrTitle" style="margin-top:0;color:var(--green)">QR Code</h3>
      <img id="qrImg" style="width:240px;height:240px;border-radius:12px;background:#fff;padding:8px" />
      <p style="font-size:12px;color:var(--muted)">با برنامه کلاینت خود اسکن کنید</p>
      <button class="btn btn-purple" style="width:100%" onclick="document.getElementById('qrModal').classList.remove('open')">بستن</button>
    </div>
  </div>

  <script>
    const NODES = ${JSON.stringify(subData.expandedNodes)};
    const SUB_TOKEN = ${JSON.stringify(user.subToken)};

    function notify(msg) {
      const t = document.getElementById('toast');
      t.textContent = msg;
      t.style.display = 'block';
      setTimeout(() => { t.style.display = 'none'; }, 4000);
    }

    function copyText(txt) {
      navigator.clipboard.writeText(txt);
      notify('✅ با موفقیت در کلیپ‌بورد کپی شد!');
    }

    function copyNode(i) { copyText(NODES[i].rawFile); }

    function showQr(data, title) {
      document.getElementById('qrTitle').textContent = title || 'QR Code';
      document.getElementById('qrImg').src = 'https://api.qrserver.com/v1/create-qr-code/?size=260x260&data=' + encodeURIComponent(data);
      document.getElementById('qrModal').classList.add('open');
    }

    function qrNode(i) { showQr(NODES[i].uri, NODES[i].title); }

    function dlNode(i) {
      const blob = new Blob([NODES[i].rawFile], { type: 'text/plain;charset=utf-8' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = NODES[i].fileName || 'badking-config.txt';
      a.click();
    }

    function switchTab(id, el) {
      document.querySelectorAll('.sec').forEach(s => s.classList.remove('active'));
      document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
      document.getElementById('tab-' + id).classList.add('active');
      el.classList.add('active');
    }

    async function webBuyPlan() {
      const planId = document.getElementById('buyPlanSelect').value;
      const r = await fetch('/api/sub-portal/buy', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ subToken: SUB_TOKEN, planId, reqId: 'webbuy_' + Date.now() + '_' + Math.random().toString(36).slice(2,7) })
      });
      const d = await r.json();
      if (d.ok) {
        notify('✅ خرید انجام شد! صفحه در حال تازه‌سازی است...');
        setTimeout(() => location.reload(), 1200);
      } else {
        notify('❌ ' + (d.error || 'خطا در خرید'));
      }
    }

    async function webSubmitDeposit() {
      const amount = Number(document.getElementById('depAmount').value);
      const refCode = document.getElementById('depRef').value;
      const r = await fetch('/api/sub-portal/deposit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ subToken: SUB_TOKEN, amount, refCode, reqId: 'webdep_' + Date.now() + '_' + Math.random().toString(36).slice(2,7) })
      });
      const d = await r.json();
      notify(d.ok ? '✅ رسید شما ثبت شد و برای مدیریت ارسال گردید.' : '❌ ' + (d.error || 'خطا'));
    }
  </script>
</body>
</html>`;
}

// ============================================================================
// 11. Admin Login Page + Full Graphical God Admin Dashboard & Code Studio
// ============================================================================
function renderLoginHtml(errorMsg = "") {
  return `<!doctype html>
<html lang="fa" dir="rtl">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>ورود به پنل گاد BAD_KING</title>
  <style>
    body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; background:radial-gradient(circle at top,#1c1538,#0a0a0f 65%); font-family:Tahoma,sans-serif; color:#eef2f7; padding:16px; }
    .card { width:100%; max-width:410px; background:#11131e; border:1px solid #262c44; border-radius:20px; padding:28px; box-shadow:0 0 45px rgba(0,255,200,.12); }
    h1 { margin:0 0 6px; font-size:21px; color:#00ffc8; text-align:center; }
    p { margin:0 0 20px; font-size:12px; color:#94a3b8; text-align:center; }
    label { display:block; font-size:13px; color:#cbd5e1; margin:12px 0 6px; }
    input { width:100%; padding:11px 13px; border-radius:12px; border:1px solid #2c3450; background:#090a10; color:#fff; box-sizing:border-box; }
    button { margin-top:18px; width:100%; padding:12px; border:0; border-radius:12px; background:linear-gradient(90deg,#8338ec,#00ffc8); color:#051014; font-weight:bold; cursor:pointer; font-size:14px; }
    .err { background:rgba(255,0,110,.15); border:1px solid #ff006e; color:#ff7ab2; padding:10px; border-radius:10px; font-size:12px; margin-bottom:14px; text-align:center; }
    .links { margin-top:18px; text-align:center; font-size:12px; color:#94a3b8; }
    .links a { color:#00ffc8; text-decoration:none; }
  </style>
</head>
<body>
  <form class="card" method="POST" action="/login">
    <h1>👑 BAD_KING GOD PANEL</h1>
    <p>پنل مدیریت یکپارچه کلادفلر، لوکیشن‌ها، ساب و ربات فروش</p>
    ${errorMsg ? `<div class="err">${escapeHtml(errorMsg)}</div>` : ""}
    <label>نام کاربری مدیریت:</label>
    <input name="username" value="admin" required />
    <label>رمز عبور (پیش‌فرض اولیه: admin):</label>
    <input name="password" type="password" placeholder="رمز عبور پنل" required />
    <button type="submit">🔐 ورود به داشبورد فول‌گاد</button>
    <div class="links">
      ساخته شده توسط <b>${BRAND.developer}</b><br/>
      <a href="${BRAND.github}" target="_blank">GitHub</a> • <a href="${BRAND.website}" target="_blank">badking.ir</a>
    </div>
  </form>
</body>
</html>`;
}

function renderAdminGodDashboard({ settings, locations, plans, coupons, users, receipts, stats, snapshots, auditLogs, origin }) {
  return `<!doctype html>
<html lang="fa" dir="rtl">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>👑 BAD_KING God Dashboard & Code Studio</title>
  <style>
    :root {
      --bg:#0a0a0f; --sidebar:#0e1019; --card:#121522; --card2:#171b2c; --border:#232940;
      --green:#00ffc8; --pink:#ff006e; --purple:#8338ec; --cyan:#00d4ff; --text:#eef2f7; --muted:#94a3b8;
    }
    * { box-sizing:border-box; }
    body { margin:0; font-family:Tahoma,sans-serif; background:var(--bg); color:var(--text); display:flex; min-height:100vh; }
    .side { width:260px; background:var(--sidebar); border-left:1px solid var(--border); padding:18px 14px; display:flex; flex-direction:column; gap:6px; position:sticky; top:0; height:100vh; overflow-y:auto; }
    .logo { padding:12px; border-radius:14px; background:linear-gradient(135deg,rgba(131,56,236,.25),rgba(0,255,200,.12)); border:1px solid var(--border); margin-bottom:10px; }
    .logo b { color:var(--green); font-size:16px; display:block; }
    .logo span { font-size:11px; color:var(--muted); }
    .nav { background:transparent; border:1px solid transparent; color:var(--muted); text-align:right; padding:11px 13px; border-radius:12px; cursor:pointer; font-family:inherit; font-size:13px; font-weight:bold; transition:.15s; }
    .nav:hover { background:#161a2b; color:#fff; }
    .nav.active { background:linear-gradient(90deg,rgba(131,56,236,.35),rgba(0,255,200,.12)); border-color:var(--green); color:var(--green); }
    .main { flex:1; padding:22px; max-width:1320px; overflow-x:hidden; }
    .topbar { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; background:var(--card); border:1px solid var(--border); border-radius:16px; padding:14px 20px; margin-bottom:20px; }
    .badge { padding:6px 12px; border-radius:999px; font-size:12px; background:#182034; color:var(--green); border:1px solid #283858; text-decoration:none; }
    .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:14px; margin-bottom:20px; }
    .kpi { background:var(--card); border:1px solid var(--border); border-radius:16px; padding:18px; }
    .kpi span { font-size:12px; color:var(--muted); }
    .kpi b { display:block; font-size:22px; margin-top:8px; color:var(--green); }
    .page { display:none; }
    .page.active { display:block; }
    .grid2 { display:grid; grid-template-columns:repeat(auto-fit,minmax(340px,1fr)); gap:16px; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:16px; padding:20px; margin-bottom:16px; }
    .card h2 { margin:0 0 14px; font-size:16px; color:var(--green); border-bottom:1px solid var(--border); padding-bottom:10px; display:flex; justify-content:space-between; align-items:center; }
    label { display:block; font-size:12px; color:var(--muted); margin:10px 0 5px; }
    input, select, textarea { width:100%; padding:10px 12px; border-radius:10px; border:1px solid #2b324c; background:#090a10; color:#fff; font-family:inherit; font-size:13px; }
    .btn { padding:10px 16px; border:0; border-radius:10px; font-weight:bold; cursor:pointer; font-family:inherit; font-size:13px; margin-top:12px; }
    .btn-green { background:var(--green); color:#041210; }
    .btn-purple { background:var(--purple); color:#fff; }
    .btn-pink { background:var(--pink); color:#fff; }
    .btn-dark { background:#1b2034; color:#fff; border:1px solid #2d3756; }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th, td { padding:10px; border-bottom:1px solid var(--border); text-align:right; }
    th { color:var(--cyan); font-size:12px; }
    .studio-wrap { display:grid; grid-template-columns:1.2fr 1fr; gap:16px; }
    .editor-box { background:#07080d; border:1px solid #2a324d; border-radius:14px; overflow:hidden; }
    .editor-bar { background:#121626; padding:10px 14px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; border-bottom:1px solid #232a42; }
    .code-area { display:flex; direction:ltr; font-family:'Courier New',monospace; }
    .lines { padding:14px 10px; background:#0b0d16; color:#526080; text-align:right; user-select:none; font-size:13px; line-height:1.6; border-right:1px solid #1c2236; }
    .code-input { flex:1; border:0; background:transparent; color:#00ffc8; padding:14px; font-family:'Courier New',monospace; font-size:13px; line-height:1.6; min-height:280px; resize:vertical; outline:none; direction:ltr; }
    .chip { display:inline-block; background:#192036; color:var(--cyan); border:1px solid #28365c; padding:4px 9px; border-radius:8px; font-size:11px; font-family:monospace; cursor:pointer; margin:3px; }
    .chip:hover { border-color:var(--green); color:var(--green); }
    .status-toast { position:fixed; bottom:18px; left:18px; background:#121728; border:1px solid var(--green); color:var(--green); padding:12px 18px; border-radius:12px; z-index:999; display:none; box-shadow:0 10px 30px rgba(0,0,0,.5); }
    @media(max-width:860px){ body{flex-direction:column;} .side{width:100%;height:auto;position:static;flex-direction:row;flex-wrap:wrap;} .studio-wrap{grid-template-columns:1fr;} }
  </style>
</head>
<body>
  <aside class="side">
    <div class="logo">
      <b>👑 BAD_KING GOD PANEL v3</b>
      <span>نسخه پایدار کلادفلر + پاسارگاد + ربات</span>
    </div>
    <button class="nav active" onclick="goPage('overview',this)">📊 داشبورد و آمار کلی</button>
    <button class="nav" onclick="goPage('studio',this)">💻 صفحه برنامه‌نویسی گاد (Studio)</button>
    <button class="nav" onclick="goPage('locations',this)">🌍 مدیریت لوکیشن‌ها و نودها</button>
    <button class="nav" onclick="goPage('ports',this)">🔌 تنظیمات پورت، هاست و پروتکل</button>
    <button class="nav" onclick="goPage('users',this)">👥 مدیریت کاربران و ساب‌ها</button>
    <button class="nav" onclick="goPage('plans',this)">📦 بسته‌ها، تخفیف و رسیدها</button>
    <button class="nav" onclick="goPage('bot',this)">🤖 ربات بله/تلگرام و کلادفلر</button>
    <button class="nav" onclick="goPage('backup',this)">💾 بکاپ خودکار، بازیابی و لاگ</button>
    <a class="nav" href="/logout" style="color:var(--pink);text-decoration:none;margin-top:auto">🚪 خروج امن از پنل</a>
  </aside>

  <main class="main">
    <div class="topbar">
      <div>
        <strong style="color:var(--green)">پنل مدیریت فول‌گاد BAD_KING (v3.0)</strong>
        <span style="font-size:12px;color:var(--muted);margin-right:10px">توسعه‌دهنده: ${BRAND.developer}</span>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <a class="badge" href="${BRAND.github}" target="_blank">💻 GitHub: badking-daniyal</a>
        <a class="badge" href="${BRAND.website}" target="_blank">🌐 badking.ir</a>
      </div>
    </div>

    <!-- PAGE 1: OVERVIEW -->
    <section id="page-overview" class="page active">
      <div class="kpis">
        <div class="kpi"><span>👥 کل کاربران ثبت‌شده</span><b>${users.length} نفر</b></div>
        <div class="kpi"><span>🌍 لوکیشن‌های فعال</span><b>${locations.filter((l) => l.active).length} لوکیشن</b></div>
        <div class="kpi"><span>🛒 کل سفارش‌های موفق</span><b>${stats.totalOrders || 0}</b></div>
        <div class="kpi"><span>💰 مجموع فروش کل</span><b>${formatToman(stats.totalSalesToman || 0)}</b></div>
      </div>

      <div class="grid2">
        <div class="card">
          <h2>⚡ صدور سریع اشتراک و لینک ساب گاد (Pasargad Quick Create)</h2>
          <label>آیدی عددی کاربر (بله یا تلگرام):</label>
          <input id="qUserId" placeholder="مثلاً: 123456789" />
          <label>نام نمایشی سرویس (با پیشوند خودکار badking-):</label>
          <input id="qName" placeholder="مثلاً: vip-user" />
          <div class="grid2" style="gap:10px">
            <div>
              <label>پروتکل:</label>
              <select id="qProto">
                <option value="v2ray">V2Ray (VLESS/VMess)</option>
                <option value="wireguard">WireGuard (.conf)</option>
                <option value="openvpn">OpenVPN (.ovpn)</option>
              </select>
            </div>
            <div>
              <label>لوکیشن:</label>
              <select id="qLoc">
                <option value="all">🌍 همه لوکیشن‌ها (Multi-Location)</option>
                ${locations.map((l) => `<option value="${escapeHtml(l.id)}">${escapeHtml(l.flag)} ${escapeHtml(l.name)}</option>`).join("")}
              </select>
            </div>
          </div>
          <div class="grid2" style="gap:10px">
            <div><label>حجم (GB):</label><input id="qGb" type="number" value="50" /></div>
            <div><label>مدت اعتبار (روز):</label><input id="qDays" type="number" value="30" /></div>
          </div>
          <button class="btn btn-green" style="width:100%" onclick="adminIssueService()">🚀 ساخت اشتراک + ارسال به کاربر در ربات</button>
        </div>

        <div class="card">
          <h2>🧾 رسیدهای در انتظار تایید (${receipts.filter((r) => r.status === "pending").length})</h2>
          <div style="overflow-x:auto">
            <table>
              <thead><tr><th>کد رسید</th><th>کاربر</th><th>مبلغ</th><th>عملیات</th></tr></thead>
              <tbody>
                ${
                  receipts.filter((r) => r.status === "pending").length
                    ? receipts
                        .filter((r) => r.status === "pending")
                        .map(
                          (r) => `
                  <tr>
                    <td><code>${escapeHtml(r.id)}</code></td>
                    <td>${escapeHtml(r.userName || r.userId)}</td>
                    <td>${formatToman(r.amountToman)}</td>
                    <td>
                      <button class="btn btn-green" style="margin:0;padding:5px 9px" onclick="reviewReceipt('${escapeHtml(r.id)}',true)">تایید</button>
                      <button class="btn btn-pink" style="margin:0;padding:5px 9px" onclick="reviewReceipt('${escapeHtml(r.id)}',false)">رد</button>
                    </td>
                  </tr>`
                        )
                        .join("")
                    : `<tr><td colspan="4" style="color:var(--muted);text-align:center">رسید در انتظاری وجود ندارد.</td></tr>`
                }
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>

    <!-- PAGE 2: GOD CODE STUDIO -->
    <section id="page-studio" class="page">
      <div class="card">
        <h2>
          <span>💻 صفحه برنامه‌نویسی گاد (BAD_KING Code & Template Studio)</span>
          <div>
            <button class="btn btn-dark" style="margin:0" onclick="selectTpl('v2ray')">V2Ray</button>
            <button class="btn btn-dark" style="margin:0" onclick="selectTpl('wireguard')">WireGuard</button>
            <button class="btn btn-dark" style="margin:0" onclick="selectTpl('openvpn')">OpenVPN</button>
          </div>
        </h2>
        <p style="font-size:12px;color:var(--muted);margin-top:0">قالب خروجی کانفیگ‌ها را مستقیماً کدنویسی کنید و روی متغیرهای زیر کلیک کنید تا در کد درج شوند:</p>
        <div style="margin-bottom:12px">
          ${["{UUID}", "{HOST}", "{PORT}", "{WG_PORT}", "{OVPN_PORT}", "{SECURITY}", "{SNI}", "{FP}", "{TRANSPORT}", "{PATH}", "{NAME}", "{WG_PRIV}", "{WG_PUB}", "{OCTET}", "{LOCATION}"]
            .map((v) => `<span class="chip" onclick="insertVar('${v}')">${v}</span>`)
            .join("")}
        </div>

        <div class="studio-wrap">
          <div class="editor-box">
            <div class="editor-bar">
              <span id="studioLabel" style="color:var(--green);font-size:12px;font-weight:bold">ویرایشگر قالب: V2Ray</span>
              <div>
                <button class="btn btn-purple" style="margin:0;padding:6px 12px" onclick="saveStudioTemplates()">💾 ذخیره قالب‌ها</button>
                <button class="btn btn-green" style="margin:0;padding:6px 12px" onclick="runLiveTest()">▶️ اجرای تست زنده</button>
              </div>
            </div>
            <div class="code-area">
              <div id="lineNums" class="lines">1</div>
              <textarea id="codeEditor" class="code-input" oninput="updateLineNums()"></textarea>
            </div>
          </div>

          <div class="editor-box">
            <div class="editor-bar">
              <span style="color:var(--cyan);font-size:12px;font-weight:bold">⚡ پیش‌نمایش و خروجی زنده (Live Output)</span>
              <select id="testLocSelect" style="width:auto;padding:4px 8px;margin:0">
                ${locations.map((l) => `<option value="${escapeHtml(l.id)}">${escapeHtml(l.flag)} ${escapeHtml(l.name)}</option>`).join("")}
              </select>
            </div>
            <div style="padding:14px">
              <div style="display:flex;gap:8px;margin-bottom:10px">
                <input id="testName" value="vip-test" placeholder="نام تست" style="margin:0" />
                <input id="testPort" type="number" placeholder="پورت سفارشی (اختیاری)" style="margin:0" />
              </div>
              <textarea id="liveOutput" readonly style="min-height:220px;font-family:monospace;direction:ltr;color:#00ffc8;background:#090b12"></textarea>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- PAGE 3: MULTI-LOCATIONS -->
    <section id="page-locations" class="page">
      <div class="grid2">
        <div class="card">
          <h2>➕ افزودن لوکیشن / سرور جدید</h2>
          <div class="grid2" style="gap:10px">
            <div><label>پرچم (Emoji):</label><input id="locFlag" value="🇩🇪" /></div>
            <div><label>نام لوکیشن:</label><input id="locName" placeholder="مثلاً: آلمان - نود ۲" /></div>
          </div>
          <label>آدرس دامنه یا IP سرور:</label>
          <input id="locHost" placeholder="de2.badking.ir" />
          <div class="grid2" style="gap:10px">
            <div><label>پورت V2Ray:</label><input id="locPort" type="number" value="443" /></div>
            <div><label>پینگ نمایشی:</label><input id="locPing" value="40ms" /></div>
          </div>
          <button class="btn btn-green" style="width:100%" onclick="addLocation()">➕ ثبت لوکیشن در شبکه</button>
        </div>

        <div class="card">
          <h2>🌍 لیست لوکیشن‌های ثبت‌شده (${locations.length})</h2>
          <div style="overflow-x:auto">
            <table>
              <thead><tr><th>لوکیشن</th><th>هاست و پورت</th><th>وضعیت</th><th>عملیات</th></tr></thead>
              <tbody>
                ${locations
                  .map(
                    (l) => `
                  <tr>
                    <td>${escapeHtml(l.flag)} <b>${escapeHtml(l.name)}</b></td>
                    <td style="direction:ltr">${escapeHtml(l.host)}:${escapeHtml(l.port)}</td>
                    <td>${l.active ? '<span style="color:var(--green)">● فعال</span>' : '<span style="color:var(--pink)">● غیرفعال</span>'}</td>
                    <td>
                      <button class="btn btn-dark" style="margin:0;padding:5px 9px" onclick="toggleLocation('${escapeHtml(l.id)}')">تغییر وضعیت</button>
                      <button class="btn btn-pink" style="margin:0;padding:5px 9px" onclick="deleteLocation('${escapeHtml(l.id)}')">حذف</button>
                    </td>
                  </tr>`
                  )
                  .join("")}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>

    <!-- PAGE 4: PORTS & HOST SETTINGS -->
    <section id="page-ports" class="page">
      <div class="card">
        <h2>🔌 تنظیمات پورت‌ها، هاست، پروتکل و امنیت شبکه (Pasargad Core Settings)</h2>
        <div class="grid2">
          <div>
            <label>دامنه / هاست پیش‌فرض:</label>
            <input id="setHost" value="${escapeHtml(settings.defaultHost)}" />
            <label>پورت پیش‌فرض V2Ray:</label>
            <input id="setPort" type="number" value="${escapeHtml(settings.defaultPort)}" />
            <label>پورت پیش‌فرض WireGuard:</label>
            <input id="setWgPort" type="number" value="${escapeHtml(settings.defaultWgPort)}" />
            <label>پورت پیش‌فرض OpenVPN:</label>
            <input id="setOvpnPort" type="number" value="${escapeHtml(settings.defaultOvpnPort)}" />
          </div>
          <div>
            <label>نوع انتقال (Transport):</label>
            <select id="setTransport">
              <option value="ws" ${settings.defaultTransport === "ws" ? "selected" : ""}>WebSocket (ws)</option>
              <option value="grpc" ${settings.defaultTransport === "grpc" ? "selected" : ""}>gRPC</option>
              <option value="tcp" ${settings.defaultTransport === "tcp" ? "selected" : ""}>TCP</option>
              <option value="xhttp" ${settings.defaultTransport === "xhttp" ? "selected" : ""}>XHTTP</option>
            </select>
            <label>امنیت (Security):</label>
            <select id="setSecurity">
              <option value="tls" ${settings.defaultSecurity === "tls" ? "selected" : ""}>TLS</option>
              <option value="reality" ${settings.defaultSecurity === "reality" ? "selected" : ""}>Reality</option>
              <option value="none" ${settings.defaultSecurity === "none" ? "selected" : ""}>None</option>
            </select>
            <label>SNI پیش‌فرض:</label>
            <input id="setSni" value="${escapeHtml(settings.defaultSni)}" />
            <label>مسیر (Path):</label>
            <input id="setPath" value="${escapeHtml(settings.defaultPath)}" />
          </div>
        </div>
        <button class="btn btn-green" onclick="saveNetworkSettings()">💾 ذخیره پورت‌ها و تنظیمات شبکه (با بکاپ خودکار)</button>
      </div>
    </section>

    <!-- PAGE 5: USERS & SUBS -->
    <section id="page-users" class="page">
      <div class="card">
        <h2>👥 مدیریت کاربران، کیف پول و لینک‌های ساب (${users.length} کاربر)</h2>
        <div style="overflow-x:auto">
          <table>
            <thead><tr><th>آیدی</th><th>نام</th><th>کیف پول</th><th>لینک ساب وب</th><th>عملیات مدیریتی</th></tr></thead>
            <tbody>
              ${users
                .map(
                  (u) => `
                <tr>
                  <td><code>${escapeHtml(u.id)}</code></td>
                  <td>${escapeHtml(u.firstName)}</td>
                  <td style="color:var(--green)">${formatToman(u.walletToman)}</td>
                  <td><a href="${origin}/sub/${escapeHtml(u.subToken)}/web" target="_blank" style="color:var(--cyan)">باز کردن ساب وب</a></td>
                  <td>
                    <button class="btn btn-dark" style="margin:0;padding:5px 8px" onclick="promptWallet('${escapeHtml(u.id)}')">💰 تغییر موجودی</button>
                    <button class="btn btn-purple" style="margin:0;padding:5px 8px" onclick="resetUserSub('${escapeHtml(u.id)}')">🔄 تغییر توکن ساب</button>
                    <button class="btn btn-pink" style="margin:0;padding:5px 8px" onclick="toggleBanUser('${escapeHtml(u.id)}')">${u.banned ? "رفع مسدودی" : "مسدود"}</button>
                  </td>
                </tr>`
                )
                .join("")}
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- PAGE 6: PLANS, COUPONS & FINANCE -->
    <section id="page-plans" class="page">
      <div class="grid2">
        <div class="card">
          <h2>📦 افزودن بسته فروش جدید</h2>
          <label>نام بسته:</label>
          <input id="pName" placeholder="مثلاً: بسته گیمینگ ۵۰ گیگ" />
          <div class="grid2" style="gap:10px">
            <div>
              <label>پروتکل:</label>
              <select id="pProto">
                <option value="v2ray">V2Ray</option>
                <option value="wireguard">WireGuard</option>
                <option value="openvpn">OpenVPN</option>
              </select>
            </div>
            <div><label>حجم (GB):</label><input id="pGb" type="number" value="50" /></div>
          </div>
          <div class="grid2" style="gap:10px">
            <div><label>مدت (روز):</label><input id="pDays" type="number" value="30" /></div>
            <div><label>قیمت (تومان):</label><input id="pPrice" type="number" value="120000" /></div>
          </div>
          <button class="btn btn-green" style="width:100%" onclick="addPlan()">➕ افزودن بسته</button>

          <hr style="border-color:var(--border);margin:18px 0" />
          <h2>🎟 ساخت کد تخفیف</h2>
          <div class="grid2" style="gap:10px">
            <div><label>کد تخفیف:</label><input id="cCode" placeholder="BADKING30" /></div>
            <div><label>درصد تخفیف:</label><input id="cPct" type="number" value="20" /></div>
          </div>
          <label>تعداد مجاز استفاده:</label>
          <input id="cUses" type="number" value="50" />
          <button class="btn btn-purple" style="width:100%" onclick="addCoupon()">🎟 ایجاد کد تخفیف</button>
        </div>

        <div class="card">
          <h2>📋 بسته‌های فعال (${plans.length}) و کدهای تخفیف (${coupons.length})</h2>
          <table>
            <thead><tr><th>بسته</th><th>پروتکل</th><th>حجم/روز</th><th>قیمت</th><th>حذف</th></tr></thead>
            <tbody>
              ${plans
                .map(
                  (p) => `
                <tr>
                  <td>${escapeHtml(p.name)}</td>
                  <td>${escapeHtml(p.protocol.toUpperCase())}</td>
                  <td>${p.gb}GB / ${p.days}d</td>
                  <td>${formatToman(p.priceToman)}</td>
                  <td><button class="btn btn-pink" style="margin:0;padding:4px 8px" onclick="deletePlan('${escapeHtml(p.id)}')">حذف</button></td>
                </tr>`
                )
                .join("")}
            </tbody>
          </table>
          <h3 style="font-size:14px;color:var(--cyan);margin-top:18px">کدهای تخفیف فعال:</h3>
          <div>
            ${coupons.length ? coupons.map((c) => `<span class="chip">${escapeHtml(c.code)} (${c.percent}٪ | باقی‌مانده: ${c.usesLeft})</span>`).join("") : "<span style='font-size:12px;color:var(--muted)'>کد تخفیفی ثبت نشده است.</span>"}
          </div>
        </div>
      </div>
    </section>

    <!-- PAGE 7: BOT & CLOUDFLARE -->
    <section id="page-bot" class="page">
      <div class="grid2">
        <div class="card">
          <h2>🤖 تنظیمات ربات فروش (بله / تلگرام) و کارت بانکی</h2>
          <label>پلتفرم ربات:</label>
          <select id="botPlatform">
            <option value="bale" ${settings.botPlatform === "bale" ? "selected" : ""}>بله (Bale)</option>
            <option value="telegram" ${settings.botPlatform === "telegram" ? "selected" : ""}>تلگرام (Telegram)</option>
          </select>
          <label>توکن ربات (${settings.botToken ? "✅ تنظیم شده" : "❌ تنظیم نشده"}):</label>
          <input id="botToken" type="password" placeholder="برای تغییر، توکن جدید را وارد کنید" />
          <label>آیدی عددی مالک (Owner Numeric ID):</label>
          <input id="ownerId" value="${escapeHtml(settings.ownerId)}" />
          <label>شماره کارت واریز:</label>
          <input id="cardNumber" value="${escapeHtml(settings.cardNumber)}" />
          <label>نام صاحب کارت:</label>
          <input id="cardHolder" value="${escapeHtml(settings.cardHolder)}" />
          <label>اطلاعیه داخل ساب مشتریان:</label>
          <input id="subNotice" value="${escapeHtml(settings.subNotice)}" />
          <button class="btn btn-green" style="width:100%" onclick="saveBotAndFinance()">💾 ذخیره و ست کردن خودکار Webhook</button>
        </div>

        <div class="card">
          <h2>🔐 اتصال کلادفلر و تغییر رمز ورود پنل</h2>
          <label>Cloudflare API Token (${settings.cfToken ? "✅ متصل" : "❌ ثبت نشده"}):</label>
          <input id="cfToken" type="password" placeholder="توکن کلادفلر را وارد کنید" />
          <button class="btn btn-dark" onclick="verifyCf()">🔍 تست اعتبار توکن کلادفلر</button>
          <hr style="border-color:var(--border);margin:18px 0" />
          <label>نام کاربری ورود به وب‌پنل:</label>
          <input id="adminUser" value="${escapeHtml(settings.adminUser)}" />
          <label>رمز عبور جدید وب‌پنل:</label>
          <input id="adminPass" type="password" placeholder="رمز عبور جدید را وارد کنید" />
          <button class="btn btn-purple" style="width:100%" onclick="saveSecurity()">🔐 ذخیره تنظیمات امنیتی</button>
        </div>
      </div>
    </section>

    <!-- PAGE 8: BACKUP, AUTO SNAPSHOTS & AUDIT LOG -->
    <section id="page-backup" class="page">
      <div class="grid2">
        <div class="card">
          <h2>💾 بکاپ دستی، اسنپ‌شات خودکار و بازیابی</h2>
          <button class="btn btn-green" onclick="createManualSnapshot()">📸 ایجاد اسنپ‌شات فوری در KV</button>
          <button class="btn btn-purple" onclick="downloadBackup()">⬇️ دانلود فایل بکاپ کامل (JSON)</button>
          <label style="margin-top:14px">بازیابی از متن JSON:</label>
          <textarea id="restoreJson" style="min-height:110px;font-family:monospace;direction:ltr" placeholder='{"settings":...}'></textarea>
          <button class="btn btn-pink" onclick="restoreBackup()">♻️ بازیابی اطلاعات</button>

          <h3 style="font-size:14px;color:var(--cyan);margin-top:18px">اسنپ‌شات‌های ذخیره‌شده (${snapshots.length}):</h3>
          <table>
            <thead><tr><th>شناسه و دلیل</th><th>زمان</th><th>بازیابی</th></tr></thead>
            <tbody>
              ${
                snapshots.length
                  ? snapshots
                      .map(
                        (s) => `
                <tr>
                  <td><code>${escapeHtml(s.id)}</code> <span style="color:var(--muted)">(${escapeHtml(s.reason)})</span></td>
                  <td style="font-size:11px">${escapeHtml(s.createdAt)}</td>
                  <td><button class="btn btn-dark" style="margin:0;padding:4px 8px" onclick="restoreSnapshotId('${escapeHtml(s.id)}')">بازگردانی</button></td>
                </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="3" style="color:var(--muted)">اسنپ‌شاتی ثبت نشده است.</td></tr>`
              }
            </tbody>
          </table>
        </div>

        <div class="card">
          <h2>🛡️ گزارش عملیات و لاگ امنیتی (Audit Log)</h2>
          <div style="max-height:420px;overflow-y:auto">
            <table>
              <thead><tr><th>عامل</th><th>عملیات</th><th>جزئیات</th></tr></thead>
              <tbody>
                ${
                  auditLogs.length
                    ? auditLogs
                        .map(
                          (a) => `
                  <tr>
                    <td><code>${escapeHtml(a.actor)}</code></td>
                    <td style="color:var(--green)">${escapeHtml(a.action)}</td>
                    <td style="font-size:12px">${escapeHtml(a.details)}</td>
                  </tr>`
                        )
                        .join("")
                    : `<tr><td colspan="3" style="color:var(--muted)">لاگی ثبت نشده است.</td></tr>`
                }
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  </main>

  <div id="toast" class="status-toast"></div>

  <script>
    const TEMPLATES = {
      v2ray: ${JSON.stringify(settings.v2rayTemplate)},
      wireguard: ${JSON.stringify(settings.wireguardTemplate)},
      openvpn: ${JSON.stringify(settings.openvpnTemplate)},
    };
    let currentTpl = 'v2ray';

    function toast(msg) {
      const el = document.getElementById('toast');
      el.textContent = msg;
      el.style.display = 'block';
      setTimeout(() => { el.style.display = 'none'; }, 4000);
    }

    function goPage(name, btn) {
      document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
      document.querySelectorAll('.nav').forEach(n => n.classList.remove('active'));
      document.getElementById('page-' + name).classList.add('active');
      btn.classList.add('active');
    }

    function updateLineNums() {
      const ed = document.getElementById('codeEditor');
      const count = (ed.value.match(/\\n/g) || []).length + 1;
      document.getElementById('lineNums').innerHTML = Array.from({length: count}, (_, i) => i + 1).join('<br>');
    }

    function selectTpl(type) {
      TEMPLATES[currentTpl] = document.getElementById('codeEditor').value;
      currentTpl = type;
      document.getElementById('studioLabel').textContent = 'ویرایشگر قالب: ' + type.toUpperCase();
      document.getElementById('codeEditor').value = TEMPLATES[type];
      updateLineNums();
    }

    function insertVar(token) {
      const ed = document.getElementById('codeEditor');
      const s = ed.selectionStart, e = ed.selectionEnd;
      ed.value = ed.value.slice(0, s) + token + ed.value.slice(e);
      ed.focus();
      ed.selectionStart = ed.selectionEnd = s + token.length;
      updateLineNums();
    }

    async function saveStudioTemplates() {
      TEMPLATES[currentTpl] = document.getElementById('codeEditor').value;
      const r = await api('/api/admin/save-templates', TEMPLATES);
      toast(r.ok ? '✅ قالب‌های کدنویسی ذخیره شدند!' : '❌ ' + r.error);
    }

    async function runLiveTest() {
      TEMPLATES[currentTpl] = document.getElementById('codeEditor').value;
      const r = await api('/api/admin/test-template', {
        protocol: currentTpl,
        template: TEMPLATES[currentTpl],
        locationId: document.getElementById('testLocSelect').value,
        customName: document.getElementById('testName').value,
        customPort: document.getElementById('testPort').value,
      });
      document.getElementById('liveOutput').value = r.configText || r.error || '';
    }

    async function api(url, body = {}) {
      const r = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      return await r.json();
    }

    async function adminIssueService() {
      const r = await api('/api/admin/issue-service', {
        userId: document.getElementById('qUserId').value,
        customName: document.getElementById('qName').value,
        protocol: document.getElementById('qProto').value,
        locationId: document.getElementById('qLoc').value,
        gb: document.getElementById('qGb').value,
        days: document.getElementById('qDays').value,
      });
      toast(r.ok ? '✅ سرویس ساخته شد: ' + r.configName : '❌ ' + r.error);
    }

    async function reviewReceipt(id, approve) {
      const r = await api('/api/admin/review-receipt', { id, approve });
      if (r.ok) { toast('✅ وضعیت رسید ثبت شد.'); setTimeout(() => location.reload(), 800); }
    }

    async function addLocation() {
      const r = await api('/api/admin/locations', {
        action: 'add',
        flag: document.getElementById('locFlag').value,
        name: document.getElementById('locName').value,
        host: document.getElementById('locHost').value,
        port: document.getElementById('locPort').value,
        ping: document.getElementById('locPing').value,
      });
      if (r.ok) { toast('✅ لوکیشن اضافه شد.'); setTimeout(() => location.reload(), 700); }
    }

    async function toggleLocation(id) {
      const r = await api('/api/admin/locations', { action: 'toggle', id });
      if (r.ok) location.reload();
    }

    async function deleteLocation(id) {
      const r = await api('/api/admin/locations', { action: 'delete', id });
      if (r.ok) location.reload();
    }

    async function saveNetworkSettings() {
      const r = await api('/api/admin/save-settings', {
        defaultHost: document.getElementById('setHost').value,
        defaultPort: Number(document.getElementById('setPort').value),
        defaultWgPort: Number(document.getElementById('setWgPort').value),
        defaultOvpnPort: Number(document.getElementById('setOvpnPort').value),
        defaultTransport: document.getElementById('setTransport').value,
        defaultSecurity: document.getElementById('setSecurity').value,
        defaultSni: document.getElementById('setSni').value,
        defaultPath: document.getElementById('setPath').value,
      });
      toast(r.ok ? '✅ پورت‌ها و تنظیمات شبکه ذخیره شدند (بکاپ خودکار ثبت شد).' : '❌ خطا');
    }

    async function promptWallet(userId) {
      const amt = prompt('مبلغ تغییر کیف پول به تومان (عدد مثبت برای افزایش، منفی برای کسر):', '50000');
      if (amt === null) return;
      const r = await api('/api/admin/user-action', { action: 'wallet', userId, delta: Number(amt) });
      if (r.ok) location.reload();
      else toast('❌ ' + (r.error || 'خطا'));
    }

    async function resetUserSub(userId) {
      const r = await api('/api/admin/user-action', { action: 'reset_sub', userId });
      if (r.ok) { toast('✅ توکن ساب کاربر بازنشانی شد.'); setTimeout(() => location.reload(), 700); }
    }

    async function toggleBanUser(userId) {
      const r = await api('/api/admin/user-action', { action: 'toggle_ban', userId });
      if (r.ok) location.reload();
    }

    async function addPlan() {
      const r = await api('/api/admin/plans', {
        action: 'add',
        name: document.getElementById('pName').value,
        protocol: document.getElementById('pProto').value,
        gb: Number(document.getElementById('pGb').value),
        days: Number(document.getElementById('pDays').value),
        priceToman: Number(document.getElementById('pPrice').value),
      });
      if (r.ok) location.reload();
    }

    async function deletePlan(id) {
      const r = await api('/api/admin/plans', { action: 'delete', id });
      if (r.ok) location.reload();
    }

    async function addCoupon() {
      const r = await api('/api/admin/coupons', {
        code: document.getElementById('cCode').value,
        percent: Number(document.getElementById('cPct').value),
        usesLeft: Number(document.getElementById('cUses').value),
      });
      if (r.ok) location.reload();
    }

    async function saveBotAndFinance() {
      const r = await api('/api/admin/save-settings', {
        botPlatform: document.getElementById('botPlatform').value,
        botToken: document.getElementById('botToken').value,
        ownerId: document.getElementById('ownerId').value,
        cardNumber: document.getElementById('cardNumber').value,
        cardHolder: document.getElementById('cardHolder').value,
        subNotice: document.getElementById('subNotice').value,
        hookBot: true,
      });
      toast(r.ok ? '✅ تنظیمات ذخیره شد و Webhook بررسی گردید.' : '❌ خطا');
    }

    async function verifyCf() {
      const r = await api('/api/admin/verify-cf', { token: document.getElementById('cfToken').value });
      toast(r.valid ? '✅ توکن کلادفلر معتبر است!' : '❌ ' + r.error);
    }

    async function saveSecurity() {
      const r = await api('/api/admin/save-settings', {
        cfToken: document.getElementById('cfToken').value,
        adminUser: document.getElementById('adminUser').value,
        adminPass: document.getElementById('adminPass').value,
      });
      toast(r.ok ? '✅ تنظیمات امنیتی ذخیره شد.' : '❌ خطا');
    }

    async function createManualSnapshot() {
      const r = await api('/api/admin/snapshot', { reason: 'manual_button' });
      if (r.ok) { toast('✅ اسنپ‌شات جدید ثبت شد.'); setTimeout(() => location.reload(), 700); }
    }

    async function restoreSnapshotId(snapId) {
      const r = await api('/api/admin/restore-snapshot', { snapId });
      if (r.ok) { toast('✅ اسنپ‌شات بازیابی شد.'); setTimeout(() => location.reload(), 800); }
    }

    async function downloadBackup() {
      const r = await fetch('/api/admin/backup');
      const data = await r.text();
      const blob = new Blob([data], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'badking-panel-v3-backup.json';
      a.click();
    }

    async function restoreBackup() {
      const raw = document.getElementById('restoreJson').value;
      const r = await api('/api/admin/restore', { raw });
      toast(r.ok ? '✅ بازیابی با موفقیت انجام شد!' : '❌ ' + r.error);
      if (r.ok) setTimeout(() => location.reload(), 900);
    }

    document.getElementById('codeEditor').value = TEMPLATES.v2ray;
    updateLineNums();
  </script>
</body>
</html>`;
}

// ============================================================================
// 12. Main Worker Router (Fetch Handler)
// ============================================================================
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const origin = url.origin;
    const settings = { ...defaultSettings(), ...(await kvGetJson(env, "settings", {})) };

    // ------------------------------------------------------------------------
    // A) God Subscription Endpoints: /sub/<token> and /sub/<token>/web
    // ------------------------------------------------------------------------
    if (url.pathname.startsWith("/sub/")) {
      const rest = url.pathname.slice(5);
      const isWebPortal = rest.endsWith("/web");
      const subToken = (isWebPortal ? rest.slice(0, -4) : rest).replace(/^\/+|\/+$/g, "");
      const user = await getUserBySubToken(env, subToken);
      if (!user || user.banned) {
        return new Response("Subscription not found or disabled | badking.ir", { status: 404 });
      }

      const orders = (await kvGetJson(env, `orders:${user.id}`, [])) || [];
      const locations = (await kvGetJson(env, "locations", null)) || defaultLocations();
      const plans = (await kvGetJson(env, "plans", null)) || defaultPlans();
      const subData = buildGodSubscription({ user, orders, settings, locations, origin });

      if (isWebPortal) {
        return new Response(
          renderWebSubHtml({ user, subData, settings, locations, plans, origin }),
          { headers: { "Content-Type": "text/html; charset=utf-8" } }
        );
      }

      const rawMode = url.searchParams.get("raw") === "1";
      return new Response(rawMode ? subData.rawPayload : subData.encodedBody, {
        status: 200,
        headers: subData.headers,
      });
    }

    // ------------------------------------------------------------------------
    // B) Public Sub-Portal User Actions (Idempotent + Wallet Lock)
    // ------------------------------------------------------------------------
    if (url.pathname === "/api/sub-portal/buy" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      if (body.reqId && (await isDuplicateRequest(env, body.reqId))) {
        return Response.json({ ok: true, deduplicated: true });
      }
      const user = await getUserBySubToken(env, body.subToken);
      if (!user || user.banned) return Response.json({ ok: false, error: "کاربر نامعتبر است." }, { status: 403 });

      const plans = (await kvGetJson(env, "plans", null)) || defaultPlans();
      const locations = (await kvGetJson(env, "locations", null)) || defaultLocations();
      const plan = plans.find((p) => p.id === body.planId && p.active);
      if (!plan) return Response.json({ ok: false, error: "بسته یافت نشد." }, { status: 404 });

      const charge = await adjustUserWalletSafe(env, user.id, -Number(plan.priceToman), `web_buy:${plan.id}`);
      if (!charge.ok) {
        return Response.json({ ok: false, error: charge.error }, { status: 400 });
      }

      const orderId = randomId("ord");
      const generated = generateServiceConfig({
        protocol: plan.protocol,
        customName: `${user.firstName || "web"}-${orderId.slice(-4)}`,
        gb: plan.gb,
        days: plan.days,
        maxIps: plan.maxIps || settings.maxIpsPerUser,
        settings,
        locations,
        locationId: plan.locationId || "all",
        orderId,
      });

      const userOrders = (await kvGetJson(env, `orders:${user.id}`, [])) || [];
      userOrders.push(generated);
      await kvPutJson(env, `orders:${user.id}`, userOrders);

      const stats = (await kvGetJson(env, "stats", { totalSalesToman: 0, totalOrders: 0, rev: 0 })) || {
        totalSalesToman: 0,
        totalOrders: 0,
        rev: 0,
      };
      stats.totalSalesToman += Number(plan.priceToman);
      stats.totalOrders += 1;
      stats.rev = Number(stats.rev || 0) + 1;
      await kvPutJson(env, "stats", stats);

      return Response.json({ ok: true, order: generated });
    }

    if (url.pathname === "/api/sub-portal/deposit" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      if (body.reqId && (await isDuplicateRequest(env, body.reqId))) {
        return Response.json({ ok: true, deduplicated: true });
      }
      const user = await getUserBySubToken(env, body.subToken);
      if (!user || user.banned) return Response.json({ ok: false, error: "کاربر نامعتبر است." }, { status: 403 });

      const amount = Number(body.amount || 0);
      if (!amount || amount < Number(settings.minDepositToman || 10000)) {
        return Response.json({ ok: false, error: "مبلغ واریزی کمتر از حداقل مجاز است." }, { status: 400 });
      }

      const receiptId = randomId("rcp");
      await kvPutJson(env, `receipt:${receiptId}`, {
        id: receiptId,
        userId: user.id,
        userName: `${user.firstName} (پیگیری: ${body.refCode || "-"})`,
        amountToman: amount,
        source: "web",
        status: "pending",
        createdAt: Math.floor(Date.now() / 1000),
      });
      const rIdx = (await kvGetJson(env, "receipts:index", [])) || [];
      if (!rIdx.includes(receiptId)) {
        rIdx.unshift(receiptId);
        await kvPutJson(env, "receipts:index", rIdx.slice(0, 200));
      }

      return Response.json({ ok: true, receiptId });
    }

    // ------------------------------------------------------------------------
    // C) Bot Webhook Endpoint: /webhook/bale or /webhook/telegram
    // ------------------------------------------------------------------------
    if (url.pathname.startsWith("/webhook/") && request.method === "POST") {
      const update = await request.json().catch(() => null);
      if (update) {
        ctx.waitUntil(handleBotUpdate(env, update, origin));
      }
      return new Response("OK", { status: 200 });
    }

    // ------------------------------------------------------------------------
    // D) Admin Auth Routes (/login & /logout)
    // ------------------------------------------------------------------------
    if (url.pathname === "/login") {
      if (request.method === "GET") {
        return new Response(renderLoginHtml(), { headers: { "Content-Type": "text/html; charset=utf-8" } });
      }
      if (request.method === "POST") {
        const form = await request.formData();
        const username = String(form.get("username") || "").trim();
        const password = String(form.get("password") || "");
        const passHash = await sha256Hex(password);
        const validPass = settings.adminPassHash ? passHash === settings.adminPassHash : password === "admin";
        if (username === settings.adminUser && validPass) {
          const token = await createSessionToken(settings);
          return new Response(null, {
            status: 302,
            headers: {
              Location: "/",
              "Set-Cookie": `bk_session=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400`,
            },
          });
        }
        return new Response(renderLoginHtml("نام کاربری یا رمز عبور اشتباه است."), {
          status: 401,
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      }
    }

    if (url.pathname === "/logout") {
      return new Response(null, {
        status: 302,
        headers: {
          Location: "/login",
          "Set-Cookie": "bk_session=; Path=/; HttpOnly; Max-Age=0",
        },
      });
    }

    // ------------------------------------------------------------------------
    // E) Protected Admin APIs & Dashboard UI
    // ------------------------------------------------------------------------
    const authed = await isWebAuthenticated(request, settings);
    if (!authed) {
      if (url.pathname.startsWith("/api/")) {
        return Response.json({ ok: false, error: "Unauthorized" }, { status: 401 });
      }
      return Response.redirect(`${origin}/login`, 302);
    }

    if (url.pathname === "/api/admin/verify-cf" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const res = await verifyCloudflareToken(body.token || settings.cfToken);
      return Response.json(res);
    }

    if (url.pathname === "/api/admin/save-settings" && request.method === "POST") {
      await createAutoSnapshot(env, "before_save_settings");
      const body = await request.json().catch(() => ({}));
      if (body.adminUser) settings.adminUser = String(body.adminUser).trim();
      if (body.adminPass) settings.adminPassHash = await sha256Hex(body.adminPass);
      if (body.cfToken) settings.cfToken = String(body.cfToken).trim();
      if (body.botPlatform) settings.botPlatform = String(body.botPlatform).trim();
      if (body.botToken) settings.botToken = String(body.botToken).trim();
      if (body.ownerId !== undefined) settings.ownerId = String(body.ownerId).trim();
      if (body.cardNumber) settings.cardNumber = String(body.cardNumber).trim();
      if (body.cardHolder) settings.cardHolder = String(body.cardHolder).trim();
      if (body.subNotice !== undefined) settings.subNotice = String(body.subNotice).trim();
      if (body.defaultHost) settings.defaultHost = String(body.defaultHost).trim();
      if (body.defaultPort) settings.defaultPort = Number(body.defaultPort) || 443;
      if (body.defaultWgPort) settings.defaultWgPort = Number(body.defaultWgPort) || 51820;
      if (body.defaultOvpnPort) settings.defaultOvpnPort = Number(body.defaultOvpnPort) || 1194;
      if (body.defaultTransport) settings.defaultTransport = String(body.defaultTransport);
      if (body.defaultSecurity) settings.defaultSecurity = String(body.defaultSecurity);
      if (body.defaultSni) settings.defaultSni = String(body.defaultSni).trim();
      if (body.defaultPath) settings.defaultPath = String(body.defaultPath).trim();

      await kvPutJson(env, "settings", settings);
      await appendAuditLog(env, "web_admin", "save_settings", `host=${settings.defaultHost}, port=${settings.defaultPort}`);

      let webhookResult = null;
      if (body.hookBot && settings.botToken) {
        webhookResult = await setBotWebhook(settings, origin);
      }
      return Response.json({ ok: true, webhookResult });
    }

    if (url.pathname === "/api/admin/save-templates" && request.method === "POST") {
      await createAutoSnapshot(env, "before_save_templates");
      const body = await request.json().catch(() => ({}));
      if (body.v2ray) settings.v2rayTemplate = String(body.v2ray);
      if (body.wireguard) settings.wireguardTemplate = String(body.wireguard);
      if (body.openvpn) settings.openvpnTemplate = String(body.openvpn);
      await kvPutJson(env, "settings", settings);
      await appendAuditLog(env, "web_admin", "save_templates", "Updated protocol templates");
      return Response.json({ ok: true });
    }

    if (url.pathname === "/api/admin/test-template" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const locations = (await kvGetJson(env, "locations", null)) || defaultLocations();
      const tempSettings = { ...settings };
      if (body.protocol === "wireguard") tempSettings.wireguardTemplate = body.template;
      else if (body.protocol === "openvpn") tempSettings.openvpnTemplate = body.template;
      else tempSettings.v2rayTemplate = body.template;

      const cfg = generateServiceConfig({
        protocol: body.protocol || "v2ray",
        customName: body.customName || "preview",
        gb: 30,
        days: 30,
        settings: tempSettings,
        locations,
        locationId: body.locationId,
        customPort: body.customPort || null,
        orderId: "test",
      });
      return Response.json({ ok: true, configText: cfg.configText });
    }

    if (url.pathname === "/api/admin/locations" && request.method === "POST") {
      await createAutoSnapshot(env, "before_locations_change");
      const body = await request.json().catch(() => ({}));
      let locs = (await kvGetJson(env, "locations", null)) || defaultLocations();
      if (body.action === "add") {
        locs.push({
          id: randomId("loc"),
          flag: body.flag || "🌐",
          name: body.name || "Server",
          country: body.name || "Server",
          host: body.host || settings.defaultHost,
          port: Number(body.port) || 443,
          wgPort: settings.defaultWgPort || 51820,
          ovpnPort: settings.defaultOvpnPort || 1194,
          protocols: ["v2ray", "wireguard", "openvpn"],
          ping: body.ping || "45ms",
          active: true,
          vip: true,
        });
      } else if (body.action === "toggle") {
        locs = locs.map((l) => (l.id === body.id ? { ...l, active: !l.active } : l));
      } else if (body.action === "delete") {
        locs = locs.filter((l) => l.id !== body.id);
      }
      await kvPutJson(env, "locations", locs);
      await appendAuditLog(env, "web_admin", `location_${body.action}`, body.name || body.id || "");
      return Response.json({ ok: true });
    }

    if (url.pathname === "/api/admin/plans" && request.method === "POST") {
      await createAutoSnapshot(env, "before_plans_change");
      const body = await request.json().catch(() => ({}));
      let plans = (await kvGetJson(env, "plans", null)) || defaultPlans();
      if (body.action === "add") {
        plans.push({
          id: randomId("plan"),
          name: body.name || "بسته جدید",
          protocol: body.protocol || "v2ray",
          locationId: "all",
          gb: Number(body.gb) || 30,
          days: Number(body.days) || 30,
          maxIps: settings.maxIpsPerUser || 2,
          priceToman: Number(body.priceToman) || 50000,
          active: true,
        });
      } else if (body.action === "delete") {
        plans = plans.filter((p) => p.id !== body.id);
      }
      await kvPutJson(env, "plans", plans);
      await appendAuditLog(env, "web_admin", `plan_${body.action}`, body.name || body.id || "");
      return Response.json({ ok: true });
    }

    if (url.pathname === "/api/admin/coupons" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const coupons = (await kvGetJson(env, "coupons", [])) || [];
      coupons.push({
        code: String(body.code || "BADKING").toUpperCase().trim(),
        percent: Math.min(100, Math.max(1, Number(body.percent) || 10)),
        usesLeft: Math.max(1, Number(body.usesLeft) || 10),
      });
      await kvPutJson(env, "coupons", coupons);
      await appendAuditLog(env, "web_admin", "add_coupon", body.code || "");
      return Response.json({ ok: true });
    }

    if (url.pathname === "/api/admin/issue-service" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const uid = String(body.userId || "").trim();
      if (!uid) return Response.json({ ok: false, error: "آیدی کاربر را وارد کنید." }, { status: 400 });

      const locations = (await kvGetJson(env, "locations", null)) || defaultLocations();
      const targetUser = await getUserRecord(env, uid);
      const orderId = randomId("ord");
      const generated = generateServiceConfig({
        protocol: body.protocol || "v2ray",
        customName: body.customName || "vip",
        gb: Number(body.gb) || 50,
        days: Number(body.days) || 30,
        settings,
        locations,
        locationId: body.locationId || "all",
        orderId,
      });

      const userOrders = (await kvGetJson(env, `orders:${targetUser.id}`, [])) || [];
      userOrders.push(generated);
      await kvPutJson(env, `orders:${targetUser.id}`, userOrders);
      await appendAuditLog(env, "web_admin", "issue_service", `${targetUser.id} -> ${generated.configName}`);

      if (settings.botToken) {
        const subUrl = `${origin}/sub/${targetUser.subToken}`;
        const webSubUrl = `${origin}/sub/${targetUser.subToken}/web`;
        await botCall(settings, "sendMessage", {
          chat_id: targetUser.id,
          text: `🎁 **اشتراک جدید از پنل مدیریت برای شما صادر شد!**\n\n• سرویس: \`${generated.configName}\`\n• لینک ساب گاد:\n\`${subUrl}\`\n• ساب وب گرافیکی:\n${webSubUrl}`,
        });
      }
      return Response.json({ ok: true, configName: generated.configName });
    }

    if (url.pathname === "/api/admin/review-receipt" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const lockOk = await acquireActionLock(env, `receipt:${body.id}`, 12000);
      if (!lockOk) return Response.json({ ok: false, error: "در حال پردازش" }, { status: 409 });
      try {
        const receipt = await kvGetJson(env, `receipt:${body.id}`, null);
        if (!receipt || receipt.status !== "pending") return Response.json({ ok: false });

        receipt.status = body.approve ? "approved" : "rejected";
        await kvPutJson(env, `receipt:${body.id}`, receipt);

        const targetUser = await getUserRecord(env, receipt.userId);
        if (body.approve) {
          await adjustUserWalletSafe(env, targetUser.id, Number(receipt.amountToman || 0), `web_receipt:${receipt.id}`);
        }
        await appendAuditLog(env, "web_admin", body.approve ? "approve_receipt" : "reject_receipt", `${receipt.id} -> ${targetUser.id}`);
        if (settings.botToken) {
          await botCall(settings, "sendMessage", {
            chat_id: targetUser.id,
            text: body.approve
              ? `✅ رسید \`${receipt.id}\` تایید شد و **${formatToman(receipt.amountToman)}** به کیف پول شما اضافه شد.`
              : `❌ رسید \`${receipt.id}\` توسط مدیریت رد شد.`,
          });
        }
        return Response.json({ ok: true });
      } finally {
        await releaseActionLock(env, `receipt:${body.id}`);
      }
    }

    if (url.pathname === "/api/admin/user-action" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      if (body.action === "wallet") {
        const adj = await adjustUserWalletSafe(env, body.userId, Number(body.delta || 0), `web_admin:${body.delta}`);
        if (!adj.ok) return Response.json({ ok: false, error: adj.error }, { status: 400 });
        await appendAuditLog(env, "web_admin", "wallet_edit", `${body.userId} (${body.delta})`);
        return Response.json({ ok: true });
      }
      const u = await getUserRecord(env, body.userId);
      if (body.action === "reset_sub") {
        if (u.subToken) await kvDel(env, `subtoken:${u.subToken}`);
        u.subToken = randomId("sub");
        await appendAuditLog(env, "web_admin", "reset_sub", u.id);
      } else if (body.action === "toggle_ban") {
        u.banned = !u.banned;
        await appendAuditLog(env, "web_admin", "toggle_ban", `${u.id} -> banned=${u.banned}`);
      }
      await saveUserRecord(env, u);
      return Response.json({ ok: true });
    }

    if (url.pathname === "/api/admin/snapshot" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const snap = await createAutoSnapshot(env, body.reason || "manual");
      await appendAuditLog(env, "web_admin", "create_snapshot", snap.id);
      return Response.json({ ok: true, id: snap.id });
    }

    if (url.pathname === "/api/admin/restore-snapshot" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const snaps = (await kvGetJson(env, "snapshots:list", [])) || [];
      const found = snaps.find((s) => s.id === body.snapId);
      if (!found || !found.data) return Response.json({ ok: false, error: "اسنپ‌شات یافت نشد." }, { status: 404 });
      await createAutoSnapshot(env, "before_restore_snapshot");
      if (found.data.settings) await kvPutJson(env, "settings", found.data.settings);
      if (found.data.locations) await kvPutJson(env, "locations", found.data.locations);
      if (found.data.plans) await kvPutJson(env, "plans", found.data.plans);
      if (found.data.coupons) await kvPutJson(env, "coupons", found.data.coupons);
      await appendAuditLog(env, "web_admin", "restore_snapshot", found.id);
      return Response.json({ ok: true });
    }

    if (url.pathname === "/api/admin/backup") {
      const locations = (await kvGetJson(env, "locations", null)) || defaultLocations();
      const plans = (await kvGetJson(env, "plans", null)) || defaultPlans();
      const coupons = (await kvGetJson(env, "coupons", [])) || [];
      return Response.json({ exportedAt: new Date().toISOString(), settings, locations, plans, coupons });
    }

    if (url.pathname === "/api/admin/restore" && request.method === "POST") {
      await createAutoSnapshot(env, "before_json_restore");
      const body = await request.json().catch(() => ({}));
      try {
        const parsed = JSON.parse(body.raw || "{}");
        if (parsed.settings) await kvPutJson(env, "settings", { ...settings, ...parsed.settings });
        if (parsed.locations) await kvPutJson(env, "locations", parsed.locations);
        if (parsed.plans) await kvPutJson(env, "plans", parsed.plans);
        if (parsed.coupons) await kvPutJson(env, "coupons", parsed.coupons);
        await appendAuditLog(env, "web_admin", "restore_json", "Restored from JSON");
        return Response.json({ ok: true });
      } catch {
        return Response.json({ ok: false, error: "JSON نامعتبر است." }, { status: 400 });
      }
    }

    // Load data for Admin God Dashboard
    const locations = (await kvGetJson(env, "locations", null)) || defaultLocations();
    const plans = (await kvGetJson(env, "plans", null)) || defaultPlans();
    const coupons = (await kvGetJson(env, "coupons", [])) || [];
    const stats = (await kvGetJson(env, "stats", { totalSalesToman: 0, totalOrders: 0, rev: 0 })) || {
      totalSalesToman: 0,
      totalOrders: 0,
      rev: 0,
    };
    const snapshots = (await kvGetJson(env, "snapshots:list", [])) || [];
    const auditLogs = (await kvGetJson(env, "audit:logs", [])) || [];
    const usersIdx = (await kvGetJson(env, "users:index", [])) || [];
    const users = [];
    for (const uid of usersIdx.slice(0, 100)) {
      const u = await kvGetJson(env, `user:${uid}`, null);
      if (u) users.push(u);
    }
    const rIdx = (await kvGetJson(env, "receipts:index", [])) || [];
    const receipts = [];
    for (const rid of rIdx.slice(0, 50)) {
      const r = await kvGetJson(env, `receipt:${rid}`, null);
      if (r) receipts.push(r);
    }

    return new Response(
      renderAdminGodDashboard({ settings, locations, plans, coupons, users, receipts, stats, snapshots, auditLogs, origin }),
      { headers: { "Content-Type": "text/html; charset=utf-8" } }
    );
  },
};
