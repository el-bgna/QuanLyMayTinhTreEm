const DEFAULT_CONFIG = {
  serverUrl: "http://127.0.0.1:8000",
  deviceId: "",
  deviceToken: "",
  enabled: true,
  blockedDomains: [],
  domainReasons: {}
};

const recentSent = new Map();
const DEDUP_WINDOW_MS = 30_000;

function normalizeDomain(raw) {
  return String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .split("/")[0]
    .split("?")[0]
    .split("#")[0]
    .replace(/\.+$/, "")
    .replace(/^www\./, "");
}

function lookupReason(reasonsMap, keys) {
  if (!reasonsMap || typeof reasonsMap !== "object") return "";
  const normalizedEntries = new Map();
  for (const [k, v] of Object.entries(reasonsMap)) {
    const nk = normalizeDomain(k);
    const val = String(v || "").trim();
    if (nk && val && !normalizedEntries.has(nk)) {
      normalizedEntries.set(nk, val);
    }
  }
  for (const k of keys) {
    const nk = normalizeDomain(k);
    if (nk && normalizedEntries.has(nk)) {
      return normalizedEntries.get(nk);
    }
  }
  return "";
}

function findBlockedMatch(host, cfg) {
  const h = normalizeDomain(host);
  if (!h) return null;

  const list = Array.isArray(cfg.blockedDomains) ? cfg.blockedDomains : [];
  const reasonsMap = (cfg.domainReasons && typeof cfg.domainReasons === "object")
    ? cfg.domainReasons
    : {};

  let matchedDomain = "";
  for (const raw of list) {
    const d = normalizeDomain(raw);
    if (!d) continue;
    if (h === d || h.endsWith("." + d)) {
      matchedDomain = d;
      break;
    }
  }

  if (!matchedDomain) return null;

  const reason =
    lookupReason(reasonsMap, [matchedDomain, h, host]) ||
    "Trang web này đang tạm khóa theo quy định của ba mẹ.";

  return { domain: matchedDomain, reason };
}

async function syncConfigFromAgent() {
  try {
    const res = await fetch("http://127.0.0.1:8765/extension-config", { cache: "no-store" });
    if (!res.ok) return null;
    const data = await res.json();
    if (data && data.ok && data.deviceId && data.deviceToken) {
      const nextCfg = {
        serverUrl: String(data.serverUrl || DEFAULT_CONFIG.serverUrl).replace(/\/+$/, ""),
        deviceId: String(data.deviceId),
        deviceToken: String(data.deviceToken),
        enabled: data.enabled !== false,
        blockedDomains: Array.isArray(data.blockedDomains) ? data.blockedDomains : [],
        domainReasons: (data.domainReasons && typeof data.domainReasons === "object") ? data.domainReasons : {}
      };
      await chrome.storage.local.set(nextCfg);
      return nextCfg;
    }
  } catch (err) {
    console.warn("[OGK] syncConfigFromAgent failed:", err);
  }
  return null;
}

async function getConfig() {
  const data = await chrome.storage.local.get(DEFAULT_CONFIG);
  const cfg = { ...DEFAULT_CONFIG, ...data };
  // Luôn ưu tiên làm mới danh sách chặn nếu đã có bridge, fallback storage nếu agent tắt
  const synced = await syncConfigFromAgent();
  if (synced) return { ...DEFAULT_CONFIG, ...synced };
  return cfg;
}

function extractHostname(rawUrl) {
  if (!rawUrl) return "";
  try {
    const u = new URL(rawUrl);
    if (!["http:", "https:"].includes(u.protocol)) return "";
    const host = (u.hostname || "").trim().toLowerCase().replace(/\.+$/, "");
    if (!host || host === "localhost" || host === "127.0.0.1" || host === "::1") return "";
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return "";
    return host;
  } catch {
    return "";
  }
}

function makeIdempotencyKey(deviceId, eventType, host, bucketSec) {
  return `ext_${eventType}_${deviceId}_${host}_${bucketSec}`;
}

function notifyBlockedDomain(host, reason) {
  if (!chrome.notifications || !chrome.notifications.create) return;
  const notifId = `ogk_blk_${normalizeDomain(host)}_${Math.floor(Date.now() / 15000)}`;
  try {
    chrome.notifications.create(notifId, {
      type: "basic",
      iconUrl: chrome.runtime.getURL("icon.png"),
      title: `Đã chặn trang web: ${host}`,
      message: `Lý do: ${reason}`,
      priority: 2
    }, () => {
      if (chrome.runtime.lastError) {
        console.warn("[OGK] notification error:", chrome.runtime.lastError.message);
      }
    });
  } catch (err) {
    console.warn("[OGK] notification throw:", err);
  }
}

async function redirectTabToBlockedPage(tabId, host, reason) {
  if (tabId == null) return;
  try {
    await chrome.storage.local.set({
      lastBlocked: { domain: host, reason, at: Date.now() }
    });
    const url = chrome.runtime.getURL(
      `blocked.html?domain=${encodeURIComponent(host)}&reason=${encodeURIComponent(reason)}`
    );
    await chrome.tabs.update(tabId, { url });
  } catch (err) {
    console.warn("[OGK] redirect tab failed:", err);
  }
}

async function reportHost(host, tabId = null) {
  const cfg = await getConfig();
  if (!cfg.enabled) return;
  const baseUrl = (cfg.serverUrl || DEFAULT_CONFIG.serverUrl).replace(/\/+$/, "");
  if (baseUrl.includes(host)) return;

  const blockedMatch = findBlockedMatch(host, cfg);
  const eventType = blockedMatch ? "blocked_domain" : "domain_query";
  const reason = blockedMatch ? blockedMatch.reason : "";

  const nowMs = Date.now();
  const dedupKey = `${cfg.deviceId || "local"}|${eventType}|${normalizeDomain(host)}`;
  const prevMs = recentSent.get(dedupKey) || 0;

  if (blockedMatch) {
    notifyBlockedDomain(host, reason);
    await redirectTabToBlockedPage(tabId, host, reason);
  }

  if (!cfg.deviceId || !cfg.deviceToken) return;
  if (nowMs - prevMs < DEDUP_WINDOW_MS) return;
  recentSent.set(dedupKey, nowMs);

  const bucketSec = Math.floor(nowMs / 1000 / 30);
  const detail = blockedMatch
    ? { source: "browser_extension", duration_sec: 0, reason, matched_domain: blockedMatch.domain }
    : { source: "browser_extension", duration_sec: 0 };

  const payload = {
    device_id: cfg.deviceId,
    events: [{
      idempotency_key: makeIdempotencyKey(cfg.deviceId, eventType, host, bucketSec),
      event_type: eventType,
      target: host,
      occurred_at: new Date(nowMs).toISOString(),
      detail
    }]
  };

  try {
    const res = await fetch(`${baseUrl}/events`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${cfg.deviceToken}`
      },
      body: JSON.stringify(payload)
    });
    if (!res.ok) recentSent.delete(dedupKey);
  } catch {
    recentSent.delete(dedupKey);
  }
}

async function checkActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (!tab || !tab.url) return;
  const host = extractHostname(tab.url);
  if (host) await reportHost(host, tab.id);
}

chrome.runtime.onInstalled.addListener(() => {
  syncConfigFromAgent();
});

chrome.tabs.onActivated.addListener(() => {
  checkActiveTab();
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const rawUrl = changeInfo.url || (tab && tab.url);
  if (!rawUrl) return;
  if (changeInfo.status === "loading" || changeInfo.status === "complete" || changeInfo.url) {
    const host = extractHostname(rawUrl);
    if (host) reportHost(host, tabId);
  }
});

if (chrome.webNavigation && chrome.webNavigation.onBeforeNavigate) {
  chrome.webNavigation.onBeforeNavigate.addListener((details) => {
    if (details.frameId !== 0) return;
    const host = extractHostname(details.url);
    if (host) reportHost(host, details.tabId);
  });
}

chrome.alarms.create("ogk_heartbeat_tab", { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "ogk_heartbeat_tab") {
    syncConfigFromAgent();
    checkActiveTab();
  }
});