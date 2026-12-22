const DEFAULT_CONFIG = {
  serverUrl: "http://127.0.0.1:8000",
  deviceId: "",
  deviceToken: "",
  enabled: true
};

const recentSent = new Map(); // key: `${deviceId}|${host}` -> timestamp ms
const DEDUP_WINDOW_MS = 30_000;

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
        enabled: data.enabled !== false
      };
      await chrome.storage.local.set(nextCfg);
      return nextCfg;
    }
  } catch {
    // Agent chưa bật hoặc chưa enroll xong
  }
  return null;
}

async function getConfig() {
  const data = await chrome.storage.local.get(DEFAULT_CONFIG);
  const cfg = { ...DEFAULT_CONFIG, ...data };
  if (!cfg.deviceId || !cfg.deviceToken) {
    const synced = await syncConfigFromAgent();
    if (synced) return { ...DEFAULT_CONFIG, ...synced };
  }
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

function makeIdempotencyKey(deviceId, host, bucketSec) {
  return `ext_${deviceId}_${host}_${bucketSec}`;
}

async function reportHost(host) {
  const cfg = await getConfig();
  if (!cfg.enabled || !cfg.deviceId || !cfg.deviceToken || !cfg.serverUrl) return;

  const baseUrl = cfg.serverUrl.replace(/\/+$/, "");
  if (baseUrl.includes(host)) return;

  const nowMs = Date.now();
  const dedupKey = `${cfg.deviceId}|${host}`;
  const prevMs = recentSent.get(dedupKey) || 0;
  if (nowMs - prevMs < DEDUP_WINDOW_MS) return;
  recentSent.set(dedupKey, nowMs);

  const bucketSec = Math.floor(nowMs / 1000 / 30);
  const payload = {
    device_id: cfg.deviceId,
    events: [
      {
        idempotency_key: makeIdempotencyKey(cfg.deviceId, host, bucketSec),
        event_type: "domain_query",
        target: host,
        occurred_at: new Date(nowMs).toISOString(),
        detail: {
          source: "browser_extension",
          duration_sec: 0
        }
      }
    ]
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
    if (!res.ok) {
      recentSent.delete(dedupKey);
    }
  } catch {
    recentSent.delete(dedupKey);
  }
}

async function checkActiveTab() {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (!tab || !tab.url) return;
  const host = extractHostname(tab.url);
  if (host) await reportHost(host);
}

chrome.tabs.onActivated.addListener(() => {
  checkActiveTab();
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.active && tab.url) {
    const host = extractHostname(tab.url);
    if (host) reportHost(host);
  }
});

chrome.alarms.create("ogk_heartbeat_tab", { periodInMinutes: 1 });
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "ogk_heartbeat_tab") {
    checkActiveTab();
  }
});