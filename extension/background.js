const DEFAULT_API_BASE = "http://127.0.0.1:8000";
const BLOCK_RULE_ID_START = 10000;
const MAX_DYNAMIC_BLOCK_RULES = 1000;

async function getApiBase() {
  const { apiBase } = await chrome.storage.local.get("apiBase");
  const candidate = (apiBase || DEFAULT_API_BASE).replace(/\/+$/, "");
  const parsed = new URL(candidate);
  if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password) {
    throw new Error("Backend URL must be a valid HTTP(S) origin without credentials.");
  }
  return candidate;
}

async function scanURL(url) {
  const base = await getApiBase();
  const response = await fetch(`${base}/api/v1/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
    signal: AbortSignal.timeout(10000)
  });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    const detail = typeof body.detail === "string" ? body.detail : `Backend returned ${response.status}.`;
    throw new Error(detail);
  }
  return response.json();
}

async function showWarning(tab, url, verdict, failure, newTab = false) {
  const id = crypto.randomUUID();
  const state = {
    url,
    verdict: verdict || null,
    error: failure || null,
    newTab,
    checkedAt: new Date().toISOString()
  };
  await chrome.storage.session.set({ [`warning:${id}`]: state });
  const warningUrl = `${chrome.runtime.getURL("warning.html")}?id=${encodeURIComponent(id)}`;
  if (!newTab && tab && tab.id !== undefined) {
    await chrome.tabs.update(tab.id, { url: warningUrl });
  } else {
    await chrome.tabs.create({ url: warningUrl });
  }
}

async function updateBlockRules() {
  const base = await getApiBase();
  const response = await fetch(`${base}/api/v1/extension/blocklist`, {
    signal: AbortSignal.timeout(10000)
  });
  if (!response.ok) {
    throw new Error(`Could not refresh the blocklist (${response.status}).`);
  }
  const { rules } = await response.json();
  if (!Array.isArray(rules)) {
    throw new Error("Backend returned an invalid blocklist.");
  }

  const existing = await chrome.declarativeNetRequest.getDynamicRules();
  const removeRuleIds = existing
    .filter((rule) => rule.id >= BLOCK_RULE_ID_START && rule.id < BLOCK_RULE_ID_START + MAX_DYNAMIC_BLOCK_RULES)
    .map((rule) => rule.id);
  const addRules = rules.slice(0, MAX_DYNAMIC_BLOCK_RULES).map((entry, index) => {
    const escaped = entry.domain.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const condition = entry.include_subdomains
      ? { requestDomains: [entry.domain] }
      : { regexFilter: `^https?://${escaped}(:[0-9]+)?(/|$)` };
    return {
      id: BLOCK_RULE_ID_START + index,
      priority: 1,
      action: { type: "block" },
      condition: { ...condition, resourceTypes: ["main_frame"] }
    };
  });
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules });
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create("refresh-blocklist", { periodInMinutes: 60 });
  updateBlockRules().catch((error) => console.warn("Blocklist refresh failed:", error.message));
});

chrome.runtime.onStartup.addListener(() => {
  updateBlockRules().catch((error) => console.warn("Blocklist refresh failed:", error.message));
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "refresh-blocklist") {
    updateBlockRules().catch((error) => console.warn("Blocklist refresh failed:", error.message));
  }
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "CHECK_NAVIGATION" || message?.type === "SCAN_ACTIVE_TAB") {
    const url = message.url;
    if (typeof url !== "string" || !/^https?:\/\//i.test(url)) {
      sendResponse({ ok: false, error: "Only HTTP(S) links can be checked." });
      return false;
    }
    scanURL(url).then(async (verdict) => {
      await chrome.storage.local.set({ lastScan: verdict });
      if (message.type === "CHECK_NAVIGATION" && verdict.verdict !== "legitimate") {
        await showWarning(sender.tab, url, verdict, null, Boolean(message.newTab));
        sendResponse({ ok: true, action: "warning", verdict });
        return;
      }
      if (message.type === "CHECK_NAVIGATION" && message.newTab) {
        await chrome.tabs.create({ url });
      }
      sendResponse({ ok: true, action: "allow", verdict });
    }).catch(async (error) => {
      if (message.type === "CHECK_NAVIGATION") {
        await showWarning(sender.tab, url, null, error.message, Boolean(message.newTab));
        sendResponse({ ok: false, action: "warning", error: error.message });
        return;
      }
      sendResponse({ ok: false, error: error.message });
    });
    return true;
  }

  if (message?.type === "ALLOW_URL") {
    if (typeof message.url !== "string" || !/^https?:\/\//i.test(message.url)) {
      sendResponse({ ok: false, error: "The destination URL is invalid." });
      return false;
    }
    chrome.tabs.update(sender.tab.id, { url: message.url })
      .then(() => sendResponse({ ok: true }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  if (message?.type === "CLOSE_WARNING") {
    chrome.tabs.remove(sender.tab.id)
      .then(() => sendResponse({ ok: true }))
      .catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  if (message?.type === "REPORT_FALSE_POSITIVE") {
    (async () => {
      const base = await getApiBase();
      const response = await fetch(`${base}/api/v1/reports/false-positive`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(message.report),
        signal: AbortSignal.timeout(10000)
      });
      const body = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(typeof body.detail === "string" ? body.detail : `Report failed (${response.status}).`);
      }
      sendResponse({ ok: true, report: body });
    })().catch((error) => sendResponse({ ok: false, error: error.message }));
    return true;
  }

  if (message?.type === "SET_API_BASE") {
    try {
      const parsed = new URL(message.apiBase);
      if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password) {
        throw new Error("Enter a valid HTTP(S) backend URL without credentials.");
      }
      chrome.storage.local.set({ apiBase: parsed.origin }).then(() => {
        updateBlockRules().catch((error) => console.warn("Blocklist refresh failed:", error.message));
        sendResponse({ ok: true, apiBase: parsed.origin });
      });
    } catch (error) {
      sendResponse({ ok: false, error: error.message });
    }
    return true;
  }
  return false;
});
