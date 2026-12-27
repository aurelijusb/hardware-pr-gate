// Service worker: owns registered keys and brokers signing requests between
// GitHub tabs and the HTTPS register/sign page (which owns the WebAuthn RP ID).
//
// Signing UI: Chrome's side panel next to the PR (sidepanel.html frames the
// sign page; its CSP allows only this extension to frame it). When the side
// panel cannot be opened, a compact popup window (no tabs/toolbar) is used.
import { CONFIG } from "./config.js";

const pending = new Map(); // request id -> { resolve, tabId?, panelTabId? }
const panelOpen = new Map(); // GitHub tab id -> Promise<boolean> (side panel opened)
const panelQueue = []; // requests waiting for sidepanel.html to pick them up
const panelWaiters = []; // sidepanel.html instances waiting for a request

const b64u = (str) =>
  btoa(String.fromCharCode(...new TextEncoder().encode(str))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function getKeys() {
  return (await chrome.storage.local.get("keys")).keys || [];
}

async function headShaFromApi(repo, pr) {
  const { githubToken } = await chrome.storage.local.get("githubToken");
  const headers = { Accept: "application/vnd.github+json" };
  if (githubToken) headers.Authorization = `Bearer ${githubToken}`;
  try {
    const res = await fetch(`${CONFIG.githubApi}/repos/${repo}/pulls/${pr}`, { headers });
    if (!res.ok) return null;
    const sha = (await res.json())?.head?.sha;
    return /^[0-9a-f]{40}$/.test(sha || "") ? sha : null;
  } catch {
    return null;
  }
}

// Must run synchronously inside the click's user gesture (no await before it).
function openPanel(tabId) {
  if (!CONFIG.sidePanel || !chrome.sidePanel?.open || tabId == null) return Promise.resolve(false);
  const p = chrome.sidePanel.open({ tabId }).then(() => true, () => false);
  panelOpen.set(tabId, p);
  return p;
}

async function closePanel(tabId) {
  panelOpen.delete(tabId);
  try {
    if (chrome.sidePanel?.close) return await chrome.sidePanel.close({ tabId });
    // Older Chrome: disabling the panel for the tab closes it.
    await chrome.sidePanel.setOptions({ tabId, enabled: false });
    await chrome.sidePanel.setOptions({ tabId, enabled: true });
  } catch {
    /* already closed */
  }
}

function toPanel(request) {
  const waiter = panelWaiters.shift();
  if (waiter) waiter(request);
  else panelQueue.push(request);
}

async function sign({ repo, pr, headSha, kid }, sender, via) {
  const keys = await getKeys();
  const key = keys.find((k) => k.kid === kid) || keys[keys.length - 1]; // newest registration
  if (!key) {
    await chrome.tabs.create({ url: CONFIG.registerUrl });
    return { error: "No YubiKey registered yet. Register it in the tab that just opened, then try again." };
  }
  const apiSha = await headShaFromApi(repo, pr);
  if (headSha && apiSha && headSha !== apiSha) {
    return { error: `Head SHA mismatch (page ${headSha.slice(0, 7)} vs API ${apiSha.slice(0, 7)}). Reload the PR page.` };
  }
  const request = {
    id: crypto.randomUUID(),
    repo, pr,
    head_sha: headSha || apiSha || null,
    reviewer: key.reviewer, kid: key.kid, jwk: key.jwk, credential_id: key.credential_id,
    aud: CONFIG.audience, uv: CONFIG.userVerification,
  };
  const ghTab = sender.tab?.id;
  const usePanel = via === "panel" || (ghTab != null && (await (panelOpen.get(ghTab) || Promise.resolve(false))));
  const entry = { panelTabId: usePanel ? ghTab : undefined, request, sender };
  if (usePanel) {
    toPanel({ ...request, url: `${CONFIG.registerUrl}#sign=${b64u(JSON.stringify(request))}` });
  } else {
    await openPopup(entry);
  }
  return await new Promise((resolve) => {
    pending.set(request.id, { ...entry, resolve });
    setTimeout(() => {
      if (pending.delete(request.id)) resolve({ error: "Timed out waiting for the security key." });
    }, 5 * 60 * 1000);
  });
}

// Compact popup window (no tabs/toolbar) at the right edge of the PR window.
async function openPopup(entry) {
  const { request, sender } = entry;
  {
    const url = `${CONFIG.registerUrl}#sign=${b64u(JSON.stringify(request))}`;
    try {
      const parent = sender.tab ? await chrome.windows.get(sender.tab.windowId) : null;
      const width = 480, height = 720;
      const win = await chrome.windows.create({
        url, type: "popup", focused: true, width, height,
        ...(parent ? { left: Math.max(0, parent.left + parent.width - width - 16), top: parent.top + 80 } : {}),
      });
      entry.tabId = win.tabs?.[0]?.id;
      entry.windowId = win.id;
    } catch {
      entry.tabId = (await chrome.tabs.create({ url })).id;
    }
  }
}

chrome.tabs.onRemoved.addListener((tabId) => {
  panelOpen.delete(tabId);
  for (const [id, p] of pending) {
    if (p.tabId === tabId || p.panelTabId === tabId) {
      pending.delete(id);
      p.resolve({ error: "Signing tab was closed." });
    }
  }
});

const fromExtensionPage = (sender) => sender.url?.startsWith(`chrome-extension://${chrome.runtime.id}/`);

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Synchronous on purpose: sidePanel.open() needs the click's user gesture.
  if (msg?.type === "open-panel") {
    openPanel(sender.tab?.id).then((ok) => sendResponse({ ok }));
    return true;
  }
  (async () => {
    switch (msg?.type) {
      case "sign":
        // via:"panel" is only honoured from the extension's own pages (tests, options).
        return sign(msg, sender, fromExtensionPage(sender) ? msg.via : undefined);
      case "config":
        return { config: CONFIG, keys: await getKeys() };
      case "open-register":
        await chrome.tabs.create({ url: CONFIG.registerUrl });
        return { ok: true };
      // ---- from sidepanel.html ----
      case "panel-fallback": {
        if (!fromExtensionPage(sender)) return { error: "wrong sender" };
        const p = pending.get(msg.id);
        if (!p) return { error: "unknown request" };
        const panelTab = p.panelTabId;
        p.panelTabId = undefined;
        await openPopup(p);
        if (panelTab != null) closePanel(panelTab);
        return { ok: true };
      }
      case "panel-get-request": {
        if (!fromExtensionPage(sender)) return { error: "wrong sender" };
        const queued = panelQueue.shift();
        if (queued) return { request: queued };
        return await new Promise((resolve) => {
          const waiter = (request) => resolve({ request });
          panelWaiters.push(waiter);
          setTimeout(() => {
            const i = panelWaiters.indexOf(waiter);
            if (i >= 0) panelWaiters.splice(i, 1);
            resolve({ request: null });
          }, 60 * 1000);
        });
      }
      // ---- from content-register.js (only injected on CONFIG.registerUrl, also in frames) ----
      case "page-registered": {
        if (!sender.url?.startsWith(CONFIG.registerUrl)) return { error: "wrong origin" };
        const e = msg.data;
        if (e.rp_id !== CONFIG.rpId) return { error: `key registered for ${e.rp_id}, expected ${CONFIG.rpId}` };
        const keys = (await getKeys()).filter((k) => k.kid !== e.kid);
        keys.push(e);
        await chrome.storage.local.set({ keys });
        return { ok: true };
      }
      case "page-signed": {
        if (!sender.url?.startsWith(CONFIG.registerUrl)) return { error: "wrong origin" };
        // The request id is a random UUID only the sign page received.
        const p = pending.get(msg.data?.id);
        if (!p) return { error: "unknown request" };
        if (p.tabId != null && p.tabId !== sender.tab?.id) return { error: "unknown request" };
        pending.delete(msg.data.id);
        p.resolve(msg.data.error ? { error: msg.data.error } : { trailers: msg.data.trailers, payload: msg.data.payload });
        setTimeout(() => {
          if (p.windowId != null) chrome.windows.remove(p.windowId).catch(() => {});
          else if (p.tabId != null) chrome.tabs.remove(p.tabId).catch(() => {});
          if (p.panelTabId != null) closePanel(p.panelTabId);
        }, 1500);
        return { ok: true };
      }
      default:
        return { error: "unknown message" };
    }
  })().then(sendResponse);
  return true; // async response
});
