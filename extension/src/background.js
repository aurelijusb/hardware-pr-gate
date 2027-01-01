// Service worker: owns registered keys and brokers signing requests between
// GitHub tabs and the HTTPS register/sign page (which owns the WebAuthn RP ID).
//
// Signing UI: Chrome's side panel next to the PR (sidepanel.html frames the
// sign page; its CSP allows only this extension to frame it). When the side
// panel cannot be opened, a compact popup window (no tabs/toolbar) is used.
import { CONFIG } from "./config.js";

const pending = new Map(); // request id -> { resolve, tabId?, panelTabId? }
const panelOpen = new Map(); // GitHub tab id -> Promise<boolean> (side panel opened)
const panelRequests = new Map(); // GitHub tab id -> { request, taken } for that tab's side panel

const b64u = (str) =>
  btoa(String.fromCharCode(...new TextEncoder().encode(str))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function getKeys() {
  return (await chrome.storage.local.get("keys")).keys || [];
}

async function headShaFromApi(repo, pr) {
  // Public repositories only; for private ones the SHA comes from the page.
  const headers = { Accept: "application/vnd.github+json" };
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
  // One panel per tab: it knows whose request to show, and close({ tabId })
  // works on it (Chrome 145+ refuses to close a panel shared by all tabs).
  // Not awaited: that would lose the user gesture open() needs.
  chrome.sidePanel.setOptions({ tabId, path: `sidepanel.html?tab=${tabId}`, enabled: true }).catch(() => {});
  const p = chrome.sidePanel.open({ tabId }).then(() => true, () => false);
  panelOpen.set(tabId, p);
  return p;
}

async function closePanel(tabId) {
  panelOpen.delete(tabId);
  try {
    if (chrome.sidePanel.close) return await chrome.sidePanel.close({ tabId });
  } catch {
    /* fall through */
  }
  // Older Chrome: disabling the panel for the tab closes it.
  await chrome.sidePanel.setOptions({ tabId, enabled: false }).catch(() => {});
}

// The panel may still be loading (it asks when ready) or already be open (it
// is told). It can ask again after a reload, so the request stays until done.
function toPanel(tabId, request) {
  const entry = { request, taken: false };
  panelRequests.set(tabId, entry);
  chrome.runtime.sendMessage({ type: "panel-request", tabId }).catch(() => {});
  setTimeout(() => {
    if (panelRequests.get(tabId) === entry && !entry.taken) panelToPopup(request.id);
  }, 4000);
}

function forgetPanelRequest(id) {
  for (const [tabId, e] of panelRequests) if (e.request.id === id) panelRequests.delete(tabId);
}

async function panelToPopup(id) {
  const p = pending.get(id);
  if (!p || p.panelTabId == null) return false;
  const tabId = p.panelTabId;
  p.panelTabId = undefined;
  forgetPanelRequest(id);
  await openPopup(p);
  closePanel(tabId);
  return true;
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
    aud: CONFIG.audience, uv: key.uv === "required" ? "required" : CONFIG.userVerification,
    ...(key.pq?.kid ? { pq_kid: key.pq.kid } : {}),
  };
  const ghTab = sender.tab?.id;
  const usePanel = via === "panel" || (ghTab != null && (await (panelOpen.get(ghTab) || Promise.resolve(false))));
  const entry = { panelTabId: usePanel ? ghTab : undefined, request, sender };
  if (usePanel) {
    // Only the newest request of a tab can be signed.
    for (const [id, p] of pending) {
      if (p.panelTabId !== ghTab) continue;
      pending.delete(id);
      p.resolve({ error: "Replaced by a newer signing request." });
    }
  }
  const result = new Promise((resolve) => {
    entry.resolve = resolve;
    pending.set(request.id, entry);
    setTimeout(() => {
      if (!pending.delete(request.id)) return;
      forgetPanelRequest(request.id);
      resolve({ error: "Timed out waiting for the security key." });
    }, 5 * 60 * 1000);
  });
  if (usePanel) toPanel(ghTab, { ...request, url: `${CONFIG.registerUrl}#sign=${b64u(JSON.stringify(request))}` });
  else await openPopup(entry);
  return await result;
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

// Versions before 0.4.0 could store a GitHub token: don't leave it behind.
chrome.runtime.onInstalled.addListener(() => chrome.storage.local.remove("githubToken"));

chrome.tabs.onRemoved.addListener((tabId) => {
  panelOpen.delete(tabId);
  panelRequests.delete(tabId);
  for (const [id, p] of pending) {
    if (p.tabId === tabId || p.panelTabId === tabId) {
      pending.delete(id);
      p.resolve({ error: "Signing tab was closed." });
    }
  }
});

// Ask for the key without a second click (options page, on by default)? Only for
// a request this worker made after a click on GitHub, once, and only for the
// page that shows exactly that request.
async function takeAutoSign(sender) {
  const hash = new URL(sender.url).hash;
  for (const p of pending.values()) {
    if (p.asked || hash !== `#sign=${b64u(JSON.stringify(p.request))}`) continue;
    p.asked = true;
    return (await chrome.storage.local.get("autoSign")).autoSign !== false;
  }
  return false;
}

// The side panel was closed before signing: free the button on GitHub.
chrome.runtime.onConnect.addListener((port) => {
  const tabId = Number(port.name.match(/^panel:(\d+)$/)?.[1]);
  if (!tabId || !fromExtensionPage(port.sender)) return;
  port.onDisconnect.addListener(() => {
    panelOpen.delete(tabId);
    for (const [id, p] of pending) {
      if (p.panelTabId !== tabId) continue;
      pending.delete(id);
      forgetPanelRequest(id);
      p.resolve({ error: "The side panel was closed before signing." });
    }
  });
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
        return (await panelToPopup(msg.id)) ? { ok: true } : { error: "unknown request" };
      }
      case "panel-get-request": {
        if (!fromExtensionPage(sender)) return { error: "wrong sender" };
        const entry = panelRequests.get(msg.tabId);
        if (entry) entry.taken = true;
        return { request: entry?.request || null };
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
      case "page-ready":
        if (!sender.url?.startsWith(CONFIG.registerUrl)) return { error: "wrong origin" };
        return { autoSign: await takeAutoSign(sender) };
      case "page-signed": {
        if (!sender.url?.startsWith(CONFIG.registerUrl)) return { error: "wrong origin" };
        // The request id is a random UUID only the sign page received.
        const p = pending.get(msg.data?.id);
        if (!p) return { error: "unknown request" };
        if (p.tabId != null && p.tabId !== sender.tab?.id) return { error: "unknown request" };
        pending.delete(msg.data.id);
        forgetPanelRequest(msg.data.id);
        p.resolve(msg.data.error ? { error: msg.data.error } : { trailers: msg.data.trailers, payload: msg.data.payload });
        setTimeout(() => {
          if (p.windowId != null) chrome.windows.remove(p.windowId).catch(() => {});
          else if (p.tabId != null) chrome.tabs.remove(p.tabId).catch(() => {});
          // Unless a new request already uses the panel.
          if (p.panelTabId != null && !panelRequests.has(p.panelTabId)) closePanel(p.panelTabId);
        }, 1500);
        return { ok: true };
      }
      default:
        return { error: "unknown message" };
    }
  })().then(sendResponse);
  return true; // async response
});
