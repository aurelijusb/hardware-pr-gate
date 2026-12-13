// Service worker: owns registered keys and brokers signing requests between
// GitHub tabs and the HTTPS register/sign page (which owns the WebAuthn RP ID).
import { CONFIG } from "./config.js";

const pending = new Map(); // request id -> { resolve, tabId }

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

async function sign({ repo, pr, headSha, kid }) {
  const keys = await getKeys();
  const key = keys.find((k) => k.kid === kid) || keys[0];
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
  const url = `${CONFIG.registerUrl}#sign=${b64u(JSON.stringify(request))}`;
  const tab = await chrome.tabs.create({ url });
  return await new Promise((resolve) => {
    pending.set(request.id, { resolve, tabId: tab.id });
    setTimeout(() => {
      if (pending.delete(request.id)) resolve({ error: "Timed out waiting for the security key." });
    }, 5 * 60 * 1000);
  });
}

chrome.tabs.onRemoved.addListener((tabId) => {
  for (const [id, p] of pending) {
    if (p.tabId === tabId) {
      pending.delete(id);
      p.resolve({ error: "Signing tab was closed." });
    }
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    switch (msg?.type) {
      case "sign":
        return sign(msg);
      case "config":
        return { config: CONFIG, keys: await getKeys() };
      case "open-register":
        await chrome.tabs.create({ url: CONFIG.registerUrl });
        return { ok: true };
      // ---- from content-register.js (only injected on CONFIG.registerUrl) ----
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
        const p = pending.get(msg.data?.id);
        if (!p || p.tabId !== sender.tab?.id) return { error: "unknown request" };
        pending.delete(msg.data.id);
        p.resolve(msg.data.error ? { error: msg.data.error } : { trailers: msg.data.trailers, payload: msg.data.payload });
        setTimeout(() => chrome.tabs.remove(p.tabId).catch(() => {}), 1500);
        return { ok: true };
      }
      default:
        return { error: "unknown message" };
    }
  })().then(sendResponse);
  return true; // async response
});
