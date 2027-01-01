import { CONFIG } from "./config.js";

const $ = (id) => document.getElementById(id);
const getKeys = async () => (await chrome.storage.local.get("keys")).keys || [];
const setKeys = (keys) => chrome.storage.local.set({ keys });

function status(text, bad) {
  $("status").textContent = text;
  $("status").className = bad ? "bad" : "";
}

function button(textContent, onclick) {
  return Object.assign(document.createElement("button"), { textContent, onclick });
}

async function render() {
  const keys = await getKeys();
  $("register-url").href = $("register-url").textContent = CONFIG.registerUrl;
  $("config").textContent = JSON.stringify(CONFIG, null, 2);
  $("auto-sign").checked = (await chrome.storage.local.get("autoSign")).autoSign !== false;
  $("btn-export").disabled = !keys.length;
  const box = $("keys");
  box.replaceChildren();
  if (!keys.length) box.innerHTML = '<span class="muted">none</span>';
  keys.forEach((k, i) => {
    const div = document.createElement("div");
    div.className = "key";
    const title = Object.assign(document.createElement("b"), { textContent: `${k.reviewer} · ${k.kid.slice(0, 12)}…` });
    const pre = document.createElement("pre");
    pre.textContent = JSON.stringify(k, null, 2);
    title.append(k.pq ? " · PIN + ML-DSA-65" : k.uv === "required" ? " · PIN" : " · touch");
    div.append(title, pre, button("Copy entry", () => navigator.clipboard.writeText(JSON.stringify(k, null, 2))));
    // background.js signs with the last key of the list.
    if (i === keys.length - 1) {
      if (keys.length > 1) title.append(" (used for signing)");
    } else {
      div.append(button("Use for signing", async () => setKeys([...(await getKeys()).filter((x) => x.kid !== k.kid), k])));
    }
    div.append(button("Forget", async () => {
      if (!confirm(`Forget key ${k.kid} (${k.reviewer})?`)) return;
      await setKeys((await getKeys()).filter((x) => x.kid !== k.kid));
    }));
    box.append(div);
  });
}

// ---------------------------------------------------------- export / import
$("btn-export").onclick = async () => {
  const blob = new Blob([JSON.stringify({ keys: await getKeys() }, null, 2) + "\n"], { type: "application/json" });
  const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: "hardware-pr-gate.json" });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};

const thumbprint = ({ crv, kty, x, y }) => // RFC 7638
  sha256(new TextEncoder().encode(JSON.stringify({ crv, kty, x, y })));

async function sha256(bytes) { // base64url
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return btoa(String.fromCharCode(...new Uint8Array(hash))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// Accepts an exported file, a trusted-keys.json or a single key entry.
async function parseKeys(text) {
  let data;
  try { data = JSON.parse(text); } catch { throw new Error("That file is not valid JSON."); }
  const entries = Array.isArray(data?.keys) ? data.keys : Array.isArray(data) ? data : [data];
  if (!entries.length) throw new Error("The file has no keys.");
  for (const e of entries) {
    if (!e?.jwk || typeof e.reviewer !== "string" || !/^[A-Za-z0-9_-]+$/.test(e.credential_id || "")) {
      throw new Error("Every key needs reviewer, jwk and credential_id.");
    }
    if (e.rp_id !== CONFIG.rpId) throw new Error(`A key belongs to ${e.rp_id}; this extension uses ${CONFIG.rpId}.`);
    if ((await thumbprint(e.jwk)) !== e.kid) throw new Error("A key id does not match its public key.");
    if (e.pq !== undefined) {
      const pub = typeof e.pq?.pub === "string" && /^[A-Za-z0-9_-]+$/.test(e.pq.pub) ? e.pq.pub : "";
      const bytes = Uint8Array.from(atob(pub.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
      if (e.pq?.alg !== "ML-DSA-65" || (await sha256(bytes)) !== e.pq.kid) throw new Error("A post-quantum key id does not match its public key.");
    }
  }
  return entries;
}

// The file dialog can close the toolbar popup and lose the import, so the
// popup opens the full page instead. getCurrent() is undefined in a popup.
let isTab = false;
chrome.tabs.getCurrent().then((tab) => { isTab = !!tab; });
$("btn-import").onclick = () => {
  if (isTab) $("import-file").click();
  else chrome.runtime.openOptionsPage();
};
$("import-file").onchange = async () => {
  const [file] = $("import-file").files;
  $("import-file").value = ""; // allow choosing the same file again
  if (!file) return;
  try {
    const added = await parseKeys(await file.text());
    const ids = new Set(added.map((k) => k.kid));
    await setKeys([...(await getKeys()).filter((k) => !ids.has(k.kid)), ...added]);
    status(`Imported ${added.length === 1 ? "1 key" : `${added.length} keys`}.`);
  } catch (e) {
    status(e.message, true); // nothing was changed
  }
};

$("auto-sign").onchange = () => chrome.storage.local.set({ autoSign: $("auto-sign").checked });
$("btn-register").onclick = () => chrome.tabs.create({ url: CONFIG.registerUrl });
chrome.storage.onChanged.addListener(render);
render();
