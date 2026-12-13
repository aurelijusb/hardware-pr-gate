import { CONFIG } from "./config.js";

const $ = (id) => document.getElementById(id);

async function render() {
  const { keys = [], githubToken = "" } = await chrome.storage.local.get(["keys", "githubToken"]);
  $("register-url").href = $("register-url").textContent = CONFIG.registerUrl;
  $("config").textContent = JSON.stringify(CONFIG, null, 2);
  $("token").value = githubToken;
  const box = $("keys");
  box.replaceChildren();
  if (!keys.length) box.innerHTML = '<span class="muted">none</span>';
  for (const k of keys) {
    const div = document.createElement("div");
    div.className = "key";
    const pre = document.createElement("pre");
    pre.textContent = JSON.stringify(k, null, 2);
    const copy = Object.assign(document.createElement("button"), { textContent: "Copy entry" });
    copy.onclick = () => navigator.clipboard.writeText(JSON.stringify(k, null, 2));
    const del = Object.assign(document.createElement("button"), { textContent: "Forget" });
    del.onclick = async () => {
      if (!confirm(`Forget key ${k.kid} (${k.reviewer})?`)) return;
      await chrome.storage.local.set({ keys: keys.filter((x) => x.kid !== k.kid) });
      render();
    };
    div.append(Object.assign(document.createElement("b"), { textContent: `${k.reviewer} · ${k.kid.slice(0, 12)}…` }), pre, copy, del);
    box.append(div);
  }
  $("btn-export").onclick = () => {
    const blob = new Blob([JSON.stringify({ keys }, null, 2) + "\n"], { type: "application/json" });
    const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: "trusted-keys.json" });
    a.click();
  };
}

$("btn-register").onclick = () => chrome.tabs.create({ url: CONFIG.registerUrl });
$("btn-save-token").onclick = async () => {
  await chrome.storage.local.set({ githubToken: $("token").value.trim() });
  $("btn-save-token").textContent = "Saved";
};
chrome.storage.onChanged.addListener(render);
render();
