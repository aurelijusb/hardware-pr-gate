// Side panel of one GitHub tab (?tab=<id>): frames the HTTPS sign page (it owns
// the WebAuthn RP ID). The page's CSP frame-ancestors allows only this
// extension's id. Results travel page -> content-register.js (runs in this
// frame too) -> background.
const tabId = Number(new URLSearchParams(location.search).get("tab"));
const wait = document.getElementById("wait");
let frame = document.getElementById("sign");
let current = null; // request being shown
let ready = false;
// Lets the background notice when this panel is closed.
chrome.runtime.connect({ name: `panel:${tabId}` });

chrome.runtime.onMessage.addListener((m) => {
  if (m?.type === "panel-request" && m.tabId === tabId) load();
  if (m?.type === "frame-ready" && current?.url.endsWith(m.hash)) ready = true;
});

async function load() {
  const { request } = await chrome.runtime.sendMessage({ type: "panel-get-request", tabId });
  if (!request) {
    if (!current) wait.textContent = "No signing request. Click “🔑 Sign with YubiKey” on a pull request.";
    return;
  }
  if (request.id === current?.id) return;
  current = request;
  ready = false;
  wait.hidden = false;
  wait.textContent = "Loading the sign page…";
  // A new frame each time: requests differ only in the URL's #fragment, and
  // changing that alone would leave the previous request on screen.
  const fresh = frame.cloneNode();
  fresh.hidden = false;
  fresh.src = request.url;
  fresh.addEventListener("load", () => setTimeout(() => {
    if (current !== request) return;
    if (ready) { wait.hidden = true; return; }
    // Blocked (e.g. the page's CSP doesn't allow this extension to frame it).
    wait.textContent = "The sign page can't be shown here; opening it in a popup window…";
    fresh.hidden = true;
    chrome.runtime.sendMessage({ type: "panel-fallback", id: request.id });
  }, 1500), { once: true });
  frame.replaceWith(fresh);
  frame = fresh;
}
load();
