// Side panel: frames the HTTPS sign page (it owns the WebAuthn RP ID). The
// page's CSP frame-ancestors allows only this extension's id. Results travel
// page -> content-register.js (runs in this frame too) -> background.
const wait = document.getElementById("wait");
const frame = document.getElementById("sign");

async function next() {
  const { request } = await chrome.runtime.sendMessage({ type: "panel-get-request" });
  if (!request) {
    wait.textContent = "No signing request. Click “🔑 Sign with YubiKey” on a pull request.";
    return;
  }
  let ready = false;
  chrome.runtime.onMessage.addListener((m) => {
    if (m?.type === "frame-ready") ready = true;
  });
  wait.textContent = "Loading the sign page…";
  frame.hidden = false;
  frame.src = request.url;
  frame.addEventListener("load", () => setTimeout(() => {
    if (ready) { wait.hidden = true; return; }
    // Blocked (e.g. the page's CSP doesn't allow this extension to frame it).
    wait.textContent = "The sign page can't be shown here; opening it in a popup window…";
    frame.hidden = true;
    chrome.runtime.sendMessage({ type: "panel-fallback", id: request.id });
  }, 1500), { once: true });
}
next();
