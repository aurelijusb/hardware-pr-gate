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
  wait.hidden = true;
  frame.hidden = false;
  frame.src = request.url;
}
next();
