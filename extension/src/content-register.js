// Bridge between the HTTPS register/sign page and the extension.
// Injected only on the configured register URL (see manifest).
window.addEventListener("message", (ev) => {
  if (ev.source !== window || ev.origin !== location.origin) return;
  const msg = ev.data;
  if (!msg || msg.source !== "ypg-page") return;
  const type = { registered: "page-registered", signed: "page-signed" }[msg.type];
  if (!type) return;
  chrome.runtime.sendMessage({ type, data: msg.data }, (res) => {
    if (msg.type === "registered" && res?.ok) {
      window.postMessage({ source: "ypg-ext", type: "registered-ack" }, location.origin);
    }
  });
});
document.documentElement.dataset.ypgExtension = "1";
// Tell the side panel that the framed sign page really loaded (a CSP that
// forbids framing would leave it blank; the panel then falls back to a popup).
if (window.top !== window && location.hash.startsWith("#sign=")) {
  chrome.runtime.sendMessage({ type: "frame-ready", hash: location.hash }).catch(() => {});
}
// After a click on GitHub the background may allow asking for the key at once.
// The page's own script listens from the end of parsing.
if (location.hash.startsWith("#sign=")) {
  addEventListener("DOMContentLoaded", async () => {
    const res = await chrome.runtime.sendMessage({ type: "page-ready" }).catch(() => null);
    if (res?.autoSign) window.postMessage({ source: "ypg-ext", type: "auto-sign" }, location.origin);
  });
}
