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
