// Adds a "Sign review with YubiKey" button to GitHub pull request pages and
// appends the signed trailers to the merge commit message box.
(() => {
  const BTN_ID = "ypg-sign-btn";
  let lastTextarea = null;

  document.addEventListener("focusin", (e) => {
    if (e.target instanceof HTMLTextAreaElement && isCommitMessageBox(e.target)) lastTextarea = e.target;
  });

  function prInfo() {
    const m = location.pathname.match(/^\/([^/]+)\/([^/]+)\/pull\/(\d+)/);
    return m ? { repo: `${m[1]}/${m[2]}`, pr: Number(m[3]) } : null;
  }

  function isCommitMessageBox(t) {
    const hint = `${t.name} ${t.id} ${t.getAttribute("aria-label") || ""} ${t.placeholder || ""}`.toLowerCase();
    return /commit|merge|squash|extended description/.test(hint) && !/comment/.test(hint);
  }

  // Head SHA as rendered on the page (merge form). The background script
  // cross-checks it against the REST API when possible.
  function headShaFromDom() {
    const selectors = [
      'input[name="head_sha"]',
      'input[name="expected_head_oid"]',
      'input[name="expected_head_sha"]',
      "[data-head-sha]",
    ];
    for (const sel of selectors) {
      const el = document.querySelector(sel);
      const v = el?.value || el?.getAttribute("data-head-sha");
      if (/^[0-9a-f]{40}$/.test(v || "")) return v;
    }
    return null;
  }

  function findCommitBox() {
    if (lastTextarea?.isConnected) return lastTextarea;
    const candidates = [
      'textarea[name="commit_message"]',
      "#merge_message_field",
      'textarea[aria-label*="commit" i]',
      'textarea[placeholder*="description" i]',
    ];
    for (const sel of candidates) {
      const el = [...document.querySelectorAll(sel)].find((t) => t.offsetParent !== null);
      if (el) return el;
    }
    return null;
  }

  function appendTrailers(textarea, trailers) {
    let value = textarea.value.replace(/\s+$/, "");
    // Replace an earlier signature from the same key instead of stacking duplicates.
    const kid = trailers.match(/"kid":"([A-Za-z0-9_-]+)"/)?.[1];
    if (kid) value = value.replace(new RegExp(`\\n?Review-Public-Key: [^\\n]*"kid":"${kid}"[^\\n]*\\nReview-Signature: [^\\n]*`, "g"), "");
    const next = `${value}${value ? "\n\n" : ""}${trailers}\n`;
    // Use the native setter so React-controlled textareas notice the change.
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set;
    setter.call(textarea, next);
    textarea.dispatchEvent(new Event("input", { bubbles: true }));
  }

  function toast(text, bad) {
    const t = document.createElement("div");
    t.textContent = text;
    Object.assign(t.style, {
      position: "fixed", right: "16px", bottom: "64px", zIndex: 2147483647, maxWidth: "380px",
      padding: "10px 14px", borderRadius: "8px", font: "13px system-ui, sans-serif", color: "#fff",
      background: bad ? "#cf222e" : "#1a7f37", boxShadow: "0 4px 16px rgba(0,0,0,.3)",
    });
    document.body.appendChild(t);
    setTimeout(() => t.remove(), bad ? 9000 : 6000);
  }

  async function onClick(btn) {
    const info = prInfo();
    if (!info) return;
    btn.disabled = true;
    btn.textContent = "🔑 Waiting for YubiKey…";
    try {
      const res = await chrome.runtime.sendMessage({ type: "sign", ...info, headSha: headShaFromDom() });
      if (res?.error) return toast(res.error, true);
      await navigator.clipboard.writeText(res.trailers).catch(() => {});
      const box = findCommitBox();
      if (box) {
        appendTrailers(box, res.trailers);
        toast(`Signed ${info.repo}#${info.pr}. Trailers appended to the merge message (and copied).`);
      } else {
        toast("Signed. Open “Merge pull request” and paste the copied trailers into the commit message.");
      }
    } finally {
      btn.disabled = false;
      btn.textContent = "🔑 Sign review with YubiKey";
    }
  }

  function ensureButton() {
    const onPr = !!prInfo();
    const existing = document.getElementById(BTN_ID);
    if (!onPr) return existing?.remove();
    if (existing) return;
    const btn = document.createElement("button");
    btn.id = BTN_ID;
    btn.type = "button";
    btn.textContent = "🔑 Sign review with YubiKey";
    Object.assign(btn.style, {
      position: "fixed", right: "16px", bottom: "16px", zIndex: 2147483646, padding: "8px 14px",
      borderRadius: "8px", border: "1px solid #1f6feb", background: "#1f6feb", color: "#fff",
      font: "600 13px system-ui, sans-serif", cursor: "pointer", boxShadow: "0 2px 8px rgba(0,0,0,.25)",
    });
    btn.addEventListener("click", () => onClick(btn));
    document.body.appendChild(btn);
  }

  // GitHub is a SPA (Turbo); re-check on navigation.
  ensureButton();
  document.addEventListener("turbo:load", ensureButton);
  new MutationObserver(() => ensureButton()).observe(document.documentElement, { childList: true, subtree: false });
  setInterval(ensureButton, 2000);
})();
