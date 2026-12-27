// Adds YubiKey signing to GitHub pull request pages:
//  * a "🔑 Sign with YubiKey" button inside the merge dialog, right below the
//    commit message / "Extended description" field, which fills that field
//    after the key touch;
//  * a floating button (bottom-left) that can sign before the dialog is
//    open; the signature is then inserted automatically when the dialog
//    appears.
// GitHub's DOM changes often, so fields are recognised by their visible
// label text as well as by name/id.
(() => {
  const FLOAT_ID = "ypg-sign-btn";
  const INLINE_CLASS = "ypg-inline-sign";
  const LABEL_RE = /extended description|commit message|commit body|commit_message|merge_message|squash/i;
  let lastTextarea = null;
  let busy = false;

  // ---------------------------------------------------------------- helpers
  function prInfo() {
    const m = location.pathname.match(/^\/([^/]+)\/([^/]+)\/pull\/(\d+)/);
    return m ? { repo: `${m[1]}/${m[2]}`, pr: Number(m[3]) } : null;
  }

  const pendingKey = (info) => `ypg:pending:${info.repo}#${info.pr}`;

  function labelText(t) {
    const parts = [t.name, t.id, t.getAttribute("aria-label"), t.placeholder];
    for (const l of t.labels || []) parts.push(l.textContent);
    for (const id of (t.getAttribute("aria-labelledby") || "").split(/\s+/).filter(Boolean)) {
      parts.push(document.getElementById(id)?.textContent);
    }
    return parts.filter(Boolean).join(" ");
  }

  function isCommitMessageBox(t) {
    if (!(t instanceof HTMLTextAreaElement)) return false;
    const text = labelText(t);
    return LABEL_RE.test(text) && !/comment|review/i.test(text);
  }

  const visible = (el) => !!(el.offsetParent || el.getClientRects().length);

  function findCommitBox() {
    if (lastTextarea?.isConnected && visible(lastTextarea)) return lastTextarea;
    const all = [...document.querySelectorAll("textarea")].filter(visible);
    // Prefer the merge dialog, then any visible commit message box.
    const inDialog = all.filter((t) => t.closest('[role="dialog"], dialog') && isCommitMessageBox(t));
    return inDialog[0] || all.find(isCommitMessageBox) || null;
  }

  // Head commit SHA as rendered on the page. The background script
  // cross-checks it with the REST API when it can.
  function headShaFromDom(info) {
    const SHA = /^[0-9a-f]{40}$/;
    for (const sel of ['input[name="head_sha"]', 'input[name="expected_head_oid"]', 'input[name="expected_head_sha"]', "[data-head-sha]"]) {
      const el = document.querySelector(sel);
      const v = el?.value || el?.getAttribute("data-head-sha");
      if (SHA.test(v || "")) return v;
    }
    // React PR page: embedded JSON payloads.
    for (const s of document.querySelectorAll('script[type="application/json"]')) {
      const m = s.textContent.match(/"(?:headSha|headRefOid|headOid|head_sha)"\s*:\s*"([0-9a-f]{40})"/);
      if (m) return m[1];
    }
    // Last commit link in the timeline is the head commit.
    const links = [...document.querySelectorAll(`a[href*="/${info.repo}/pull/${info.pr}/commits/"]`)];
    for (const a of links.reverse()) {
      const m = a.getAttribute("href").match(/\/commits\/([0-9a-f]{40})/);
      if (m) return m[1];
    }
    return null;
  }

  async function headShaFromCommitsPage(info) {
    try {
      const res = await fetch(`/${info.repo}/pull/${info.pr}/commits`, { credentials: "same-origin" });
      if (!res.ok) return null;
      const html = await res.text();
      // React route data: {"headSha":"<40 hex>"} (verified on github.com, Dec 2026).
      const head = html.match(/"headSha"\s*:\s*"([0-9a-f]{40})"/);
      if (head) return head[1];
      const shas = [...html.matchAll(new RegExp(`/pull/${info.pr}/commits/([0-9a-f]{40})`, "g"))].map((m) => m[1]);
      return shas.length ? shas[shas.length - 1] : null;
    } catch {
      return null;
    }
  }

  function appendTrailers(textarea, trailers) {
    let value = textarea.value.replace(/\s+$/, "");
    if (value.includes(trailers.split("\n").pop())) return false; // already there
    // Replace an earlier signature from the same key instead of stacking duplicates.
    const kid = trailers.match(/"kid":"([A-Za-z0-9_-]+)"/)?.[1];
    if (kid) value = value.replace(new RegExp(`\\n*Review-Public-Key: [^\\n]*"kid":"${kid}"[^\\n]*\\nReview-Signature: [^\\n]*`, "g"), "");
    const next = `${value}${value ? "\n\n" : ""}${trailers}\n`;
    // Native setter + input event so React-controlled fields keep the value.
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set.call(textarea, next);
    textarea.dispatchEvent(new Event("input", { bubbles: true }));
    textarea.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  }

  function toast(text, bad) {
    const t = document.createElement("div");
    t.textContent = text;
    Object.assign(t.style, {
      position: "fixed", left: "16px", bottom: "64px", zIndex: 2147483647, maxWidth: "420px",
      padding: "10px 14px", borderRadius: "8px", font: "13px system-ui, sans-serif", color: "#fff",
      background: bad ? "#cf222e" : "#1a7f37", boxShadow: "0 4px 16px rgba(0,0,0,.3)",
    });
    document.body.appendChild(t);
    setTimeout(() => t.remove(), bad ? 9000 : 6000);
  }

  function styleButton(btn, floating) {
    Object.assign(btn.style, {
      padding: floating ? "8px 14px" : "5px 12px", borderRadius: "6px", border: "1px solid #1f6feb",
      background: "#1f6feb", color: "#fff", font: "600 13px system-ui, sans-serif", cursor: "pointer",
    });
    if (floating) {
      Object.assign(btn.style, { position: "fixed", left: "16px", bottom: "16px", zIndex: 2147483646, boxShadow: "0 2px 8px rgba(0,0,0,.25)" });
    } else {
      Object.assign(btn.style, { marginTop: "8px", display: "inline-block" });
    }
  }

  // ---------------------------------------------------------------- signing
  async function sign(targetBox) {
    const info = prInfo();
    if (!info || busy) return;
    busy = true;
    // First, still inside the click's user gesture: open the side panel.
    chrome.runtime.sendMessage({ type: "open-panel" }).catch(() => {});
    const buttons = [document.getElementById(FLOAT_ID), ...document.querySelectorAll(`.${INLINE_CLASS}`)].filter(Boolean);
    const labels = buttons.map((b) => b.textContent);
    buttons.forEach((b) => { b.disabled = true; b.textContent = "🔑 Touch your YubiKey…"; });
    try {
      // Fresh fetch first: after in-app navigation the page's embedded data
      // can still describe the previously viewed PR.
      const headSha = (await headShaFromCommitsPage(info)) || headShaFromDom(info);
      const res = await chrome.runtime.sendMessage({ type: "sign", ...info, headSha });
      if (res?.error) return toast(res.error, true);
      navigator.clipboard?.writeText(res.trailers).catch(() => {});
      sessionStorage.setItem(pendingKey(info), res.trailers);
      const box = targetBox?.isConnected ? targetBox : findCommitBox();
      if (box) {
        appendTrailers(box, res.trailers);
        box.scrollTop = box.scrollHeight;
        toast(`Signed ${info.repo}#${info.pr}. Signature added to the merge description. Confirm merge (keep "Create a merge commit").`);
      } else {
        toast("Signed. Click “Merge pull request”; the signature is added to the description automatically (also copied to the clipboard).");
      }
    } finally {
      busy = false;
      buttons.forEach((b, i) => { b.disabled = false; b.textContent = labels[i]; });
    }
  }

  // ---------------------------------------------------------------- UI wiring
  function ensureUi() {
    const info = prInfo();
    const float = document.getElementById(FLOAT_ID);
    if (!info) {
      float?.remove();
      return;
    }
    if (!float) {
      const btn = document.createElement("button");
      btn.id = FLOAT_ID;
      btn.type = "button";
      btn.textContent = "🔑 Sign review with YubiKey";
      styleButton(btn, true);
      btn.addEventListener("click", () => sign(null));
      document.body.appendChild(btn);
    }

    const box = findCommitBox();
    if (!box) return;
    // Inline button right below the merge message field. Primer wraps the
    // textarea in TextInput/FormControl containers: go after the whole
    // control so the button isn't drawn inside the input border.
    const anchor = box.closest('[data-component="FormControl"]') || box;
    if (!anchor.nextElementSibling?.classList.contains(INLINE_CLASS)) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = INLINE_CLASS;
      btn.textContent = "🔑 Sign with YubiKey (adds signature to this description)";
      styleButton(btn, false);
      btn.addEventListener("click", (e) => { e.preventDefault(); sign(box); });
      anchor.insertAdjacentElement("afterend", btn);
    }
    // A signature made before the dialog opened: insert it now.
    const pending = sessionStorage.getItem(pendingKey(info));
    if (pending && appendTrailers(box, pending)) {
      toast("YubiKey signature added to the merge description.");
    }
  }

  document.addEventListener("focusin", (e) => {
    if (isCommitMessageBox(e.target)) lastTextarea = e.target;
  });

  let scheduled = false;
  const schedule = () => {
    if (scheduled) return;
    scheduled = true;
    // setTimeout, not requestAnimationFrame: rAF is paused in background
    // tabs, and the PR tab is in the background while the key is touched.
    setTimeout(() => { scheduled = false; ensureUi(); }, 50);
  };
  ensureUi();
  document.addEventListener("turbo:load", schedule);
  new MutationObserver(schedule).observe(document.documentElement, { childList: true, subtree: true });
})();
