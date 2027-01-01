// ML-DSA-65 key derived from a secret that only the security key can produce
// (WebAuthn PRF, which needs the PIN). The secret, the seed and the private key
// stay in this file's functions and are overwritten after use. Browsers may
// keep copies we cannot reach, so this is best effort.
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

const ALG = "ML-DSA-65";
const enc = new TextEncoder();
const LABEL = enc.encode("hardware-pr-gate/ml-dsa-65/v1");
const CONTEXT = enc.encode("hardware-pr-gate/v1");

const b64u = (bytes) => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

// Takes the PRF output out of a WebAuthn result, or null if there is none.
function takeSecret(credential) {
  const first = credential.getClientExtensionResults().prf?.results?.first;
  return first ? new Uint8Array(first) : null;
}

async function withKey(secret, use) {
  let seed, keys;
  try {
    const ikm = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
    seed = new Uint8Array(await crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: LABEL }, ikm, 256));
    keys = ml_dsa65.keygen(seed);
    const kid = b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", keys.publicKey)));
    return use(keys, kid);
  } finally {
    for (const b of [secret, seed, keys?.secretKey]) b?.fill(0);
  }
}

globalThis.YPG_PQ = Object.freeze({
  // WebAuthn extension input: for create() and get().
  extensions: () => ({ prf: { eval: { first: LABEL.slice() } } }),

  // The "pq" object of a trusted key entry, or null without a PRF result.
  async publicEntry(credential) {
    const secret = takeSecret(credential);
    return secret && withKey(secret, ({ publicKey }, kid) => ({ alg: ALG, kid, pub: b64u(publicKey) }));
  },

  // Is this trailer value a signature over the token by the "pq" object of a key entry?
  async verify(value, token, entry) {
    try {
      const [kid, sig, extra] = value.split("."), pub = unb64u(entry.pub);
      if (entry.alg !== ALG || extra !== undefined || kid !== entry.kid) return false;
      if (kid !== b64u(new Uint8Array(await crypto.subtle.digest("SHA-256", pub)))) return false;
      return ml_dsa65.verify(unb64u(sig), enc.encode(token), pub, { context: CONTEXT });
    } catch { return false; } // wrong lengths or characters
  },

  // Review-Signature-PQ trailer over the whole ES256 token.
  async trailer(credential, token, expectedKid) {
    const secret = takeSecret(credential);
    if (!secret) throw new Error("the security key returned no secret for the ML-DSA-65 signature");
    return withKey(secret, ({ publicKey, secretKey }, kid) => {
      if (kid !== expectedKid) throw new Error("the derived ML-DSA-65 key is not the registered one");
      const message = enc.encode(token);
      const signature = ml_dsa65.sign(message, secretKey, { context: CONTEXT });
      if (!ml_dsa65.verify(signature, message, publicKey, { context: CONTEXT })) throw new Error("ML-DSA-65 self-check failed");
      return `Review-Signature-PQ: ${kid}.${b64u(signature)}`;
    });
  },
});
