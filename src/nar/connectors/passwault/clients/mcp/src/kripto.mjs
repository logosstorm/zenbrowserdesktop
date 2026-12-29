/**
 * Kripto — istemcilerle BİREBİR AYNI kod (web/js/crypto.js). Tek kaynak kuralı: bağlayıcı
 * kendi kripto kodunu yazmaz; kasa biçimi değişirse burada da kendiliğinden değişir.
 */
import { createRequire } from "node:module";

const require_ = createRequire(import.meta.url);
let C = null;

export async function kripto() {
  if (C) return C;
  const sodium = require_("libsodium-wrappers-sumo");
  await sodium.ready;
  globalThis.sodium = sodium;
  C = await import("../../../web/js/crypto.js");
  await C.ready();
  return C;
}
