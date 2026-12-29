/**
 * Kurulum adımları (etkileşimsiz; kur.mjs bunları terminalden sorarak çağırır, testler doğrudan).
 *
 * Ajan hesabının parolası ve 2FA kodu YALNIZ burada, bir kez kullanılır: Argon2id ile
 * auth anahtarı türetilir (parola sunucuya gitmez), cihaz kaydedilir, kasa bir kez açılıp
 * ana anahtar anahtarlığa yazılır. Sonraki açılışlar parolasızdır (biyometrik açılışla aynı yol).
 */
import { kripto } from "./kripto.mjs";
import { ANAHTAR } from "./anahtarlik.mjs";

export async function cihazKaydet({ istemci, kullanici, parola, totp, cihazAdi }) {
  const C = await kripto();
  const u = String(kullanici).trim().toLowerCase();
  const pre = await istemci.post("/api/auth/prelogin", { username: u });
  const { authKey } = await C.deriveKeys(parola, C.unb64(pre.salt_u), { ops: pre.argon_ops, memMiB: pre.argon_mem_mib });
  let kayit;
  try {
    kayit = await istemci.post("/api/auth/device/register", {
      username: u, auth_key: C.b64(authKey), totp: String(totp).trim(),
      device_name: cihazAdi, platform: "ajan-mcp",
    });
  } finally {
    C.wipe(authKey);
  }
  if (!kayit.vault_ready) throw new Error("ajan hesabının kasası kurulmamış (önce davet bağlantısıyla kurulumu tamamlayın)");

  istemci.token = kayit.device_token;
  const keys = await istemci.get("/api/vault/keys");
  const vault = await C.unlockWithPassphrase(parola, keys);
  const kasaJson = JSON.stringify({
    v: 1, mk: C.b64(vault.mk), searchKey: vault.searchKey ? C.b64(vault.searchKey) : null,
  });
  return { token: kayit.device_token, cihazId: kayit.device_id, kasaJson, kullanici: kayit.username };
}

/** Sahibin açık anahtarını getirir ve parmak izini hesaplar (kullanıcıya TEYİT ettirilir). */
export async function sahipBul({ istemci, kullanici }) {
  const C = await kripto();
  const r = await istemci.get(`/api/users/lookup?q=${encodeURIComponent(kullanici)}`);
  const u = (r.users || []).find((x) => x.username === String(kullanici).trim().toLowerCase());
  if (!u) throw new Error(`"${kullanici}" kullanıcısı bulunamadı (kasası kurulu olmalı)`);
  return {
    kullanici: u.username, pk_box: u.pk_box, pk_sign: u.pk_sign,
    parmak_izi: C.fingerprint(C.unb64(u.pk_box), C.unb64(u.pk_sign)),
  };
}

export function anahtarligaYaz(anahtarlik, { token, kasaJson }) {
  anahtarlik.yaz(ANAHTAR.TOKEN, token);
  anahtarlik.yaz(ANAHTAR.KASA, kasaJson);
}
