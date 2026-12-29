/**
 * passWault kripto cekirdegi — TEK sifreleme giris noktasi.
 *
 * Bu dosya hem tarayicida (web/vendor/sodium.js global'i) hem Node'da
 * (libsodium-wrappers-sumo -> globalThis.sodium) calisir; boylece ayni kod
 * `node --test` ile dogrulanabilir.
 *
 * ANAHTAR HIYERARSISI
 *   kasa parolasi --Argon2id(salt_u)--> base(32B)          [YALNIZ ISTEMCI]
 *      kdf#1 -> mkKek      : MK'yi sarmalar
 *      kdf#2 -> authKey    : dogrudan giriste sunucuya giden dogrulayici
 *      kdf#3 -> searchKey  : etiket kor indeksi
 *   MK(32B rastgele)
 *      -> wrapPass      = aead(MK, mkKek)
 *      -> wrapRecovery  = aead(MK, Argon2id(kurtarma kodu, recovery_salt))
 *      -> kekCheck      = aead("pw-ok", mkKek)          (cevrimdisi parola dogrulama)
 *      -> encSkBox      = aead(sk_x25519, MK)           (paylasim alma)
 *      -> encSkSign     = aead(sk_ed25519, MK)          (paylasim imzalama)
 *   itemKey(32B rastgele) — kayit basina
 *      -> previewBlob / dataBlob = aead(icerik, itemKey)
 *      -> wrappedKey             = aead(itemKey, MK)
 *      -> sealedKey              = box_seal(itemKey, alici pk_box)
 *      -> fileKey(seq)           = kdf(itemKey, seq)
 *
 * BICIM: her sifreli blob = [1B surum][24B nonce][ciphertext+16B etiket]
 * Iliskili veri (AD) her kullanim icin farklidir -> bir baglamdaki blob baska bir
 * baglamda cozulemez (blob karistirma saldirisina kapali).
 */

const VERSION = 1;
const NONCE = 24;
const KDF_CTX_MASTER = "pwvault1"; // tam 8 karakter olmali

const AD = {
  wrapPass: "passwault/wrap-pass/v1",
  wrapRecovery: "passwault/wrap-recovery/v1",
  wrapTrustee: "passwault/wrap-trustee/v1",
  kekCheck: "passwault/kek-check/v1",
  skBox: "passwault/sk-box/v1",
  skSign: "passwault/sk-sign/v1",
  itemKey: "passwault/item-key/v1",
  preview: "passwault/item-preview/v1",
  data: "passwault/item-data/v1",
  attachMeta: "passwault/attachment-meta/v1",
  attachKey: "passwault/attachment-key/v1",
  attachData: "passwault/attachment-data/v1",
  category: "passwault/category/v1",
  exportKit: "passwault/export-kit/v1",
  backupKit: "passwault/backup-kit/v1",
};

const KEK_CHECK_PLAINTEXT = "pw-ok";

/** Argon2id varsayilanlari — sunucudan gelen degerler bunlarin altina DUSEMEZ. */
export const ARGON_DEFAULTS = { ops: 4, memMiB: 256 };
const ARGON_MIN = { ops: 2, memMiB: 64 };

let S = null;

/** libsodium'u hazirlar. Tarayicida global `sodium`, Node'da globalThis.sodium beklenir. */
export async function ready() {
  if (S) return S;
  const g = globalThis.sodium;
  if (!g) throw new Error("libsodium yuklenmedi (web/vendor/sodium.js)");
  if (g.ready) await g.ready;
  S = g;
  return S;
}

function sodium() {
  if (!S) throw new Error("once ready() cagrilmali");
  return S;
}

// ------------------------------------------------------------------ kodlama

export const b64 = (u8) => sodium().to_base64(u8, sodium().base64_variants.ORIGINAL);
export const unb64 = (s) => sodium().from_base64(s, sodium().base64_variants.ORIGINAL);
export const utf8 = (s) => sodium().from_string(s);
export const fromUtf8 = (u8) => sodium().to_string(u8);

function concat(...parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

/** Hassas baytlari bellekte sifirlar. JS'te garanti degildir ama omru kisaltir. */
export function wipe(...arrays) {
  for (const a of arrays) {
    if (a && a.fill) { try { sodium().memzero(a); } catch { a.fill(0); } }
  }
}

// ------------------------------------------------------------------ AEAD

/** XChaCha20-Poly1305 ile sifreler. AD baglam ayrimi saglar. */
export function seal(key, plaintext, ad) {
  const s = sodium();
  const msg = typeof plaintext === "string" ? utf8(plaintext) : plaintext;
  const nonce = s.randombytes_buf(NONCE);
  const ct = s.crypto_aead_xchacha20poly1305_ietf_encrypt(msg, utf8(ad), null, nonce, key);
  return concat(new Uint8Array([VERSION]), nonce, ct);
}

/** Cozer; kurcalanmis/yanlis anahtarli veride ISTISNA atar (sessizce bos donmez). */
export function open(key, blob, ad) {
  const s = sodium();
  if (!blob || blob.length < 1 + NONCE + 16) throw new Error("blob cok kisa");
  if (blob[0] !== VERSION) throw new Error("desteklenmeyen blob surumu: " + blob[0]);
  const nonce = blob.subarray(1, 1 + NONCE);
  const ct = blob.subarray(1 + NONCE);
  return s.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ct, utf8(ad), nonce, key);
}

export const sealJson = (key, obj, ad) => seal(key, JSON.stringify(obj), ad);
export const openJson = (key, blob, ad) => JSON.parse(fromUtf8(open(key, blob, ad)));

// ------------------------------------------------------------------ anahtar turetme

/**
 * Kasa parolasindan tek pahali Argon2id kosusu + alan ayrimli 3 alt anahtar.
 * mkKek asla sunucuya gitmez; authKey sunucuya gider ama MK'yi acmaz.
 */
export async function deriveKeys(passphrase, saltU, params = ARGON_DEFAULTS) {
  const s = sodium();
  const ops = Math.max(params.ops || ARGON_DEFAULTS.ops, ARGON_MIN.ops);
  const memMiB = Math.max(params.memMiB || ARGON_DEFAULTS.memMiB, ARGON_MIN.memMiB);
  if (saltU.length !== s.crypto_pwhash_SALTBYTES) {
    throw new Error(`tuz ${s.crypto_pwhash_SALTBYTES} bayt olmali`);
  }
  const base = await pwhash(passphrase, saltU, ops, memMiB * 1024 * 1024);
  const mkKek = s.crypto_kdf_derive_from_key(32, 1, KDF_CTX_MASTER, base);
  const authKey = s.crypto_kdf_derive_from_key(32, 2, KDF_CTX_MASTER, base);
  const searchKey = s.crypto_kdf_derive_from_key(32, 3, KDF_CTX_MASTER, base);
  wipe(base);
  return { mkKek, authKey, searchKey, ops, memMiB };
}

/**
 * Argon2id — tek geçit.
 *
 * Varsayılan: libsodium WASM (web ve masaüstü). Android'de WebView'ın WASM yığınına
 * 256 MiB ayırmak orta seviye cihazlarda çökebildiği için platform adaptörü yerel
 * (NDK/libsodium) bir uygulama sağlar; sonuç BİRE BİR aynıdır ve bu androidTest'te
 * sabit vektörlerle kanıtlanır. Kripto kodunun geri kalanı tek yoldadır.
 */
async function pwhash(password, salt, ops, memBytes) {
  const native = globalThis.__PW_PLATFORM__?.argon2id;
  if (native) {
    const out = await native(password, salt, ops, memBytes);
    if (!out || out.length !== 32) throw new Error("yerel Argon2id beklenmeyen çıktı verdi");
    return out instanceof Uint8Array ? out : new Uint8Array(out);
  }
  return sodium().crypto_pwhash(32, password, salt, ops, memBytes, sodium().crypto_pwhash_ALG_ARGON2ID13);
}

export function randomSalt() {
  return sodium().randombytes_buf(sodium().crypto_pwhash_SALTBYTES);
}

export function randomKey() {
  return sodium().randombytes_buf(32);
}

// ------------------------------------------------------------------ kurtarma kodu

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** 8x4 = 32 karakter Crockford Base32 (~160 bit). Bir kez gosterilir. */
export function newRecoveryCode(groups = 8, groupLen = 4) {
  const s = sodium();
  const raw = s.randombytes_buf(groups * groupLen);
  const chars = Array.from(raw, (b) => CROCKFORD[b & 0x1f]);
  const out = [];
  for (let g = 0; g < groups; g++) out.push(chars.slice(g * groupLen, (g + 1) * groupLen).join(""));
  return out.join("-");
}

/** Elle girilen kodu kanonik bicime indirger (O->0, I/L->1, ayirici at). */
export function normalizeRecoveryCode(code) {
  return String(code).toUpperCase().replace(/[^0-9A-Z]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
}

// ------------------------------------------------------------------ kasa kurulumu

/**
 * Yeni kasa uretir. Donen `mk` YALNIZ bellekte tutulur; sunucuya asla gonderilmez.
 * `server` alani sunucuya yazilacak (hepsi sifreli/acik-anahtar) degerlerdir.
 */
export async function createVault(passphrase, params = ARGON_DEFAULTS) {
  const s = sodium();
  const saltU = randomSalt();
  const { mkKek, authKey, searchKey, ops, memMiB } = await deriveKeys(passphrase, saltU, params);

  const mk = randomKey();
  const recoveryCode = newRecoveryCode();
  const recoverySalt = randomSalt();
  const recKek = await pwhash(normalizeRecoveryCode(recoveryCode), recoverySalt, ops, memMiB * 1024 * 1024);

  const box = s.crypto_box_keypair();
  const sign = s.crypto_sign_keypair();

  const server = {
    salt_u: b64(saltU),
    argon_ops: ops,
    argon_mem_mib: memMiB,
    auth_key: b64(authKey),
    wrap_pass: b64(seal(mkKek, mk, AD.wrapPass)),
    kek_check: b64(seal(mkKek, KEK_CHECK_PLAINTEXT, AD.kekCheck)),
    recovery_salt: b64(recoverySalt),
    wrap_recovery: b64(seal(recKek, mk, AD.wrapRecovery)),
    recovery_hint: recoveryCode.slice(-4),
    pk_box: b64(box.publicKey),
    pk_sign: b64(sign.publicKey),
    enc_sk_box: b64(seal(mk, box.privateKey, AD.skBox)),
    enc_sk_sign: b64(seal(mk, sign.privateKey, AD.skSign)),
  };

  wipe(mkKek, recKek);
  return {
    server,
    recoveryCode,
    unlocked: { mk, searchKey, skBox: box.privateKey, skSign: sign.privateKey, pkBox: box.publicKey, pkSign: sign.publicKey },
  };
}

/**
 * Mevcut bir kasayi acarken KDF parametreleri acikca bilinmeli. Varsayilana dusmek,
 * farkli parametrelerle kurulmus kasayi sessizce "yanlis parola" gibi gosterir.
 */
function requireKdfParams(keys) {
  if (!Number.isFinite(keys?.argon_ops) || !Number.isFinite(keys?.argon_mem_mib)) {
    throw new Error("anahtar paketinde Argon2id parametreleri eksik");
  }
}

/** Sunucudan gelen anahtar paketini kasa parolasiyla acar. */
export async function unlockWithPassphrase(passphrase, keys) {
  requireKdfParams(keys);
  const saltU = unb64(keys.salt_u);
  const { mkKek, searchKey } = await deriveKeys(passphrase, saltU, {
    ops: keys.argon_ops, memMiB: keys.argon_mem_mib,
  });

  // Once ucuz kontrol: parola yanlissa MK'yi acmayi denemeden anlasilir.
  try {
    if (fromUtf8(open(mkKek, unb64(keys.kek_check), AD.kekCheck)) !== KEK_CHECK_PLAINTEXT) {
      throw new Error("kek_check uyusmadi");
    }
  } catch {
    wipe(mkKek);
    throw new Error("KASA_PAROLASI_YANLIS");
  }

  const mk = open(mkKek, unb64(keys.wrap_pass), AD.wrapPass);
  wipe(mkKek);
  return finishUnlock(mk, searchKey, keys);
}

/** Kurtarma koduyla acar (kasa parolasi unutuldugunda). */
export async function unlockWithRecoveryCode(code, keys) {
  requireKdfParams(keys);
  const s = sodium();
  const salt = unb64(keys.recovery_salt);
  const recKek = await pwhash(
    normalizeRecoveryCode(code), salt,
    Math.max(keys.argon_ops, ARGON_MIN.ops),
    Math.max(keys.argon_mem_mib, ARGON_MIN.memMiB) * 1024 * 1024,
  );
  let mk;
  try {
    mk = open(recKek, unb64(keys.wrap_recovery), AD.wrapRecovery);
  } catch {
    wipe(recKek);
    throw new Error("KURTARMA_KODU_YANLIS");
  }
  wipe(recKek);
  // searchKey parola turevidir; kurtarma yolunda yoktur -> yeni parola belirlenince olusur.
  return finishUnlock(mk, null, keys);
}

/**
 * Ana anahtar zaten eldeyken kasayi acar — biyometrik acmada kullanilir.
 *
 * `searchKey` kasa parolasindan turer; biyometrik yolda parola girilmedigi icin
 * cagiran taraf onu da (isletim sisteminin anahtar deposundan) getirmelidir.
 * Getirmezse etiket araması calismaz, kayitlar yine de acilir.
 */
export function unlockWithMasterKey(mk, keys, searchKey = null) {
  return finishUnlock(mk, searchKey, keys);
}

function finishUnlock(mk, searchKey, keys) {
  const skBox = open(mk, unb64(keys.enc_sk_box), AD.skBox);
  const skSign = open(mk, unb64(keys.enc_sk_sign), AD.skSign);
  return {
    mk,
    searchKey,
    skBox,
    skSign,
    pkBox: unb64(keys.pk_box),
    pkSign: unb64(keys.pk_sign),
  };
}

/**
 * Kasa parolasini degistirir: MK ayni kalir (paylasimlar bozulmaz), yalniz sarmal yenilenir.
 * Kurtarma kodu da yenilenir — eski kod artik gecmez.
 */
export async function rekeyPassphrase(mk, newPassphrase, params = ARGON_DEFAULTS) {
  const s = sodium();
  const saltU = randomSalt();
  const { mkKek, authKey, searchKey, ops, memMiB } = await deriveKeys(newPassphrase, saltU, params);
  const recoveryCode = newRecoveryCode();
  const recoverySalt = randomSalt();
  const recKek = await pwhash(normalizeRecoveryCode(recoveryCode), recoverySalt, ops, memMiB * 1024 * 1024);
  const server = {
    salt_u: b64(saltU),
    argon_ops: ops,
    argon_mem_mib: memMiB,
    auth_key: b64(authKey),
    wrap_pass: b64(seal(mkKek, mk, AD.wrapPass)),
    kek_check: b64(seal(mkKek, KEK_CHECK_PLAINTEXT, AD.kekCheck)),
    recovery_salt: b64(recoverySalt),
    wrap_recovery: b64(seal(recKek, mk, AD.wrapRecovery)),
    recovery_hint: recoveryCode.slice(-4),
  };
  wipe(mkKek, recKek);
  return { server, recoveryCode, searchKey };
}

// ------------------------------------------------------------------ kayitlar

export const newItemKey = randomKey;

export const wrapItemKey = (itemKey, mk) => seal(mk, itemKey, AD.itemKey);
export const unwrapItemKey = (wrapped, mk) => open(mk, wrapped, AD.itemKey);

export const sealPreview = (itemKey, preview) => sealJson(itemKey, preview, AD.preview);
export const openPreview = (itemKey, blob) => openJson(itemKey, blob, AD.preview);
export const sealData = (itemKey, data) => sealJson(itemKey, data, AD.data);
export const openData = (itemKey, blob) => openJson(itemKey, blob, AD.data);

/** Etiket kor indeksi: sunucu etiketin kendisini degil, yalniz esitligini gorur. */
export function tagIndex(searchKey, tag) {
  const s = sodium();
  const norm = String(tag).trim().toLocaleLowerCase("tr").replace(/\s+/g, " ");
  return s.crypto_generichash(32, utf8(norm), searchKey);
}

export const tagIndexB64 = (searchKey, tag) => b64(tagIndex(searchKey, tag));

/**
 * Kategori adı — ana anahtarla şifrelenir, sunucu adı GÖRMEZ.
 *
 * Etiketlerdeki kör indeksten farklı olarak burada eşitlik karşılaştırmasına gerek yok:
 * kategori sunucuda zaten opak bir UUID ile temsil ediliyor, ad yalnızca gösterim için.
 * Kendi alan ayrımı (AD) var; başka bağlamdan gelen bir blob burada açılamaz.
 */
export const sealCategory = (mk, name) => seal(mk, String(name), AD.category);
export const openCategory = (mk, blob) => fromUtf8(open(mk, blob, AD.category));

// ------------------------------------------------------------------ ek dosyalar

/**
 * Her ek dosya KENDI rastgele anahtarini alir; o anahtar item_key ile sarilir.
 * Boylece paylasim iptalinde (yeniden anahtarlama) yalniz kucuk sarmal degisir —
 * megabaytlarca dosyanin yeniden sifrelenip yuklenmesi gerekmez.
 */
export function sealAttachment(itemKey, bytes, meta) {
  const fk = randomKey();
  const out = {
    meta_blob: seal(itemKey, JSON.stringify(meta), AD.attachMeta),
    wrapped_key: seal(itemKey, fk, AD.attachKey),
    data: seal(fk, bytes, AD.attachData),
  };
  wipe(fk);
  return out;
}

export function openAttachment(itemKey, wrappedKey, encrypted) {
  const fk = open(itemKey, wrappedKey, AD.attachKey);
  try {
    return open(fk, encrypted, AD.attachData);
  } finally {
    wipe(fk);
  }
}

/** Yeniden anahtarlamada dosya anahtarini yeni item_key ile tekrar sarar. */
export function rewrapAttachmentKey(oldItemKey, newItemKey, wrappedKey) {
  const fk = open(oldItemKey, wrappedKey, AD.attachKey);
  try {
    return seal(newItemKey, fk, AD.attachKey);
  } finally {
    wipe(fk);
  }
}

export const openAttachmentMeta = (itemKey, blob) => openJson(itemKey, blob, AD.attachMeta);
export const sealAttachmentMeta = (itemKey, meta) => sealJson(itemKey, meta, AD.attachMeta);

// ------------------------------------------------------------------ paylasim

/** Paylasim yuku: item_id | alici_pk_box | sealed_key — imza bunlarin uzerine atilir. */
function sharePayload(itemId, recipientPkBox, sealedKey) {
  return concat(utf8(String(itemId)), recipientPkBox, sealedKey);
}

/** itemKey'i alicinin acik anahtariyla muhurler ve sahibin Ed25519 imzasini ekler. */
export function shareItemKey(itemKey, recipientPkBox, skSign, itemId) {
  const s = sodium();
  const sealedKey = s.crypto_box_seal(itemKey, recipientPkBox);
  const signature = s.crypto_sign_detached(sharePayload(itemId, recipientPkBox, sealedKey), skSign);
  return { sealedKey, signature };
}

/** Alici: imzayi paylasan kisinin acik anahtariyla dogrular, sonra muhru acar. */
export function openSharedItemKey(sealedKey, signature, ownerPkSign, myPkBox, mySkBox, itemId) {
  const s = sodium();
  const ok = s.crypto_sign_verify_detached(signature, sharePayload(itemId, myPkBox, sealedKey), ownerPkSign);
  if (!ok) throw new Error("PAYLASIM_IMZASI_GECERSIZ");
  return s.crypto_box_seal_open(sealedKey, myPkBox, mySkBox);
}

/** Acil erisim: MK guvenilir kisinin acik anahtariyla muhurlenir. */
export const sealForTrustee = (mk, trusteePkBox) => sodium().crypto_box_seal(mk, trusteePkBox);
export const openTrusteeSeal = (sealed, myPkBox, mySkBox) => sodium().crypto_box_seal_open(sealed, myPkBox, mySkBox);

/** Kullanicinin acik anahtar parmak izi — paylasmadan once sozlu dogrulama icin. */
export function fingerprint(pkBox, pkSign) {
  const h = sodium().crypto_generichash(20, concat(pkBox, pkSign));
  const hex = Array.from(h, (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  return hex.match(/.{1,4}/g).join(" ");
}

// ------------------------------------------------------------------ yedek / disa aktarma kiti

/**
 * Cevrimdisi acilabilen anahtar yedegi. Sunucu olse bile bu dosya + kasa parolasi
 * (veya kurtarma kodu) ile veriler cozulebilir.
 */
export function buildBackupKit(keys, extras = {}) {
  return {
    format: "passwault-backup",
    version: 1,
    created_at: new Date().toISOString(),
    // Insan icin okunur ozet + cozucunun dogrudan kullandigi duz alanlar. Ikisi ayni
    // degeri tasir; duz alanlar olmazsa cozucu varsayilan parametrelere duser ve
    // farkli parametrelerle kurulmus kasa ACILAMAZ.
    kdf: { alg: "argon2id", ops: keys.argon_ops, mem_mib: keys.argon_mem_mib },
    argon_ops: keys.argon_ops,
    argon_mem_mib: keys.argon_mem_mib,
    salt_u: keys.salt_u,
    wrap_pass: keys.wrap_pass,
    kek_check: keys.kek_check,
    recovery_salt: keys.recovery_salt,
    wrap_recovery: keys.wrap_recovery,
    pk_box: keys.pk_box,
    pk_sign: keys.pk_sign,
    enc_sk_box: keys.enc_sk_box,
    enc_sk_sign: keys.enc_sk_sign,
    ...extras,
  };
}

/** Tum kasayi tek bir parolayla sifreli tek dosyaya cikarir (tasinabilirlik). */
export async function encryptExport(payload, exportPassphrase) {
  const s = sodium();
  const salt = randomSalt();
  const key = await pwhash(exportPassphrase, salt, ARGON_DEFAULTS.ops, ARGON_DEFAULTS.memMiB * 1024 * 1024);
  const blob = sealJson(key, payload, AD.exportKit);
  wipe(key);
  return {
    format: "passwault-export",
    version: 1,
    created_at: new Date().toISOString(),
    kdf: { alg: "argon2id", ops: ARGON_DEFAULTS.ops, mem_mib: ARGON_DEFAULTS.memMiB, salt: b64(salt) },
    payload: b64(blob),
  };
}

export async function decryptExport(file, exportPassphrase) {
  const s = sodium();
  if (file?.format !== "passwault-export") throw new Error("bu dosya bir passWault disa aktarimi degil");
  const salt = unb64(file.kdf.salt);
  const key = await pwhash(exportPassphrase, salt, file.kdf.ops, file.kdf.mem_mib * 1024 * 1024);
  try {
    return openJson(key, unb64(file.payload), AD.exportKit);
  } catch {
    throw new Error("DISA_AKTARIM_PAROLASI_YANLIS");
  } finally {
    wipe(key);
  }
}

export const _AD = AD;
