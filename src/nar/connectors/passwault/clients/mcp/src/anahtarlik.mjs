/**
 * İşletim sisteminin anahtarlığı — cihaz token'ı ve kasa ana anahtarı BURADA durur,
 * düz dosyaya hiç yazılmaz.
 *
 * Linux'ta kayıtlar Secret Service'in "Login" koleksiyonuna SABİTLENİR (`withTarget`):
 * girişle otomatik açılan koleksiyon budur. Varsayılan koleksiyon bazı makinelerde ayrı ve
 * kilitli bir "Default Keyring"dir; ona yazmak görünmeyen bir kilit istemine takılabiliyordu
 * (bkz. docs/CLIENTS.md → masaüstü donması). Koleksiyon `ayar.anahtarlik_koleksiyonu` ile
 * değiştirilebilir.
 */
import { createRequire } from "node:module";

const SERVIS = "passWault-ajan";

/** Gerçek anahtarlık (@napi-rs/keyring — masaüstü uygulamasıyla aynı Rust kitaplığı). */
export function anahtarlikAc({ koleksiyon = "Login" } = {}) {
  const { Entry } = createRequire(import.meta.url)("@napi-rs/keyring");
  const giris = (ad) => (process.platform === "linux" && koleksiyon
    ? Entry.withTarget(koleksiyon, SERVIS, ad)
    : new Entry(SERVIS, ad));
  return {
    oku(ad) {
      try { return giris(ad).getPassword() ?? null; }
      catch (e) {
        if (/no (matching )?entry|not found|noentry/i.test(String(e?.message))) return null;
        throw e;
      }
    },
    yaz(ad, deger) { giris(ad).setPassword(deger); },
    sil(ad) { try { giris(ad).deletePassword(); } catch { /* zaten yok */ } },
  };
}

/** Testler için bellek içi anahtarlık (gerçek anahtarlığa dokunmaz). */
export function bellekAnahtarligi() {
  const m = new Map();
  return {
    oku: (ad) => m.get(ad) ?? null,
    yaz: (ad, deger) => { m.set(ad, deger); },
    sil: (ad) => { m.delete(ad); },
  };
}

export const ANAHTAR = { TOKEN: "cihaz-token", KASA: "kasa-anahtari" };

/** Yalnız testler: JSON dosyasından salt-okunur anahtarlık (ayrı süreçler aynı kimliği görsün). */
export function dosyaAnahtarligi(yol) {
  const { readFileSync } = createRequire(import.meta.url)("node:fs");
  const veri = JSON.parse(readFileSync(yol, "utf8"));
  return { oku: (ad) => veri[ad] ?? null, yaz() { throw new Error("test anahtarlığı salt-okunur"); }, sil() {} };
}
