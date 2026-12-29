/**
 * Platform adaptörü — web, masaüstü (Tauri) ve Android (Capacitor) arasındaki TEK fark.
 *
 * Uygulamanın geri kalanı (kripto, kasa mantığı, arayüz) üç istemcide de baytı baytına
 * aynıdır. Farklılaşan üç şey buraya toplanmıştır:
 *
 *   1. Sunucu adresi   — web'de aynı köken, yerel istemcilerde KULLANICI GİRER (sabit kod yok)
 *   2. HTTP taşıması   — web'de fetch; yerel istemcilerde işletim sisteminin HTTP yığını
 *                        (tarayıcı CORS'u devreye girmez, sunucuda gevşetme gerekmez)
 *   3. Oturum + depo   — web'de çerez+CSRF; yerel istemcilerde cihaz token'ı, işletim
 *                        sisteminin donanım destekli anahtar deposunda saklanır
 *
 * Yerel kabuklar, ana uygulamadan ÖNCE yüklenen küçük bir dosyada
 * `globalThis.__PW_PLATFORM__ = { ... }` atayarak aşağıdaki varsayılanları ezer.
 */

/** Sürüm — sunucunun asgari istemci sürümü denetimi bunu görür. */
export const CLIENT_VERSION = "0.4.11";

const BASE_URL_KEY = "pw.serverUrl";

// ------------------------------------------------------------------ web varsayılanı

const webPlatform = {
  name: "web",
  version: CLIENT_VERSION,
  /** Sunucunun cihaz kaydinda bekledigi platform kodu; web'de cihaz kaydi yoktur. */
  devicePlatform: null,
  /** Cihaz adi onerisi (kullanici degistirebilir). */
  suggestDeviceName: () => "",

  /** Web'de uygulama zaten sunucudan geliyor: aynı köken. */
  baseUrl: () => "",
  setBaseUrl: async () => { throw new Error("web istemcisinde sunucu adresi değiştirilemez"); },
  clearBaseUrl: async () => {},
  /** Yerel istemcilerde ilk açılışta sunucu adresi sorulur; web'de sorulmaz. */
  needsServerConfig: () => false,

  http: (url, init) => fetch(url, init),

  auth: {
    mode: "cookie",
    get: async () => null,
    set: async () => {},
    clear: async () => {},
  },

  /** İşletim sistemi anahtar deposu — web'de yok. */
  secure: {
    available: false,
    get: async () => null,
    set: async () => { throw new Error("bu istemcide güvenli depo yok"); },
    remove: async () => {},
  },

  /**
   * Biyometrik açma — web'de yok.
   *   enroll(slot, payload)  gizli metni donanım destekli depoya biyometri kilidiyle yazar
   *   unlock(slot)           biyometri isteyip metni geri verir; kullanıcı vazgeçerse null
   *   disable(slot)          depodaki kaydı ve anahtarı yok eder
   */
  biometric: {
    available: async () => false,
    enroll: async () => { throw new Error("bu istemcide biyometri yok"); },
    unlock: async () => null,
    disable: async () => {},
  },

  /**
   * Çevrimdışı kopya deposu — WEB'DE KAPALI.
   *
   * `state.js`'in kuralı: hassas veri tarayıcı deposuna yazılmaz. Buradaki içerik
   * ŞİFRELİDİR (sunucunun tuttuğunun aynısı) ve ana anahtar asla buraya yazılmaz;
   * yine de kasa verisinin diskte kalması bilinçli bir ödündür ve bu yüzden tek bir
   * yerde, açıkça yapılır.
   *
   * Web'de kapalı: ortak/geçici bir bilgisayarın tarayıcı profilinde kasa kopyası
   * bırakmak istenmez. Yerel istemcilerde (masaüstü/Android) uygulama zaten o cihaza
   * kurulu ve ana anahtar OS'un donanım destekli deposunda.
   */
  cache: {
    available: false,
    get: async () => null,
    set: async () => {},
    clear: async () => {},
  },

  /** Otomatik güncelleme — web'de anlamsız (sayfa zaten her açılışta güncel). */
  updater: {
    available: false,
    check: async () => null,
    install: async () => {},
  },
};

/**
 * Yerel kabuğun sağladığı adaptör, web varsayılanının ÜSTÜNE geçer.
 * İç içe nesneler de tek tek birleştirilir; kabuk yalnız ilgilendiği parçayı verir.
 */
function merge(base, override) {
  if (!override) return base;
  const out = { ...base };
  for (const [k, v] of Object.entries(override)) {
    out[k] = v && typeof v === "object" && !Array.isArray(v) && typeof base[k] === "object"
      ? { ...base[k], ...v }
      : v;
  }
  return out;
}

export const platform = merge(webPlatform, globalThis.__PW_PLATFORM__);

/*
 * Yerel kabuklarda çevrimdışı kopyayı localStorage üzerinden aç.
 *
 * Kabuk dosyalarına (platform-desktop.js / platform-android.js) ayrı ayrı yazmak yerine
 * burada açılıyor: ikisi de aynı WebView localStorage'ına sahip ve kural tek yerde
 * görünsün — "web'de KAPALI, yerelde AÇIK".
 */
if (platform.name !== "web" && typeof localStorage !== "undefined") {
  const KEY = "pw.offline";
  platform.cache = {
    available: true,
    get: async () => {
      try { const v = localStorage.getItem(KEY); return v ? JSON.parse(v) : null; }
      catch { return null; }                       // bozuk/yarım kopya: yok say
    },
    set: async (snapshot) => {
      try { localStorage.setItem(KEY, JSON.stringify(snapshot)); return true; }
      catch { return false; }                      // kota dolu — çevrimdışı kopya yoksa da uygulama çalışır
    },
    clear: async () => { try { localStorage.removeItem(KEY); } catch { /* yoksay */ } },
  };
}

export const isNative = () => platform.name !== "web";

// ------------------------------------------------------------------ sunucu adresi

/**
 * Yerel kabukların ortak kullandığı adres deposu. Kabuk kendi `baseUrl`/`setBaseUrl`
 * uygulamasını vermezse bu localStorage tabanlı varsayılan kullanılır.
 *
 * Adres HASSAS DEĞİLDİR (kasa verisi değil), bu yüzden localStorage yeterlidir;
 * cihaz token'ı ise güvenli depoda durur.
 */
export const urlStore = {
  get: () => localStorage.getItem(BASE_URL_KEY) || "",
  set: (url) => localStorage.setItem(BASE_URL_KEY, url),
  clear: () => localStorage.removeItem(BASE_URL_KEY),
};

/** Kullanıcının girdiği adresi kanonik hale getirir ve bariz hataları reddeder. */
export function normalizeServerUrl(input) {
  let raw = String(input || "").trim();
  if (!raw) throw new Error("Sunucu adresi gerekli.");
  if (!/^https?:\/\//i.test(raw)) raw = "https://" + raw;

  let u;
  try { u = new URL(raw); } catch { throw new Error("Adres geçersiz."); }

  if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error("Adres http veya https olmalı.");
  // Düz HTTP yalnız yerel ağ denemeleri için; uyarıyı çağıran taraf gösterir.
  if (u.search || u.hash) throw new Error("Adreste sorgu veya çapa bulunmamalı.");

  return u.origin + (u.pathname === "/" ? "" : u.pathname.replace(/\/+$/, ""));
}

/**
 * Adresin gerçekten bir passWault sunucusu olduğunu doğrular.
 * Yanlış adrese kasa parolası girilmesini önler.
 */
export async function probeServer(baseUrl) {
  let res;
  try {
    res = await platform.http(baseUrl + "/api/hub/health", {
      method: "GET",
      headers: { "x-pw-client": `passwault-${platform.name}/${platform.version}` },
      cache: "no-store",
    });
  } catch (e) {
    throw new Error("Sunucuya ulaşılamadı. Adresi ve ağ bağlantınızı kontrol edin.");
  }
  if (!res.ok) throw new Error(`Sunucu ${res.status} döndü — adres doğru mu?`);

  let body;
  try { body = JSON.parse(await res.text()); } catch { body = null; }
  if (body?.service !== "passwault") throw new Error("Bu adres bir passWault sunucusu değil.");

  return {
    version: body.version,
    protocol: body.protocol,
    minClientVersion: body.min_client_version || null,
    latestClientVersion: body.latest_client_version || null,
  };
}

/** "0.2.0" < "0.10.1" gibi karşılaştırmalar için basit semver sıralaması. */
export function versionLess(a, b) {
  const pa = String(a).split(".").map((n) => parseInt(n, 10) || 0);
  const pb = String(b).split(".").map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] || 0, y = pb[i] || 0;
    if (x !== y) return x < y;
  }
  return false;
}
