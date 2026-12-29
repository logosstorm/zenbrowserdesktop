/**
 * HTTP — web uygulamalarına sırrı Claude'a GÖSTERMEDEN giriş ve oturumlu istek (aşama 4).
 *
 * Claude isteği yer tutucularla tarif eder; değerleri bağlayıcı koyar:
 *   {{kullanici}}        kaydın "Kullanıcı adı" (ya da "E-posta", "Kullanıcı") alanı
 *   {{parola}}           kaydın "Parola" alanı (gizli)
 *   {{alan:Etiket}}      kaydın herhangi bir alanı (ör. {{alan:API anahtarı}})
 *   {{token}}            bu oturumda yakalanan ilk token; {{token:access_token}} adıyla
 *   {{basic}}            base64("kullanıcı:parola") — "Authorization: Basic {{basic}}" için
 *
 * KURALLAR
 * - Her istek bir KAYDA bağlıdır (doğrudan ya da oturum üzerinden). Hedef adres kaydın
 *   "Ajan izinli sunucular"ında ve "Ajan izni"nde `http` olmalı; değilse ekrandaki kullanıcıya
 *   sorulur (bu sefer / her zaman / reddet). ASLA listesi sorulmadan reddedilir.
 * - Yönlendirmeler yalnız aynı sunucuya ya da izinli bir sunucuya izlenir; başka yere giden
 *   yönlendirme İZLENMEZ, 3xx olduğu gibi döner.
 * - Yanıtta kaydın bütün gizli alanları, yakalanan tokenlar ve çerez değerleri `••••` olur.
 *   Yanıttaki token benzeri değerler (JSON'da token/jwt/session… anahtarları, x-auth-token
 *   gibi başlıklar) oturuma alınır: Claude ADINI görür, değerini görmez; {{token}} ile kullanır.
 *   Çerezler bağlayıcının çerez kutusunda kalır; Claude yalnız adlarını görür.
 * - YENİ SIRLAR passWault'a KAYDEDİLİR (karar 2026-11-26): kaydı olmayan bir sunucuya giriş
 *   istenirse kullanıcı adı ve parola EKRANDAKİ PENCEREYE girilir, kayıt oluşur (sahibe
 *   düzenlenebilir). Giriş 401/403 ile reddedilirse doğru parola sorulur, giriş yeniden denenir,
 *   başarılıysa kayıt düzeltilir.
 *
 * Maskeleme EN İYİ ÇABADIR (sunucu sırrı başka biçimde yansıtabilir); asıl güvence izin
 * listesi ve kullanıcı onayıdır. TLS sertifikası HER ZAMAN doğrulanır.
 */
import os from "node:os";
import { ALAN, gizliMi, izinler, izinliSunucular, maskele, sunucuEslesir } from "./politika.mjs";

const kucuk = (s) => String(s ?? "").trim().toLocaleLowerCase("tr-TR");
const VARSAYILAN_PORT = { "http:": "80", "https:": "443" };
const ZAMAN_ASIMI_MS = 30_000;
const OKUMA_SINIRI = 2 * 1024 * 1024;        // yanıttan en çok bu kadar okunur
const GOVDE_SINIRI = 30_000;                 // Claude'a en çok bu kadar karakter döner
const OTURUM_OMRU_MS = 8 * 60 * 60 * 1000;   // son kullanımdan 8 saat sonra unutulur
const EN_COK_OTURUM = 32;
const EN_COK_YONLENDIRME = 5;
const KULLANICI_ALANLARI = ["Kullanıcı adı", "E-posta", "Kullanıcı", "Kullanici adi"];
const YASAK_BASLIKLAR = new Set(["host", "content-length", "transfer-encoding", "connection"]);
const TOKEN_ANAHTARI = /token|jwt|session|sessid|secret|api_?key|bearer|csrf|xsrf/i;
const TOKEN_BASLIKLARI = /^(authorization|x-auth-token|x-access-token|x-api-key|x-csrf-token|x-xsrf-token|x-session-token)$/i;
const METIN_TURU = /^(text\/|application\/(json|xml|javascript|x-www-form-urlencoded|problem\+json|[a-z.+-]*\+(json|xml)))/i;

// ------------------------------------------------------------------ adres ve izin

export function urlCoz(url) {
  let u;
  try { u = new URL(String(url ?? "").trim()); } catch { throw new Error(`geçersiz adres: ${url}`); }
  if (!VARSAYILAN_PORT[u.protocol]) throw new Error(`yalnız http ve https adresleri kullanılabilir (${u.protocol})`);
  if (u.username || u.password) throw new Error("adreste kullanıcı/parola olamaz — {{kullanici}} ve {{parola}} yer tutucularını kullanın");
  return u;
}

const ciplakHost = (u) => u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
/** politika.sunucuEslesir'in beklediği hedef: { host, port } (varsayılan port dahil). */
export const hedefOf = (u) => ({ host: ciplakHost(u), port: u.port || VARSAYILAN_PORT[u.protocol] });
/** Kayda yazılacak desen: varsayılan port YAZILMAZ ("test.ornek.com", "192.168.1.8:5003", "[::1]:8080"). */
export function desenOf(u) {
  const h = ciplakHost(u);
  const host = h.includes(":") ? `[${h}]` : h;
  return u.port ? `${host}:${u.port}` : host;
}
const ayniSunucu = (a, b) => a.protocol === b.protocol && ciplakHost(a) === ciplakHost(b) && hedefOf(a).port === hedefOf(b).port;

const eslesir = (desen, hedef) => { try { return sunucuEslesir(desen, hedef); } catch { return false; } };

/** "asla" | "izinli" | "sor" — kullanıcıya sormadan önceki karar. */
export function httpIzinDurumu(veri, u, asla = []) {
  const h = hedefOf(u);
  const yasak = asla.find((d) => eslesir(d, h));
  if (yasak) return { durum: "asla", yasak };
  if (izinler(veri).has("http") && izinliSunucular(veri).some((d) => eslesir(d, h))) return { durum: "izinli" };
  return { durum: "sor" };
}

// ------------------------------------------------------------------ çerez kutusu

/**
 * Basit çerez kutusu (RFC 6265'in gerekli kısmı): alan adı ve yol eşleşmesi, Secure,
 * Max-Age/Expires. Değerler bağlayıcının belleğinde kalır, diske yazılmaz.
 */
export class CerezKutusu {
  #cerezler = [];
  constructor({ simdi = Date.now } = {}) { this.simdi = simdi; }

  /** Yanıtın Set-Cookie satırlarını işler. */
  al(u, satirlar = []) {
    const host = ciplakHost(u);
    for (const satir of satirlar) {
      const [ilk, ...nitelikler] = String(satir).split(";");
      const esit = ilk.indexOf("=");
      if (esit <= 0) continue;
      const ad = ilk.slice(0, esit).trim();
      const deger = ilk.slice(esit + 1).trim();
      let alan = host, altAlan = false, yol = null, guvenli = false, bitis = null;
      for (const n of nitelikler) {
        const [k, ...v] = n.split("=");
        const anahtar = k.trim().toLowerCase();
        const val = v.join("=").trim();
        if (anahtar === "domain" && val) {
          const d = val.replace(/^\./, "").toLowerCase();
          if (host !== d && !host.endsWith("." + d)) { alan = null; break; }   // başka alan adına çerez: yok say
          alan = d; altAlan = true;
        } else if (anahtar === "path" && val.startsWith("/")) yol = val;
        else if (anahtar === "secure") guvenli = true;
        else if (anahtar === "max-age" && /^-?\d+$/.test(val)) bitis = this.simdi() + Number(val) * 1000;
        else if (anahtar === "expires" && bitis === null) { const t = Date.parse(val); if (!Number.isNaN(t)) bitis = t; }
      }
      if (!alan) continue;
      if (!yol) { const p = u.pathname; yol = p.lastIndexOf("/") > 0 ? p.slice(0, p.lastIndexOf("/")) : "/"; }
      this.#cerezler = this.#cerezler.filter((c) => !(c.ad === ad && c.alan === alan && c.yol === yol));
      if (bitis !== null && bitis <= this.simdi()) continue;                   // silme
      this.#cerezler.push({ ad, deger, alan, altAlan, yol, guvenli, bitis });
    }
  }

  #gecerli() { const t = this.simdi(); return this.#cerezler.filter((c) => c.bitis === null || c.bitis > t); }

  /** Bu adrese gidecek Cookie başlığı (yoksa null). */
  baslik(u) {
    const host = ciplakHost(u);
    const yol = u.pathname || "/";
    const uyan = this.#gecerli().filter((c) =>
      (c.altAlan ? host === c.alan || host.endsWith("." + c.alan) : host === c.alan)
      && (yol === c.yol || yol.startsWith(c.yol.endsWith("/") ? c.yol : c.yol + "/"))
      && (!c.guvenli || u.protocol === "https:"));
    uyan.sort((a, b) => b.yol.length - a.yol.length);
    return uyan.length ? uyan.map((c) => `${c.ad}=${c.deger}`).join("; ") : null;
  }

  adlar() { return [...new Set(this.#gecerli().map((c) => c.ad))]; }
  degerler() { return this.#gecerli().map((c) => c.deger); }
}

// ------------------------------------------------------------------ yer tutucular

const alanBul = (veri, ...etiketler) => {
  const istenen = etiketler.map(kucuk);
  return (veri?.fields || []).find((f) => istenen.includes(kucuk(f.label)));
};

const YER_TUTUCU = /\{\{\s*([a-zA-ZçğıöşüÇĞİÖŞÜ_]+)\s*(?::\s*([^}]*?)\s*)?\}\}/g;

/**
 * Metindeki yer tutucuları kaydın alanları ve oturumun tokenlarıyla doldurur.
 * `kullanilan`: doldurulan değerlerin listesi (maskeleme için, gizli olmasalar da).
 */
export function doldur(metin, { veri, tokenlar = new Map(), parolaYerine = null }, kodla = (x) => x, kullanilan = new Set()) {
  return String(metin).replace(YER_TUTUCU, (_, adHam, arg) => {
    const ad = kucuk(adHam);
    let deger;
    if (ad === "parola") {
      if (parolaYerine !== null) deger = parolaYerine;
      else {
        const f = alanBul(veri, "Parola");
        if (!f || !f.value) throw new Error('kayıtta dolu bir "Parola" alanı yok');
        deger = f.value;
      }
      kullanilan.add("parola");
    } else if (ad === "kullanici" || ad === "kullanıcı") {
      const f = alanBul(veri, ...KULLANICI_ALANLARI);
      if (!f || !f.value) throw new Error(`kayıtta kullanıcı adı alanı yok (${KULLANICI_ALANLARI.slice(0, 3).join(" / ")})`);
      deger = f.value;
    } else if (ad === "alan") {
      if (!arg) throw new Error("{{alan:Etiket}} biçiminde alan adı verilmeli");
      const f = alanBul(veri, arg);
      if (!f) throw new Error(`kayıtta "${arg}" alanı yok`);
      deger = String(f.value ?? "");
      if (gizliMi(f) && kucuk(arg) === "parola") kullanilan.add("parola");
    } else if (ad === "basic") {
      const ku = alanBul(veri, ...KULLANICI_ALANLARI)?.value;
      const pa = parolaYerine ?? alanBul(veri, "Parola")?.value;
      if (!ku || !pa) throw new Error("{{basic}} için kayıtta kullanıcı adı ve Parola gerekli");
      kullanilan.add("parola");
      deger = Buffer.from(`${ku}:${pa}`).toString("base64");
    } else if (ad === "token") {
      if (!tokenlar.size) throw new Error("bu oturumda yakalanmış token yok — önce http_giris");
      if (arg) {
        if (!tokenlar.has(arg)) throw new Error(`"${arg}" adlı token yok (var olanlar: ${[...tokenlar.keys()].join(", ")})`);
        deger = tokenlar.get(arg);
      } else deger = tokenlar.values().next().value;
    } else {
      throw new Error(`bilinmeyen yer tutucu {{${adHam}${arg ? ":" + arg : ""}}} — kullanılabilenler: {{kullanici}}, {{parola}}, {{basic}}, {{alan:Etiket}}, {{token}}, {{token:ad}}`);
    }
    kullanilan.add(deger);
    return kodla(deger);
  });
}

const derinDoldur = (x, kaynak, kullanilan) => {
  if (typeof x === "string") return doldur(x, kaynak, undefined, kullanilan);
  if (Array.isArray(x)) return x.map((y) => derinDoldur(y, kaynak, kullanilan));
  if (x && typeof x === "object") {
    return Object.fromEntries(Object.entries(x).map(([k, v]) => [doldur(k, kaynak, undefined, kullanilan), derinDoldur(v, kaynak, kullanilan)]));
  }
  return x;
};

/** İsteğin son hâli: adres, başlıklar, gövde — yer tutucular doldurulmuş. */
function istekHazirla({ url, yontem, basliklar, json, form, govde }, kaynak, kullanilan) {
  const verilen = [json !== undefined, form !== undefined, govde !== undefined].filter(Boolean).length;
  if (verilen > 1) throw new Error("json, form ve govde'den yalnız biri verilebilir");
  const u = urlCoz(doldur(url, kaynak, encodeURIComponent, kullanilan));
  const h = {};
  for (const [k, v] of Object.entries(basliklar || {})) {
    if (YASAK_BASLIKLAR.has(k.toLowerCase())) throw new Error(`"${k}" başlığı verilemez`);
    h[k.toLowerCase()] = doldur(v, kaynak, undefined, kullanilan);
  }
  let body;
  if (json !== undefined) {
    body = JSON.stringify(derinDoldur(json, kaynak, kullanilan));
    h["content-type"] ??= "application/json";
  } else if (form !== undefined) {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(form)) p.append(doldur(k, kaynak, undefined, kullanilan), doldur(String(v), kaynak, undefined, kullanilan));
    body = p.toString();
    h["content-type"] ??= "application/x-www-form-urlencoded";
  } else if (govde !== undefined) {
    body = doldur(govde, kaynak, undefined, kullanilan);
  }
  const m = String(yontem || "GET").toUpperCase();
  if (!/^[A-Z]{3,10}$/.test(m)) throw new Error(`geçersiz yöntem: ${yontem}`);
  if ((m === "GET" || m === "HEAD") && body !== undefined) throw new Error(`${m} isteğinde gövde olmaz`);
  return { u, yontem: m, basliklar: h, body };
}

// ------------------------------------------------------------------ yanıt

async function govdeOku(res) {
  if (!res.body) return Buffer.alloc(0);
  const parcalar = [];
  let boyut = 0;
  const okuyucu = res.body.getReader();
  try {
    for (;;) {
      const { done, value } = await okuyucu.read();
      if (done) break;
      parcalar.push(value);
      boyut += value.length;
      if (boyut >= OKUMA_SINIRI) { await okuyucu.cancel().catch(() => {}); break; }
    }
  } finally { okuyucu.releaseLock?.(); }
  return Buffer.concat(parcalar.map((p) => Buffer.from(p)));
}

/** JSON'daki token benzeri değerler (anahtar adına göre, derinlik 4). */
function tokenlariTopla(x, hedef, derinlik = 0) {
  if (!x || typeof x !== "object" || derinlik > 4) return;
  for (const [k, v] of Object.entries(x)) {
    if (typeof v === "string" && v.length >= 8 && TOKEN_ANAHTARI.test(k)) hedef.set(k, v);
    else if (v && typeof v === "object") tokenlariTopla(v, hedef, derinlik + 1);
  }
}

// ------------------------------------------------------------------ kayda yazmak

async function alanlariYaz(kasa, k, degisiklikler, { sirDegisti = false } = {}) {
  const fields = (k.data.fields || []).map((f) => ({ ...f }));
  for (const { etiket, deger, gizli = false } of degisiklikler) {
    const i = fields.findIndex((f) => kucuk(f.label) === kucuk(etiket));
    if (i >= 0) fields[i] = { ...fields[i], value: deger, ...(gizli ? { type: "secret", secret: true } : {}) };
    else fields.push({ label: etiket, value: deger, type: gizli ? "secret" : "text", secret: gizli });
  }
  await kasa.guncelle(k, { preview: k.preview, data: { ...k.data, fields }, sirDegisti });
}

/** "Her zaman" → kaydın izinlerine http ve bu sunucu. Yalnız ajanın yazabildiği kayıtta. */
async function izinEkle(kasa, k, desen) {
  if (!k.yazabilir) return { kaydedildi: false, neden: "kayıt ajana salt-okunur paylaşılmış (düzenleme izni verilmeli)" };
  const izin = new Set(izinler(k.data)); izin.add("http");
  const liste = izinliSunucular(k.data);
  if (!liste.includes(desen)) liste.push(desen);
  await alanlariYaz(kasa, k, [{ etiket: ALAN.IZIN, deger: [...izin].join(", ") }, { etiket: ALAN.SUNUCULAR, deger: liste.join(", ") }]);
  return { kaydedildi: true, desen };
}

const kaydeden = (makine) => `Claude bağlayıcısı kaydetti · ${makine} · ${new Date().toISOString().slice(0, 10)}`;

/** Yeni web hesabı → ajanın kasasında kayıt (sahibe düzenlenebilir paylaşılır). */
export async function webKaydiOlustur(kasa, { u, kullanici, parola, sormadan, makine = os.hostname() }) {
  const desen = desenOf(u);
  const fields = [
    { label: "Kullanıcı adı", value: kullanici, type: "text", secret: false },
    { label: "Parola", value: parola, type: "secret", secret: true },
    { label: "Giriş adresi", value: `${u.origin}${u.pathname}`, type: "url", secret: false },
    { label: ALAN.IZIN, value: sormadan ? "http" : "", type: "text", secret: false },
    { label: ALAN.SUNUCULAR, value: sormadan ? desen : "", type: "text", secret: false },
  ];
  const preview = { title: `Web — ${kullanici}@${desen}`, kind: "login", tags: [], description: kaydeden(makine) };
  return kasa.olustur({ preview, data: { fields, notes: "" } });
}

// ------------------------------------------------------------------ araçlar

/**
 * HTTP araçları. Oturumlar (çerez kutusu + tokenlar) bu nesnenin belleğinde yaşar.
 * deps: { insanaSor?({baslik, govde}), insandanGirdi?({baslik, govde, alan, kalici, kullaniciAlani}),
 *         fetch?, simdi? }  — yoksa kullanıcıya hiçbir şey sorulmaz (izin dışı → red, yeni hesap yok).
 */
export function httpAraclari(deps = {}) {
  const getir = deps.fetch || globalThis.fetch;
  const simdi = deps.simdi || Date.now;
  const oturumlar = new Map();

  const temizle = () => {
    const t = simdi();
    for (const [ad, o] of oturumlar) if (t - o.son > OTURUM_OMRU_MS) oturumlar.delete(ad);
  };

  function oturumAl(ad, k) {
    temizle();
    let o = oturumlar.get(ad);
    if (o && o.kayitId !== k.id) throw new Error(`"${ad}" oturumu başka bir kayda (“${o.baslik}”) bağlı — başka bir oturum adı verin`);
    if (!o) {
      if (oturumlar.size >= EN_COK_OTURUM) {
        const enEski = [...oturumlar.entries()].sort((a, b) => a[1].son - b[1].son)[0][0];
        oturumlar.delete(enEski);
      }
      o = { kayitId: k.id, baslik: k.preview?.title || k.id, kutu: new CerezKutusu({ simdi }), tokenlar: new Map(), son: simdi() };
      oturumlar.set(ad, o);
    }
    o.son = simdi();
    return o;
  }

  /** Hedef bu kayıt için izinli mi; değilse kullanıcıya sorar. k güncellenmiş olarak döner. */
  async function izinAl(kasa, k, u, yontem) {
    const d = httpIzinDurumu(k.data, u, kasa.ayar.asla);
    if (d.durum === "asla") throw new Error(`"${desenOf(u)}" bağlayıcının ASLA listesinde (${d.yasak}) — sır oraya gönderilmez`);
    if (d.durum === "izinli") return { k, izin: "izinli" };
    if (!deps.insanaSor) throw new Error(`"${desenOf(u)}" bu kaydın izinli sunucularında yok ve onay sorulamıyor`);
    const baslik = k.preview?.title || k.id;
    const yol = u.pathname.length > 60 ? u.pathname.slice(0, 57) + "…" : u.pathname;
    const yanit = await deps.insanaSor({
      baslik: "passWault: HTTP izni",
      govde: `Claude “${baslik}” kaydını şu istekte kullanmak istiyor:\n${yontem} ${u.origin}${yol}\n\n`
        + `Bu sunucu kaydın izinli listesinde yok. "Her zaman" seçerseniz kayda yazılır.`,
    });
    if (yanit === "her") {
      const r = await izinEkle(kasa, k, desenOf(u));
      return { k: r.kaydedildi ? await kasa.kayit(k.id) : k, izin: "her", ...(r.kaydedildi ? {} : { kaydedilemedi: r.neden }) };
    }
    if (yanit === "bir") return { k, izin: "bir" };
    throw new Error(`kullanıcı reddetti: “${baslik}” ${desenOf(u)} için kullanılmadı`);
  }

  /** Bu kayıt ve oturum için maskeleyici (hata iletileri, adresler, gövde). */
  function maskeleyici(k, o, ekSirlar = []) {
    const sirlar = [
      ...(k.data.fields || []).filter(gizliMi).map((f) => f.value),
      ...o.tokenlar.values(), ...o.kutu.degerler(), ...ekSirlar,
    ];
    const kullanici = alanBul(k.data, ...KULLANICI_ALANLARI)?.value;
    return (s) => maskele(s, sirlar, { kullanici });
  }

  /** İsteği atar; izinli/aynı sunucu yönlendirmelerini izler. */
  async function gonder(kasa, k, o, istek, ekSirlar = []) {
    const ilk = istek.u;
    let { u, yontem, basliklar, body } = istek;
    const yonlendirmeler = [];
    for (let adim = 0; ; adim++) {
      const h = { ...basliklar };
      const cerez = o.kutu.baslik(u);
      if (cerez && !h.cookie) h.cookie = cerez;
      let res;
      try {
        res = await getir(u.href, { method: yontem, headers: h, body, redirect: "manual", signal: AbortSignal.timeout(ZAMAN_ASIMI_MS) });
      } catch (e) {
        const neden = e?.cause?.code || e?.cause?.message || e?.message || String(e);
        throw new Error(maskeleyici(k, o, ekSirlar)(`${yontem} ${u.origin}${u.pathname} gönderilemedi: ${neden}`));
      }
      o.kutu.al(u, typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : []);
      for (const [ad, deger] of res.headers) if (TOKEN_BASLIKLARI.test(ad) && deger.length >= 8) o.tokenlar.set(ad, deger.replace(/^Bearer\s+/i, ""));

      const konum = res.headers.get("location");
      if (res.status >= 300 && res.status < 400 && konum && adim < EN_COK_YONLENDIRME) {
        let sonraki;
        try { sonraki = urlCoz(new URL(konum, u)); } catch { return { res, u, yonlendirmeler, durdu: "geçersiz yönlendirme" }; }
        const izinli = ayniSunucu(sonraki, ilk) || httpIzinDurumu(k.data, sonraki, kasa.ayar.asla).durum === "izinli";
        if (!izinli) return { res, u, yonlendirmeler, durdu: `yönlendirme izinli olmayan bir sunucuya (${desenOf(sonraki)}) — izlenmedi` };
        await res.body?.cancel().catch(() => {});
        yonlendirmeler.push(`${res.status} → ${sonraki.origin}${sonraki.pathname}`);
        if (res.status === 303 || ((res.status === 301 || res.status === 302) && yontem !== "GET" && yontem !== "HEAD")) {
          yontem = "GET"; body = undefined; delete basliklar["content-type"];
        }
        if (!ayniSunucu(sonraki, u)) { delete basliklar.authorization; delete basliklar.cookie; }
        u = sonraki;
        continue;
      }
      return { res, u, yonlendirmeler, durdu: null };
    }
  }

  /** Yanıtı Claude'a dönecek biçime getirir: tokenları oturuma alır, sırları maskeler. */
  async function yanitHazirla(k, o, sonuc, ek, { ekSirlar = [] } = {}) {
    const { res, u, yonlendirmeler, durdu } = sonuc;
    const ham = await govdeOku(res);
    const tur = res.headers.get("content-type") || "";
    let metin = null;
    if (!ham.length) metin = "";
    else if (METIN_TURU.test(tur) || !tur) metin = ham.toString("utf8");
    if (metin !== null && /json/i.test(tur)) { try { tokenlariTopla(JSON.parse(metin), o.tokenlar); } catch { /* JSON değil */ } }

    const m = maskeleyici(k, o, ekSirlar);
    const basliklar = {};
    for (const ad of ["content-type", "location", "www-authenticate", "content-length", "retry-after"]) {
      const v = res.headers.get(ad);
      if (v) basliklar[ad] = m(v);
    }
    const sonucNesnesi = {
      durum: res.status,
      basarili: res.status < 400,
      url: m(`${u.origin}${u.pathname}${u.search}`),
      ...(yonlendirmeler.length ? { yonlendirmeler: yonlendirmeler.map(m) } : {}),
      ...(durdu ? { yonlendirme_durdu: m(durdu) } : {}),
      basliklar,
      cerezler: o.kutu.adlar(),
      tokenlar: [...o.tokenlar.keys()],
      ...ek,
    };
    if (metin === null) Object.assign(sonucNesnesi, { govde: null, ikili: { tur, boyut: ham.length } });
    else {
      const maskeli = m(metin);
      Object.assign(sonucNesnesi, { govde: maskeli.slice(0, GOVDE_SINIRI), ...(maskeli.length > GOVDE_SINIRI || ham.length >= OKUMA_SINIRI ? { govde_kesildi: true } : {}) });
    }
    return sonucNesnesi;
  }

  /** http_giris: kaydın kimliğiyle giriş isteği; çerezler ve tokenlar oturumda kalır. */
  async function giris(kasa, girdi = {}) {
    let k = null;
    let yeniKayit = false;
    let girisUrl = girdi.url;

    if (girdi.kayit) {
      k = await kasa.kayit(await kasa.coz(girdi.kayit));
      girisUrl ||= alanBul(k.data, "Giriş adresi")?.value;
      if (!girisUrl) throw new Error(`url verilmedi ve “${k.preview?.title}” kaydında "Giriş adresi" yok`);
    } else {
      if (!girisUrl) throw new Error("kayit ya da url verilmeli");
      const u = urlCoz(girisUrl);
      const h = hedefOf(u);
      const adaylar = [];
      for (const o of await kasa.liste()) {
        let kk; try { kk = await kasa.kayit(o.id); } catch { continue; }
        if (!alanBul(kk.data, "Parola")?.value) continue;
        const adres = alanBul(kk.data, "Giriş adresi")?.value;
        let adresUyar = false;
        try { adresUyar = Boolean(adres) && ayniSunucu(urlCoz(adres), u); } catch { /* bozuk adres */ }
        if (adresUyar || (izinler(kk.data).has("http") && izinliSunucular(kk.data).some((d) => eslesir(d, h)))) adaylar.push(kk);
      }
      if (adaylar.length > 1) {
        throw new Error(`${desenOf(u)} için birden fazla kayıt var: ${adaylar.map((x) => `“${x.preview?.title}”`).join(", ")} — kayit ile belirtin`);
      }
      if (adaylar.length === 1) k = adaylar[0];
      else {
        // YENİ HESAP: kullanıcı pencereye girer, passWault'a kaydedilir (Claude görmez).
        if (httpIzinDurumu({ fields: [] }, u, kasa.ayar.asla).durum === "asla") {
          throw new Error(`"${desenOf(u)}" bağlayıcının ASLA listesinde — giriş yapılmaz`);
        }
        if (!deps.insandanGirdi) throw new Error(`${desenOf(u)} için passWault'ta kayıt yok (ve kullanıcıya sorulamıyor)`);
        const g = await deps.insandanGirdi({
          baslik: "passWault: yeni web hesabı",
          govde: `Claude şu adrese giriş yapmak istiyor:\n${u.origin}${u.pathname}\n\npassWault'ta bu sunucu için kayıt yok. `
            + `Girdiğiniz kullanıcı adı ve parola bu girişte kullanılır ve passWault'a kaydedilir; Claude görmez.\n\n`
            + `passWault ana parolanızı buraya GİRMEYİN.`,
          alan: "Parola", kalici: true, kullaniciAlani: "Kullanıcı adı",
        });
        if (!g) throw new Error(`kullanıcı vazgeçti: ${desenOf(u)} için hesap girilmedi`);
        const id = await webKaydiOlustur(kasa, { u, kullanici: g.kullanici, parola: g.deger, sormadan: g.sormadan });
        k = await kasa.kayit(id);
        yeniKayit = true;
      }
    }

    const yontem = girdi.yontem || "POST";
    const tarif = {
      url: girisUrl, yontem, basliklar: girdi.basliklar, json: girdi.json, form: girdi.form, govde: girdi.govde,
    };
    if (tarif.json === undefined && tarif.form === undefined && tarif.govde === undefined && yontem.toUpperCase() !== "GET") {
      tarif.json = { username: "{{kullanici}}", password: "{{parola}}" };
    }

    const ad = girdi.oturum || k.preview?.title || k.id;
    const mevcut = oturumlar.get(ad);
    if (mevcut && mevcut.kayitId !== k.id) throw new Error(`"${ad}" oturumu başka bir kayda (“${mevcut.baslik}”) bağlı — başka bir oturum adı verin`);

    // Yeni giriş = temiz oturum (token yok); izin alınana kadar var olan oturuma dokunulmaz.
    let kullanilan = new Set();
    let istek = istekHazirla(tarif, { veri: k.data, tokenlar: new Map() }, kullanilan);
    // Kullanıcının az önce pencereye girdiği hesap bu istek için onaylıdır.
    const iz = yeniKayit ? { k, izin: "yeni" } : await izinAl(kasa, k, istek.u, istek.yontem);
    k = iz.k;
    if (iz.izin === "her") { kullanilan = new Set(); istek = istekHazirla(tarif, { veri: k.data, tokenlar: new Map() }, kullanilan); }

    const o = oturumAl(ad, k);
    o.kutu = new CerezKutusu({ simdi });
    o.tokenlar = new Map();
    let sonuc = await gonder(kasa, k, o, istek);
    const ek = { kayit: { id: k.id, baslik: k.preview?.title }, oturum: ad, izin: iz.izin, ...(iz.kaydedilemedi ? { izin_kaydedilemedi: iz.kaydedilemedi } : {}) };
    if (yeniKayit) ek.yeni_kayit = true;
    const ekSirlar = [];

    // Yanlış parola kendini onarır: 401/403 ve parola kullanıldıysa doğrusu sorulur.
    if ((sonuc.res.status === 401 || sonuc.res.status === 403) && kullanilan.has("parola") && deps.insandanGirdi) {
      await sonuc.res.body?.cancel().catch(() => {});
      const kullanici = alanBul(k.data, ...KULLANICI_ALANLARI)?.value || "?";
      const g = await deps.insandanGirdi({
        baslik: "passWault: giriş reddedildi",
        govde: `${desenOf(istek.u)} “${kullanici}” girişini reddetti (HTTP ${sonuc.res.status}). Kayıttaki parola yanlış olabilir.\n\n`
          + `Doğru parolayı girerseniz giriş yeniden denenir; başarılı olursa “${k.preview?.title}” kaydı güncellenir. `
          + `Emin değilseniz İptal.\n\npassWault ana parolanızı buraya GİRMEYİN.`,
        alan: "Parola", kalici: false,
      });
      if (g) {
        ekSirlar.push(g.deger);
        o.kutu = new CerezKutusu({ simdi }); o.tokenlar = new Map();
        const yeniden = istekHazirla(tarif, { veri: k.data, tokenlar: o.tokenlar, parolaYerine: g.deger }, new Set());
        sonuc = await gonder(kasa, k, o, yeniden, ekSirlar);
        if (sonuc.res.status < 400) {
          if (k.yazabilir) { await alanlariYaz(kasa, k, [{ etiket: "Parola", deger: g.deger, gizli: true }], { sirDegisti: true }); ek.parola_guncellendi = true; }
          else { ek.parola_guncellendi = false; ek.parola_kaydedilemedi = "kayıt ajana salt-okunur paylaşılmış (düzenleme izni verilmeli)"; }
        } else ek.parola_guncellendi = false;
      } else ek.parola_soruldu = "kullanıcı vazgeçti";
    }

    return yanitHazirla(k, o, sonuc, ek, { ekSirlar });
  }

  /** http_istek: oturumun ya da kaydın kimliğiyle istek (yer tutucular kullanılabilir). */
  async function istekAt(kasa, girdi = {}) {
    if (!girdi.url) throw new Error("url gerekli");
    temizle();
    let k;
    let ad = girdi.oturum;
    if (ad) {
      const o = oturumlar.get(ad);
      if (!o) throw new Error(`"${ad}" adlı oturum yok — önce http_giris ile giriş yapın (oturumlar bağlayıcı yeniden başlayınca silinir)`);
      k = await kasa.kayit(o.kayitId);            // güncel izinler (paylaşım kaldırıldıysa burada düşer)
      if (girdi.kayit && (await kasa.coz(girdi.kayit)) !== k.id) throw new Error(`"${ad}" oturumu “${o.baslik}” kaydına bağlı; başka kayıt verilemez`);
    } else if (girdi.kayit) {
      k = await kasa.kayit(await kasa.coz(girdi.kayit));
      ad = k.preview?.title || k.id;
    } else {
      throw new Error("oturum ya da kayit verilmeli (sır gerektirmeyen istekler için Bash'te curl kullanın)");
    }
    const o = oturumAl(ad, k);
    const tarif = { url: girdi.url, yontem: girdi.yontem || "GET", basliklar: girdi.basliklar, json: girdi.json, form: girdi.form, govde: girdi.govde };
    let istek = istekHazirla(tarif, { veri: k.data, tokenlar: o.tokenlar }, new Set());
    const iz = await izinAl(kasa, k, istek.u, istek.yontem);
    k = iz.k;
    if (iz.izin === "her") istek = istekHazirla(tarif, { veri: k.data, tokenlar: o.tokenlar }, new Set());
    const sonuc = await gonder(kasa, k, o, istek);
    return yanitHazirla(k, o, sonuc, {
      kayit: { id: k.id, baslik: k.preview?.title }, oturum: ad, izin: iz.izin,
      ...(iz.kaydedilemedi ? { izin_kaydedilemedi: iz.kaydedilemedi } : {}),
    });
  }

  return { giris, istek: istekAt, oturumlar };
}
