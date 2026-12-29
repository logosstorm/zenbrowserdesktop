/**
 * Politika — bağlayıcının GÜVENLİK ÇEKİRDEĞİ. Hangi kayıt, hangi izinle, nereye kullanılır;
 * Claude'a ne gösterilir. Bütün araçlar kararlarını buradan alır.
 *
 * İlke: GİZLİ BİR DEĞER ARAÇ SONUÇLARINDA DÖNMEZ. Araç sonuçları yalnız
 * `guvenliGorunum` / `onizlemeGorunumu` ile üretilir; ikisi de gizli alanın değerini
 * hiç kopyalamaz (yalnız "dolu mu" bilgisini verir).
 *
 * TEK İSTİSNA: `kayit_degeri` (araclar.mjs → kayitDegeri). Test kullanıcısının parolasını
 * tarayıcıya ya da bir test betiğine yazmak gerekir; bunun için değer Claude'a verilir.
 * Yalnız kaydın "Ajan izni"nde `oku` varsa sormadan; yoksa kullanıcıya pencerede sorulur.
 * ASLA listesindeki sunuculara bağlı kayıtlar ve özel anahtarlar HİÇBİR koşulda verilmez
 * (`degerEngeli`).
 */

export const ALAN = {
  IZIN: "Ajan izni",                    // "ssh, http, komut, oku" (virgül/boşlukla)
  SUNUCULAR: "Ajan izinli sunucular",   // "test.ornek.com, *.staging.ornek.com, 10.0.0.5:8080"
};
export const IZINLER = ["ssh", "http", "komut", "oku"];
/** Sunucu listesi gerektiren izinler (sır bir sunucuya GİDER). `oku` ve `komut` gerektirmez. */
export const SUNUCULU_IZINLER = ["ssh", "http"];

/** passWault'un gizli saydığı alan (istemcilerle aynı kural: vault.js → isSecret). */
export const gizliMi = (f) => Boolean(f?.secret) || f?.type === "secret" || f?.type === "totp";

const alanBul = (veri, etiket) =>
  (veri?.fields || []).find((f) => String(f.label || "").trim().toLocaleLowerCase("tr-TR") === etiket.toLocaleLowerCase("tr-TR"));

const liste = (metin) => String(metin || "").split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);

/** Kaydın ajan izinleri: {"ssh","http","komut","oku"} alt kümesi. Alan yoksa BOŞ (hiçbir kullanım yok). */
export function izinler(veri) {
  return new Set(liste(alanBul(veri, ALAN.IZIN)?.value).map((x) => x.toLowerCase()).filter((x) => IZINLER.includes(x)));
}

export const izinliSunucular = (veri) => liste(alanBul(veri, ALAN.SUNUCULAR)?.value).map((x) => x.toLowerCase());

// ------------------------------------------------------------------ sunucu eşleştirme

/** "https://a.b:8443/x" | "a.b:8443" | "user@a.b" | "[::1]:22" → { host, port|null } */
export function hedefCoz(girdi) {
  let s = String(girdi || "").trim().toLowerCase();
  if (!s) throw new Error("hedef sunucu boş");
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(s)) {
    const u = new URL(s);
    const varsayilan = { "https:": "443", "http:": "80" }[u.protocol] || null;
    return { host: u.hostname.replace(/^\[|\]$/g, ""), port: u.port || varsayilan };
  }
  s = s.replace(/^[^@]*@/, "");                      // ssh kullanıcı@sunucu
  const v6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(s);
  if (v6) return { host: v6[1], port: v6[2] || null };
  const m = /^([^:/]+)(?::(\d+))?$/.exec(s);
  if (!m) throw new Error(`hedef sunucu çözülemedi: ${girdi}`);
  return { host: m[1], port: m[2] || null };
}

/**
 * Desen hedefle eşleşir mi?
 *   "ornek.com"        → yalnız ornek.com (her port)
 *   "ornek.com:8443"   → yalnız o port
 *   "*.ornek.com"      → alt alan adları (ornek.com'un KENDİSİ değil)
 *   "*"                → KABUL EDİLMEZ (her yere izin, izin listesinin anlamını yok eder)
 */
export function sunucuEslesir(desen, hedef) {
  const d = hedefCoz(desen);
  const h = typeof hedef === "string" ? hedefCoz(hedef) : hedef;
  if (d.host === "*") return false;
  if (d.port && d.port !== h.port) return false;
  if (d.host.startsWith("*.")) {
    const kok = d.host.slice(2);
    return h.host.endsWith("." + kok) && h.host.length > kok.length + 1;
  }
  return d.host === h.host;
}

/**
 * Sır bu hedefe gidebilir mi? Gidemezse NEDENİYLE birlikte hata fırlatır.
 * Sıra: kayıtta izin → genel asla listesi → kaydın izin listesi.
 */
export function kullanimDenetle({ veri, izin, hedef, asla = [] }) {
  if (!IZINLER.includes(izin)) throw new Error(`bilinmeyen izin: ${izin}`);
  if (!izinler(veri).has(izin)) {
    throw new Error(`bu kayıt "${izin}" kullanımına izin vermiyor — kayıtta "${ALAN.IZIN}" alanına "${izin}" eklenmeli (passWault'tan)`);
  }
  if (hedef === undefined) return;
  const h = hedefCoz(hedef);
  const yasak = asla.find((d) => sunucuEslesir(d, h));
  if (yasak) throw new Error(`"${h.host}${h.port ? ":" + h.port : ""}" bağlayıcının ASLA listesinde (${yasak}) — sır oraya gönderilmez`);
  const desenler = izinliSunucular(veri);
  if (!desenler.length) throw new Error(`kayıtta "${ALAN.SUNUCULAR}" boş — sırrın gidebileceği sunucular passWault'ta yazılmalı`);
  if (!desenler.some((d) => sunucuEslesir(d, h))) {
    throw new Error(`"${h.host}${h.port ? ":" + h.port : ""}" bu kaydın izinli sunucularında yok (${desenler.join(", ")})`);
  }
}

/** Kayda yazılmak istenen izin listesi asla listesiyle çakışıyor mu? (oluşturma/güncelleme) */
export function izinListesiDenetle(desenler, asla = []) {
  // Deseni temsil eden somut bir hedef: "*.ornek.com" → "z.ornek.com" (port korunur).
  const temsil = (p) => {
    const { host, port } = hedefCoz(p);
    return { host: host.startsWith("*.") ? "z." + host.slice(2) : host, port };
  };
  for (const d of desenler) {
    if (hedefCoz(d).host === "*") throw new Error(`"*" izin listesinde kullanılamaz — sunucuları tek tek yazın`);
    for (const y of asla) {
      // İki yönde: asla deseni izinli deseni kapsıyor mu, ya da izinli desen asla desenini mi?
      if (sunucuEslesir(y, temsil(d)) || sunucuEslesir(d, temsil(y))) {
        throw new Error(`"${d}" bağlayıcının ASLA listesindeki "${y}" ile çakışıyor`);
      }
    }
  }
}

// ------------------------------------------------------------------ değer okuma (kayit_degeri)

/** PEM / OpenSSH özel anahtarı mı? Bunlar Claude'a hiçbir koşulda verilmez (askpass ile kullanılır). */
export const ozelAnahtarMi = (deger) => /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(String(deger || ""));

/** Kaydın bağlı olduğu sunucular: izinli sunucular + adres alanları (Giriş adresi, url tipi). */
function kayitSunuculari(veri) {
  const sonuc = izinliSunucular(veri).map((d) => ({ kaynak: d }));
  for (const f of veri?.fields || []) {
    if (gizliMi(f) || !f.value) continue;
    const adresAlani = f.type === "url" || /adres|url|sunucu|host/i.test(String(f.label || ""));
    if (!adresAlani) continue;
    for (const parca of String(f.value).split(/[\s,;]+/).filter(Boolean)) {
      try { hedefCoz(parca); sonuc.push({ kaynak: parca }); } catch { /* adres değil */ }
    }
  }
  return sonuc;
}

/**
 * Bu kaydın değeri Claude'a HİÇBİR koşulda verilemez mi? Verilemezse nedeni (metin), yoksa null.
 * İzin ya da kullanıcı onayı bunu AŞMAZ: ASLA listesi "bu sunucuların sırrı modele girmez" demektir.
 */
export function degerEngeli(veri, asla = []) {
  // Desenin somut bir temsilcisi: "*.ornek.com" → "z.ornek.com" (izinListesiDenetle ile aynı).
  const temsil = (d) => { const { host, port } = hedefCoz(d); return { host: host.startsWith("*.") ? "z." + host.slice(2) : host, port }; };
  for (const s of kayitSunuculari(veri)) {
    const yasak = asla.find((y) => sunucuEslesir(y, temsil(s.kaynak)) || sunucuEslesir(s.kaynak, temsil(y)));
    if (yasak) return `kayıt ASLA listesindeki bir sunucuya bağlı (${s.kaynak} ↔ ${yasak}) — bu kaydın değeri Claude'a verilmez`;
  }
  return null;
}

// ------------------------------------------------------------------ Claude'a dönen görünümler

/** Liste satırı: yalnız önizleme (başlık, tür, açıklama) — alan değeri YOK. */
export function onizlemeGorunumu(k) {
  return {
    id: k.id,
    baslik: k.preview?.title || "(başlıksız)",
    tur: k.preview?.kind || "custom",
    aciklama: k.preview?.description || "",
    sahip: k.sahip,
    benim: k.benim,
    yazabilir: k.yazabilir,
  };
}

/**
 * Ayrıntı: gizli alanların DEĞERİ YOK, yalnız "dolu" bilgisi. Notlar da döndürülmez
 * (serbest metindir; içine parola yazılmış olabilir) — yalnız var olup olmadığı.
 */
export function guvenliGorunum(k) {
  const veri = k.data || { fields: [] };
  return {
    ...onizlemeGorunumu(k),
    alanlar: (veri.fields || []).map((f) => (gizliMi(f)
      ? { etiket: f.label || "", tip: f.type || "secret", gizli: true, dolu: Boolean(f.value) }
      : { etiket: f.label || "", tip: f.type || "text", deger: f.value ?? "" })),
    izinler: [...izinler(veri)],
    izinli_sunucular: izinliSunucular(veri),
    not_var: Boolean(veri.notes && String(veri.notes).trim()),
  };
}

// ------------------------------------------------------------------ maskeleme

/**
 * Çıktıdaki sırları `••••` ile değiştirir: düz hâli, URL kodlanmış hâli, base64 hâli ve
 * "kullanıcı:parola" base64'ü (HTTP Basic). EN İYİ ÇABADIR: sırrı başka biçime dönüştüren
 * bir komut maskeyi atlatabilir; asıl güvence izin listesi ve kullanıcı onayıdır.
 */
export function maskele(metin, sirlar, { kullanici } = {}) {
  let s = String(metin ?? "");
  const bicimler = new Set();
  for (const sir of sirlar) {
    const v = String(sir ?? "");
    if (v.length < 4) continue;                       // kısa değerleri maskelemek metni bozar
    bicimler.add(v);
    bicimler.add(encodeURIComponent(v));
    bicimler.add(JSON.stringify(v).slice(1, -1));      // JSON gövdesinde kaçışlı hâli (", \, satır sonu)
    bicimler.add(new URLSearchParams({ x: v }).toString().slice(2));   // form gövdesi (boşluk → +)
    bicimler.add(Buffer.from(v).toString("base64").replace(/=+$/, ""));
    if (kullanici) bicimler.add(Buffer.from(`${kullanici}:${v}`).toString("base64").replace(/=+$/, ""));
    // Çok satırlı sırlar (anahtar) satır satır da geçebilir.
    for (const satir of v.split("\n")) if (satir.trim().length >= 16) bicimler.add(satir.trim());
  }
  // Uzundan kısaya: bir sırrın içindeki daha kısa bir sır önce değiştirilip uzun olanı bozmasın.
  for (const b of [...bicimler].sort((a, z) => z.length - a.length)) s = s.split(b).join("••••");
  return s;
}
