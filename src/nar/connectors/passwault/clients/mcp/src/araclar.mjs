/**
 * Araçlar — MCP'den bağımsız SAF fonksiyonlar (testler gerçek passWault'a karşı çağırır).
 *
 * Her sonuç `politika.mjs`'in görünümlerinden geçer: gizli alan değeri sonuçlarda yoktur.
 * Tek istisna `kayitDegeri` (test kullanıcısının parolası; bkz. politika.mjs başı).
 */
import {
  ALAN, IZINLER, SUNUCULU_IZINLER, degerEngeli, gizliMi, guvenliGorunum, izinler, izinListesiDenetle,
  onizlemeGorunumu, ozelAnahtarMi,
} from "./politika.mjs";
import { parolaUret } from "./sifre.mjs";
import { disKaynaklariCoz, disKaynaklariDenetle, kuruAlanlar } from "./dis-kaynak.mjs";

const kucuk = (s) => String(s || "").trim().toLocaleLowerCase("tr-TR");
const POLITIKA_ALANLARI = new Set([kucuk(ALAN.IZIN), kucuk(ALAN.SUNUCULAR)]);
const TIPLER = new Set(["text", "secret", "url", "multiline", "email", "date"]);

// ------------------------------------------------------------------ okuma

export async function kayitlariListele(kasa, { arama } = {}) {
  const q = kucuk(arama);
  const hepsi = await kasa.liste();
  const secili = q
    ? hepsi.filter((k) => kucuk(k.preview?.title).includes(q) || kucuk(k.preview?.description).includes(q))
    : hepsi;
  return { sayi: secili.length, kayitlar: secili.map(onizlemeGorunumu) };
}

export async function kayitAyrinti(kasa, { kayit }) {
  return guvenliGorunum(await kasa.kayit(await kasa.coz(kayit)));
}

// ------------------------------------------------------------------ yazma

/**
 * Alan girdilerini kayıt alanlarına uygular.
 * Girdi: { etiket, deger? | uret?: {uzunluk?, semboller?}, gizli?, tip?, sil? }
 * POLİTİKA ALANLARI ("Ajan izni", "Ajan izinli sunucular") buradan YAZILAMAZ: onları
 * yalnız kullanıcı passWault'ta değiştirir (yoksa bir talimat izin listesini genişletip
 * sırrı başka yere yollatabilirdi).
 */
export function alanlariUygula(girdiler, mevcut = []) {
  const fields = mevcut.map((f) => ({ ...f }));
  let sirDegisti = false;
  for (const g of girdiler || []) {
    const etiket = String(g?.etiket || "").trim();
    if (!etiket) throw new Error("her alanın bir etiketi olmalı");
    if (POLITIKA_ALANLARI.has(kucuk(etiket))) {
      throw new Error(`"${etiket}" bir izin alanıdır; araçla yazılamaz. Kayıt oluştururken ajan_izni/izinli_sunucular verin; yeni bir sunucu için doğrudan http_giris/http_istek (ya da ssh) çağırın — kullanıcıya bir pencerede sorulur`);
    }
    const i = fields.findIndex((f) => kucuk(f.label) === kucuk(etiket));

    if (g.sil) {
      if (i < 0) throw new Error(`silinecek "${etiket}" alanı yok`);
      if (gizliMi(fields[i])) sirDegisti = true;
      fields.splice(i, 1);
      continue;
    }
    if (g.deger === undefined && !g.uret) throw new Error(`"${etiket}" için deger, uret, dosyadan ya da sor verilmeli`);
    if (g.deger !== undefined && g.uret) throw new Error(`"${etiket}": deger ve uret birlikte verilemez`);
    if (g.tip !== undefined && !TIPLER.has(g.tip)) throw new Error(`"${etiket}": bilinmeyen tip ${g.tip}`);

    const deger = g.uret ? parolaUret(g.uret === true ? {} : g.uret) : String(g.deger);
    const onceki = i >= 0 ? fields[i] : null;
    const gizli = g.gizli ?? (g.uret ? true : onceki ? gizliMi(onceki) : false);
    const cokSatir = deger.includes("\n");
    const tip = g.tip ?? (cokSatir ? "multiline" : gizli ? "secret" : (onceki?.type && onceki.type !== "secret" ? onceki.type : "text"));
    const yeni = { label: etiket, value: deger, type: tip, secret: Boolean(gizli) };
    if (gizli && (!onceki || onceki.value !== deger)) sirDegisti = true;
    if (i >= 0) fields[i] = yeni; else fields.push(yeni);
  }
  return { fields, sirDegisti };
}

/**
 * deps (yalnız dosyadan/sor için): { insanaEvetHayir, insandanGirdi, dosyaOku? } — bkz. dis-kaynak.mjs.
 */
export async function kayitOlustur(kasa, girdi, deps = {}) {
  const baslik = String(girdi?.baslik || "").trim();
  if (!baslik) throw new Error("başlık gerekli");
  const ajanIzni = (girdi.ajan_izni || []).map((x) => String(x).toLowerCase());
  for (const x of ajanIzni) if (!IZINLER.includes(x)) throw new Error(`bilinmeyen ajan izni: ${x} (${IZINLER.join(", ")})`);
  const sunucular = (girdi.izinli_sunucular || []).map((x) => String(x).trim().toLowerCase()).filter(Boolean);
  if (ajanIzni.some((x) => SUNUCULU_IZINLER.includes(x)) && !sunucular.length) {
    throw new Error(`${SUNUCULU_IZINLER.join("/")} izni verilen kayıtta izinli_sunucular da belirtilmeli`);
  }
  izinListesiDenetle(sunucular, kasa.ayar.asla);
  disKaynaklariDenetle(girdi.alanlar);
  alanlariUygula(kuruAlanlar(girdi.alanlar), []);          // geçersiz girdi pencereden ÖNCE reddedilir

  // dosyadan/sor varsa istenen izin, kullanıcının onayladığı pencerede yazılı durur (dis-kaynak.mjs).
  const { alanlar, disKaynak } = await disKaynaklariCoz(girdi.alanlar, deps, { baslik, ajanIzni, sunucular });
  const { fields } = alanlariUygula(alanlar, []);
  if (ajanIzni.length) fields.push({ label: ALAN.IZIN, value: ajanIzni.join(", "), type: "text", secret: false });
  if (sunucular.length) fields.push({ label: ALAN.SUNUCULAR, value: sunucular.join(", "), type: "text", secret: false });

  const preview = { title: baslik, kind: girdi.tur || "login", tags: [], description: String(girdi.aciklama || "") };
  const id = await kasa.olustur({ preview, data: { fields, notes: "" } });
  return {
    ...guvenliGorunum(await kasa.kayit(id)),
    paylasildi: `${kasa.ayar.sahip.kullanici} (düzenleyebilir)`,
    ...(disKaynak.length ? { dis_kaynak: disKaynak } : {}),
  };
}

export async function kayitGuncelle(kasa, girdi, deps = {}) {
  const k = await kasa.kayit(await kasa.coz(girdi?.kayit));
  if (!k.yazabilir) {
    throw new Error("bu kayıt ajana SALT-OKUNUR paylaşılmış — değiştirmek için sahibi passWault'ta düzenleme izni vermeli");
  }
  disKaynaklariDenetle(girdi.alanlar);
  alanlariUygula(kuruAlanlar(girdi.alanlar), k.data.fields || []);
  const { alanlar, disKaynak } = await disKaynaklariCoz(girdi.alanlar, deps, { baslik: k.preview?.title || "" });
  const { fields, sirDegisti } = alanlariUygula(alanlar, k.data.fields || []);
  const preview = {
    ...k.preview,
    ...(girdi.baslik !== undefined ? { title: String(girdi.baslik).trim() || k.preview.title } : {}),
    ...(girdi.aciklama !== undefined ? { description: String(girdi.aciklama) } : {}),
  };
  await kasa.guncelle(k, { preview, data: { ...k.data, fields }, sirDegisti });
  return { ...guvenliGorunum(await kasa.kayit(k.id)), ...(disKaynak.length ? { dis_kaynak: disKaynak } : {}) };
}

// ------------------------------------------------------------------ değer okuma (TEK istisna)

/** Kaydın "Ajan izni"ne bir izin ekler (yalnız ajanın yazabildiği kayıtta). */
async function izinEkle(kasa, k, yeni) {
  if (!k.yazabilir) return "kayıt ajana salt-okunur paylaşılmış (düzenleme izni verilmeli)";
  const izin = izinler(k.data); izin.add(yeni);
  const fields = (k.data.fields || []).map((f) => ({ ...f }));
  const i = fields.findIndex((f) => kucuk(f.label) === kucuk(ALAN.IZIN));
  const deger = [...izin].join(", ");
  if (i >= 0) fields[i] = { ...fields[i], value: deger };
  else fields.push({ label: ALAN.IZIN, value: deger, type: "text", secret: false });
  await kasa.guncelle(k, { preview: k.preview, data: { ...k.data, fields }, sirDegisti: false });
  return null;
}

/**
 * Gizli alanın DEĞERİNİ Claude'a verir — test kullanıcısının parolasını tarayıcıya ya da bir
 * test betiğine yazmak için. Sıra:
 *   1. ASLA listesindeki sunuculara bağlı kayıt ve özel anahtar → HİÇBİR koşulda verilmez.
 *   2. "Ajan izni"nde `oku` varsa → sormadan verilir.
 *   3. Yoksa ekrandaki kullanıcıya sorulur: bu sefer / her zaman (kayda `oku` yazılır) / reddet.
 * deps: { insanaSor?({baslik, govde}) } — yoksa izinsiz kayıtta hata.
 */
export async function kayitDegeri(kasa, girdi, deps = {}) {
  const k = await kasa.kayit(await kasa.coz(girdi?.kayit));
  const baslik = k.preview?.title || k.id;
  const alanlar = k.data?.fields || [];
  const gizliler = alanlar.filter((f) => gizliMi(f) && !POLITIKA_ALANLARI.has(kucuk(f.label)));

  let secili;
  if (girdi.alan !== undefined) {
    const f = gizliler.find((x) => kucuk(x.label) === kucuk(girdi.alan));
    if (!f) {
      if (alanlar.some((x) => kucuk(x.label) === kucuk(girdi.alan))) {
        throw new Error(`"${girdi.alan}" gizli bir alan değil — değeri kayit_ayrinti'de zaten görünür`);
      }
      throw new Error(`“${baslik}” kaydında "${girdi.alan}" adlı gizli alan yok (gizli alanlar: ${gizliler.map((x) => x.label).join(", ") || "yok"})`);
    }
    if (ozelAnahtarMi(f.value)) throw new Error(`“${f.label}” bir özel anahtar — değeri Claude'a verilmez; ssh + passwault-askpass ile kullanın`);
    if (!f.value) throw new Error(`“${baslik}” kaydının "${f.label}" alanı boş`);
    secili = [f];
  } else {
    // Alan verilmezse dolu gizli alanların hepsi — özel anahtarlar SESSİZCE değil, adıyla atlanır.
    secili = gizliler.filter((f) => f.value && !ozelAnahtarMi(f.value));
    if (!secili.length) throw new Error(`“${baslik}” kaydında verilebilecek dolu gizli alan yok`);
  }
  const atlanan = girdi.alan === undefined ? gizliler.filter((f) => ozelAnahtarMi(f.value)).map((f) => f.label) : [];

  const engel = degerEngeli(k.data, kasa.ayar.asla);
  if (engel) throw new Error(engel);

  let izin = "izinli";
  let kaydedilemedi = null;
  if (!izinler(k.data).has("oku")) {
    if (!deps.insanaSor) throw new Error(`“${baslik}” kaydında "oku" izni yok ve kullanıcıya sorulamıyor`);
    const etiketler = secili.map((f) => `“${f.label}”`).join(", ");
    const yanit = await deps.insanaSor({
      baslik: "passWault: değeri Claude'a göster",
      govde: `Claude “${baslik}” kaydının ${etiketler} değerini GÖRMEK istiyor (ör. test kullanıcısıyla tarayıcıdan giriş için). `
        + `Değer konuşmaya yazılır.\n\nYalnız test hesabıysa onaylayın. "Her zaman" seçerseniz kayda "oku" izni yazılır.`,
    });
    if (yanit !== "bir" && yanit !== "her") throw new Error(`kullanıcı reddetti: “${baslik}” kaydının değeri verilmedi`);
    izin = yanit;
    if (yanit === "her") kaydedilemedi = await izinEkle(kasa, k, "oku");
  }

  return {
    id: k.id,
    baslik,
    degerler: secili.map((f) => ({ etiket: f.label, deger: f.value })),
    izin,
    ...(kaydedilemedi ? { kaydedilemedi } : {}),
    ...(atlanan.length ? { atlanan: atlanan.map((e) => `${e} (özel anahtar — verilmez)`) } : {}),
  };
}
