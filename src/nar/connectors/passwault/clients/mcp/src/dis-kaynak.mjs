/**
 * Dış kaynaklı sırlar — değeri Claude'un GÖRMEDİĞİ, bağlayıcının kendisinin aldığı sırlar.
 *
 * Sorun: bir oturum diskte bir sır oluşturduğunda (ssh-keygen, bir aracın yazdığı token
 * dosyası) onu passWault'a koymanın tek yolu içeriği okuyup `deger` olarak vermekti. O zaman
 * sır konuşma geçmişine yazılır; Claude bunu (doğru olarak) reddeder.
 *
 * Çözüm: değeri bağlayıcı alır, Claude yalnız YOLU ya da etiketi verir:
 *   dosyadan  → bağlayıcı dosyayı okur (kullanıcı pencerede dosya listesini onaylar)
 *   sor       → kullanıcı değeri bir pencereye girer
 *   ssh_anahtari_kaydet → özel anahtar dosyası, öteki SSH kayıtlarıyla aynı biçimde
 *
 * Kurallar:
 *   - Bu yollarla gelen alan HER ZAMAN gizlidir (açık alan kayit_ayrinti'de Claude'a görünürdü).
 *   - Bu yollarla gelen sırra Claude izni TEK BAŞINA veremez: izin listesini sessizce yazsaydı,
 *     okuduğu herhangi bir dosyayı bir http isteğiyle dışarı taşıyabilirdi. İzin (ajan_izni +
 *     izinli_sunucular) istenirse kullanıcının zaten gördüğü onay penceresinde YAZILI durur:
 *     kullanıcı "şu dosya → şu sunuculara gidebilir"i birlikte onaylar. Sonradan gereken yeni
 *     sunucu için kullanım anında sorulur (http.mjs / askpass.mjs: bu sefer / her zaman).
 *   - Hiçbir şey kullanıcı onaylamadan yazılmaz; reddederse kayıt oluşmaz.
 */
import { readFile, realpath, stat } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { ALAN, guvenliGorunum } from "./politika.mjs";
import { anahtarBilgisi, anahtarKaydiOlustur, kayittaAnahtar, tumKayitlar } from "./askpass.mjs";
import { configEslesmeleri, configSunuculari, geriYuklemeNotu } from "../../../scripts/ssh-ice-aktarim.mjs";

const SINIR = 64 * 1024;
const kucuk = (s) => String(s || "").trim().toLocaleLowerCase("tr-TR");
const POLITIKA_ALANLARI = new Set([kucuk(ALAN.IZIN), kucuk(ALAN.SUNUCULAR)]);
const evYolu = (p) => path.resolve(String(p || "").replace(/^~(?=\/|$)/, os.homedir()));
const kisaYol = (p) => (p.startsWith(os.homedir() + "/") ? "~" + p.slice(os.homedir().length) : p);
const UYARI = "(Değer Claude'a gösterilmez. passWault ana parolanızı buraya girmeyin.)";

/** Bir alan girdisi dış kaynaklı mı? */
export const disKaynakli = (g) => g?.dosyadan !== undefined || Boolean(g?.sor);

/**
 * Sırrı taşıyan metin dosyasını okur. Sembolik bağ çözülür; onay penceresinde GERÇEK yol görünür.
 * Tek satırlık dosyanın (token) sonundaki satır sonu değere girmez; çok satırlı içerik aynen kalır.
 */
export async function dosyaOku(yol) {
  if (!String(yol || "").trim()) throw new Error("dosya yolu boş");
  const tam = evYolu(yol);
  let gercek;
  try { gercek = await realpath(tam); } catch { throw new Error(`dosya yok ya da okunamıyor: ${kisaYol(tam)}`); }
  const st = await stat(gercek);
  if (!st.isFile()) throw new Error(`düzenli bir dosya değil: ${kisaYol(gercek)}`);
  if (st.size === 0) throw new Error(`dosya boş: ${kisaYol(gercek)}`);
  if (st.size > SINIR) throw new Error(`dosya çok büyük (${st.size} bayt; sınır 64 KiB): ${kisaYol(gercek)}`);
  let buf;
  try { buf = await readFile(gercek); } catch (e) { throw new Error(`dosya okunamadı: ${kisaYol(gercek)} (${e.code || e.message})`); }
  let metin;
  try {
    if (buf.includes(0)) throw new Error();
    metin = new TextDecoder("utf-8", { fatal: true }).decode(buf);
  } catch { throw new Error(`metin dosyası değil (ikili içerik desteklenmiyor): ${kisaYol(gercek)}`); }
  const tek = metin.replace(/\r?\n$/, "");
  return { yol: gercek, kisa: kisaYol(gercek), deger: tek.includes("\n") ? metin : tek };
}

/** Kayda yazılacak alanlar dış kaynak içeriyorsa önce yapısal denetim (pencereden ÖNCE). */
export function disKaynaklariDenetle(alanlar) {
  for (const g of alanlar || []) {
    const kaynak = ["deger", "uret", "dosyadan", "sor"].filter((k) => g?.[k] !== undefined && g?.[k] !== false);
    if (kaynak.length > 1) throw new Error(`"${g.etiket}": ${kaynak.join(" ve ")} birlikte verilemez`);
    if (!disKaynakli(g)) continue;
    if (g.sil) throw new Error(`"${g.etiket}": sil ile dosyadan/sor birlikte verilemez`);
    if (g.gizli === false) {
      throw new Error(`"${g.etiket}": dosyadan/sor ile gelen değer GİZLİ alan olmalı (açık alanın değeri size görünürdü)`);
    }
    if (POLITIKA_ALANLARI.has(kucuk(g.etiket))) {
      throw new Error(`"${g.etiket}" bir izin alanıdır; araçla yazılamaz — ajan_izni/izinli_sunucular verin ya da kullanım anında sorulsun`);
    }
  }
}

/**
 * dosyadan/sor alanlarının değerini alır (kullanıcı onaylar ya da girer).
 * Dönüş: { alanlar: deger'i doldurulmuş girdiler, disKaynak: ["Etiket ← ~/yol", ...] }
 * Kullanıcı reddeder/vazgeçerse HATA atılır: çağıran hiçbir şey yazmaz.
 */
export async function disKaynaklariCoz(alanlar, deps = {}, { baslik, ajanIzni = [], sunucular = [] }) {
  const liste = alanlar || [];
  disKaynaklariDenetle(liste);
  const dosyali = liste.filter((g) => g?.dosyadan !== undefined);
  const sorulan = liste.filter((g) => g?.sor && g?.dosyadan === undefined);
  if (!dosyali.length && !sorulan.length) return { alanlar: liste, disKaynak: [] };
  // İstenen kullanım izni pencerede yazılı durur: onay, kaynağı VE gideceği yeri kapsar.
  const kullanim = ajanIzni.filter((x) => x !== "oku");
  const izinMetni = ajanIzni.length
    ? "\n\nAyrıca " + [
      kullanim.length ? `Claude bu kaydı ${kullanim.join(", ")} ile `
        + (sunucular.length ? `şu sunucularda kullanabilecek: ${sunucular.join(", ")}` : "kullanabilecek") : "",
      ajanIzni.includes("oku") ? "Claude bu değeri GÖREBİLECEK (oku izni: değer konuşmaya yazılabilir)" : "",
    ].filter(Boolean).join("; ") + ". Onaylarsanız bu izin kayda yazılır."
    : "";

  // Önce bütün dosyalar okunur: bir yol hatalıysa kullanıcıya hiç sorulmaz.
  const oku = deps.dosyaOku || dosyaOku;
  const okunan = [];
  for (const g of dosyali) okunan.push({ g, d: await oku(g.dosyadan) });

  if (okunan.length) {
    if (!deps.insanaEvetHayir) throw new Error("onay penceresi kullanılamıyor — dosyadan kayıt yapılamaz");
    const evet = await deps.insanaEvetHayir({
      baslik: "passWault: dosyadan gizli alan",
      govde: `Claude “${baslik}” kaydına şu dosyaların İÇERİĞİNİ gizli alan olarak yazmak istiyor:\n`
        + okunan.map(({ g, d }) => `• ${g.etiket} ← ${d.kisa}`).join("\n")
        + "\n\nİçerik Claude'a gösterilmez; kayıt size düzenlenebilir paylaşılır." + izinMetni,
      evet: "Kaydet", hayir: "Reddet",
    });
    if (!evet) throw new Error("kullanıcı dosyadan kaydı reddetti — hiçbir şey yazılmadı");
  }

  const degerler = new Map(okunan.map(({ g, d }) => [g, d.deger]));
  for (const g of sorulan) {
    if (!deps.insandanGirdi) throw new Error("giriş penceresi kullanılamıyor — sor ile kayıt yapılamaz");
    const r = await deps.insandanGirdi({
      baslik: `passWault: ${g.etiket}`,
      // Dosya penceresi izni zaten gösterdiyse tekrarlanmaz.
      govde: `Claude “${baslik}” kaydının “${g.etiket}” alanı için değeri sizden istiyor.${okunan.length ? "" : izinMetni}\n${UYARI}`,
      alan: g.etiket,
      kalici: false,
    });
    if (!r) throw new Error(`kullanıcı “${g.etiket}” değerini girmedi — hiçbir şey yazılmadı`);
    degerler.set(g, r.deger);
  }

  return {
    alanlar: liste.map((g) => (degerler.has(g)
      ? { etiket: g.etiket, deger: degerler.get(g), gizli: true, ...(g.tip ? { tip: g.tip } : {}) }
      : g)),
    disKaynak: [
      ...okunan.map(({ g, d }) => `${g.etiket} ← ${d.kisa}`),
      ...sorulan.map((g) => `${g.etiket} ← kullanıcı girdi`),
    ],
  };
}

/** Değerleri yer tutucuyla değiştirilmiş kopya: pencereden ÖNCE kuru doğrulama için. */
export const kuruAlanlar = (alanlar) => (alanlar || []).map((g) => (disKaynakli(g)
  ? { etiket: g.etiket, deger: "x", gizli: true, ...(g.tip ? { tip: g.tip } : {}) }
  : g));

// ------------------------------------------------------------------ SSH anahtarı

/** Özel anahtar parolalı mı? (OpenSSH biçiminde şifre adı, PEM'de başlık) */
export function anahtarSifreli(ozel) {
  if (/Proc-Type:\s*4,ENCRYPTED|BEGIN ENCRYPTED PRIVATE KEY/.test(ozel)) return true;
  const m = /-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]*?)-----END OPENSSH PRIVATE KEY-----/.exec(ozel);
  if (!m) return false;
  const b = Buffer.from(m[1].replace(/\s+/g, ""), "base64");
  const SIHIR = "openssh-key-v1\0";
  if (b.length < SIHIR.length + 4 || b.subarray(0, SIHIR.length).toString("latin1") !== SIHIR) return false;
  const n = b.readUInt32BE(SIHIR.length);
  return b.subarray(SIHIR.length + 4, SIHIR.length + 4 + n).toString("latin1") !== "none";
}

async function sshConfig(yol) {
  const sshDir = path.join(os.homedir(), ".ssh");
  let metin = "";
  try { metin = await readFile(yol || path.join(sshDir, "config"), "utf8"); } catch { /* config yok */ }
  return { eslesme: configEslesmeleri(metin, sshDir), sunucular: configSunuculari(metin, sshDir) };
}

/**
 * Diskteki SSH özel anahtarı → içe aktarım betiğiyle aynı biçimde kayıt (sahibe düzenlenebilir).
 * Anahtar zaten erişilebilen bir kayıttaysa yeni kayıt açılmaz.
 */
export async function sshAnahtariKaydet(kasa, girdi = {}, deps = {}) {
  const okunan = await (deps.dosyaOku || dosyaOku)(girdi.dosya);
  const bilgi = await anahtarBilgisi(okunan.yol);
  if (!bilgi) {
    throw new Error(`özel anahtar değil: ${okunan.kisa}${okunan.yol.endsWith(".pub") ? " (.pub açık anahtardır; özel anahtar dosyasını verin)" : ""}`);
  }
  const mevcut = (await tumKayitlar(kasa)).find((k) => kayittaAnahtar(k.data, bilgi));
  if (mevcut) return { zaten_kayitli: true, ...guvenliGorunum(mevcut) };

  const sifreli = anahtarSifreli(bilgi.ozel);
  if (girdi.parola === "sor" && !sifreli) throw new Error(`${kisaYol(bilgi.yol)} parolasız; parola: "sor" gereksiz`);
  const parolaSor = sifreli && girdi.parola !== "yok";

  const { eslesme, sunucular } = await sshConfig(deps.sshConfigYolu);
  const yerler = eslesme[bilgi.yol] || [];
  const yer = yerler.length ? yerler.join("; ")
    : (String(girdi.kullanildigi_yer || "").trim() || "~/.ssh/config'te yok (ssh -i ile kullanılıyor olabilir)");
  const ozet = `${kisaYol(bilgi.yol)}${bilgi.iz ? " (" + bilgi.iz + ")" : ""}`;
  const izinNotu = "Claude anahtarı bir sunucuda ilk kullandığında size ayrıca sorulur (bu sefer / her zaman).";

  let anahtarParolasi = null;
  if (parolaSor) {
    if (!deps.insandanGirdi) throw new Error("giriş penceresi kullanılamıyor — anahtar kaydedilmedi");
    const g = await deps.insandanGirdi({
      baslik: "passWault: SSH anahtarı kaydı",
      govde: `Claude ${ozet} anahtarını passWault'a kaydetmek istiyor. Anahtar parolalı.\n`
        + `Parolasını girin: anahtar ve parolası passWault'a KAYDEDİLECEK. ${izinNotu}\n${UYARI}`,
      alan: "Anahtar parolası",
      kalici: false,
    });
    if (!g) throw new Error("kullanıcı vazgeçti — anahtar kaydedilmedi");
    anahtarParolasi = g.deger;
  } else {
    if (!deps.insanaEvetHayir) throw new Error("onay penceresi kullanılamıyor — anahtar kaydedilmedi");
    const evet = await deps.insanaEvetHayir({
      baslik: "passWault: SSH anahtarı kaydı",
      govde: `Claude ${ozet} anahtarını passWault'a kaydetmek istiyor.`
        + (sifreli ? "\nAnahtar parolalı; parolası KAYDEDİLMEYECEK (ssh ilk kullanımda sorar)." : "")
        + `\nİçerik Claude'a gösterilmez; kayıt size düzenlenebilir paylaşılır. ${izinNotu}`,
      evet: "Kaydet", hayir: "Reddet",
    });
    if (!evet) throw new Error("kullanıcı reddetti — anahtar kaydedilmedi");
  }

  const id = await anahtarKaydiOlustur(kasa, bilgi, {
    parola: anahtarParolasi,
    yer,
    sunucular: sunucular[bilgi.yol] || [],
    notlar: geriYuklemeNotu(bilgi.ad, bilgi.iz || "ssh-keygen -lf ile bakın"),
    ...(deps.makine ? { makine: deps.makine } : {}),
  });
  return {
    ...guvenliGorunum(await kasa.kayit(id)),
    paylasildi: `${kasa.ayar.sahip.kullanici} (düzenleyebilir)`,
    sifreli,
    parola_kaydedildi: Boolean(anahtarParolasi),
  };
}
