/**
 * passwault-askpass — Claude'un NORMAL ssh'sine (ssh, scp, rsync, git) passWault'taki
 * parolayı / anahtar parolasını, değeri Claude'a göstermeden veren SSH_ASKPASS yardımcısı.
 *
 * ssh bir şey sormak istediğinde bu programı soru metniyle çağırır ve stdout'unu yanıt sayar.
 * Yanıt doğrudan ssh'ye gider; Claude'un bağlamına hiç girmez.
 *
 * Güvenlik kuralları (her biri bir saldırı yolunu kapatır):
 *   • Çağıran GERÇEK /usr/bin/ssh olmalı: Claude yardımcıyı doğrudan çalıştırıp sırrı ekrana
 *     döktüremez (sahte bir "ssh" betiği de exe yolu tuttuğu için geçemez).
 *   • O ssh'nin etkin ayarı (`ssh -G`) incelenir: ProxyCommand/ProxyJump varsa ya da sunucu
 *     anahtarı denetimi kapalıysa (StrictHostKeyChecking=no/accept-new) sır VERİLMEZ — yoksa
 *     "izinli" görünen bir sunucu adıyla parola başka bir yere taşınabilirdi.
 *   • Asla listesi → sorulmadan red. İzin varsa → sır. Yoksa → EKRANDAKİ KULLANICIYA sorulur
 *     (bir / her / red); "her" seçilirse sunucu passWault kaydına yazılır ve bir daha sorulmaz.
 *   • Yeni sunucu anahtarı onayı ("yes/no") da kullanıcıya sorulur; Claude ilk bağlantıda
 *     sunucuyu körü körüne kabul edemez.
 *
 * YENİ SIRLAR passWault'A KAYDEDİLİR (kural: hiçbir sır yalnız bir oturumda kalmaz):
 *   • passWault'ta kaydı olmayan bir sunucu parola isterse → kullanıcı parolayı PENCEREYE girer
 *     → ssh'ye verilir ve ajanın kasasında yeni kayıt olarak saklanır (sahibe düzenlenebilir).
 *   • Kayıtlı olmayan parolalı anahtar → anahtar dosyası + parolası kaydedilir; anahtar kayıtlı
 *     ama parolası yoksa parola o kayda eklenir.
 *   • Yeni bir cihaz (sunucu anahtarı ilk kez soruluyor) → bu bağlantıda kullanılabilecek ve
 *     passWault'ta OLMAYAN anahtarlar varsa kaydedilmesi önerilir.
 *   • Aynı ssh süreci aynı soruyu YENİDEN sorarsa önceki yanıt reddedilmiştir → doğrusu sorulur
 *     ve kayıt güncellenir (yanlış saklanan parola kendini onarır).
 *   • Doğrulama kodu (2FA) sorusu kullanıcıya gider; KAYDEDİLMEZ.
 */
import { execFile } from "node:child_process";
import { chmod, mkdir, readFile, realpath, rename, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { ALAN, gizliMi, izinler, izinliSunucular, sunucuEslesir } from "./politika.mjs";

const execFileP = promisify(execFile);
const kucuk = (s) => String(s || "").trim().toLocaleLowerCase("tr-TR");

// ------------------------------------------------------------------ ssh'nin sorusunu anlamak

/** ssh'nin askpass'e verdiği soru metni → ne isteniyor? */
export function istemCoz(istem) {
  const s = String(istem || "").trim();
  if (/continue connecting|\(yes\/no|fingerprint\]/i.test(s)) return { tur: "sunucu_anahtari", metin: s };
  if (/verification code|one[- ]time|\botp\b|2fa|authenticator|doğrulama kodu/i.test(s)) return { tur: "dogrulama_kodu", metin: s };
  let m = /Enter passphrase for (?:key )?'([^']+)'/i.exec(s);
  if (m) return { tur: "anahtar_parolasi", dosya: m[1] };
  // "root@host's password:"  ·  "(root@host) Password:"  ·  "root@host's password: "
  m = /^\(?([^@\s()']+)@([^\s()':]+)\)?(?:'s)?\s+password:?$/i.exec(s);
  if (m) return { tur: "parola", kullanici: m[1], sunucu: m[2].toLowerCase() };
  return { tur: "bilinmiyor", metin: s };
}

// ------------------------------------------------------------------ çağıran ssh

/** ssh argv'sinden seçenekleri ve hedefi ayırır (komut kısmı atılır). */
export function sshArgvCoz(argv) {
  const DEGERLI = new Set("BbcDEeFIiJLlmOopQRSWw".split(""));
  const secenek = [];
  let hedef = null;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--") { hedef = argv[i + 1] ?? null; break; }
    if (a.startsWith("-") && a.length > 1) {
      secenek.push(a);
      // "-p 22" ayrı; "-p22" bitişik. Bitişik değerde sonraki argümanı yutma.
      const harf = a[1];
      if (DEGERLI.has(harf) && a.length === 2) { secenek.push(argv[i + 1]); i++; }
      continue;
    }
    hedef = a;
    break;
  }
  return { secenek, hedef };
}

/** Çağıran sürecin gerçek ssh olduğunu doğrular ve o bağlantının ETKİN ayarını döndürür. */
export async function sshBaglami(ppid, { sshYolu = "/usr/bin/ssh" } = {}) {
  const exe = await realpath(`/proc/${ppid}/exe`).catch(() => null);
  const gercekSsh = await realpath(sshYolu).catch(() => sshYolu);
  if (!exe || exe !== gercekSsh) throw new Error(`çağıran ssh değil (${exe || "bilinmiyor"}) — sır verilmez`);
  const argv = (await readFile(`/proc/${ppid}/cmdline`)).toString().split("\0").filter(Boolean).slice(1);
  const stat = await readFile(`/proc/${ppid}/stat`, "utf8").catch(() => "");
  const baslangic = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19] || "";   // alan 22: starttime
  return { ...(await sshEtkinAyar(argv, gercekSsh)), argv, baslangic };
}

/** `ssh -G` ile çözülmüş ayar + güvenlik denetimi. Tehlikeli bir ayar varsa HATA. */
export async function sshEtkinAyar(argv, sshYolu = "/usr/bin/ssh") {
  const { secenek, hedef } = sshArgvCoz(argv);
  if (!hedef) throw new Error("ssh hedefi çözülemedi");
  const { stdout } = await execFileP(sshYolu, ["-G", ...secenek, "--", hedef], { env: { PATH: process.env.PATH, HOME: os.homedir() } });
  const ayar = {};
  const kimlikler = [];
  for (const satir of stdout.split("\n")) {
    const i = satir.indexOf(" ");
    if (i <= 0) continue;
    const ad = satir.slice(0, i).toLowerCase(), deger = satir.slice(i + 1).trim();
    if (ad === "identityfile") kimlikler.push(evYolu(deger));
    ayar[ad] = deger;
  }
  if (ayar.proxycommand && ayar.proxycommand !== "none") throw new Error("ProxyCommand kullanılan bağlantıya sır verilmez");
  if (ayar.proxyjump && ayar.proxyjump !== "none") throw new Error("ProxyJump kullanılan bağlantıya sır verilmez");
  const shk = kucuk(ayar.stricthostkeychecking);
  if (["false", "no", "off", "accept-new"].includes(shk)) {
    throw new Error(`StrictHostKeyChecking=${ayar.stricthostkeychecking} — doğrulanmamış sunucuya sır verilmez`);
  }
  const takma = hedef.replace(/^[^@]*@/, "").toLowerCase();
  return {
    takma,
    sunucu: (ayar.hostname || takma).toLowerCase(),
    port: Number(ayar.port || 22),
    kullanici: ayar.user || null,
    adaylar: [...new Set([takma, (ayar.hostname || takma).toLowerCase(), ...(ayar.hostkeyalias ? [ayar.hostkeyalias.toLowerCase()] : [])])],
    kimlikler: [...new Set(kimlikler)],
  };
}

// ------------------------------------------------------------------ kayıt bulmak

const alanDegeri = (veri, ...etiketler) => {
  const ad = etiketler.map(kucuk);
  return (veri.fields || []).find((f) => ad.includes(kucuk(f.label)))?.value ?? null;
};
const gizliAlan = (veri, ...etiketler) => {
  const ad = etiketler.map(kucuk);
  const f = (veri.fields || []).find((x) => ad.includes(kucuk(x.label)));
  return f && gizliMi(f) ? f.value || null : null;
};
function evYolu(p) { return path.resolve(String(p || "").replace(/^~(?=\/|$)/, os.homedir())); }
const kisaYol = (p) => (p.startsWith(os.homedir() + "/") ? "~" + p.slice(os.homedir().length) : p);

/** passWault'ta bu bağlantı için kayıt yok (yeni sır kaydedilebilir). */
export class KayitYokHatasi extends Error {
  constructor(mesaj, { icerenler = [] } = {}) { super(mesaj); this.icerenler = icerenler; }
}

/** Kayıt bu hedef için izinli mi (kayıt alanlarına göre)? */
export function kayitIzinli(veri, baglam) {
  if (!izinler(veri).has("ssh")) return false;
  const desenler = izinliSunucular(veri);
  return baglam.adaylar.some((ad) => desenler.some((d) => sunucuEslesir(d, { host: ad, port: String(baglam.port) })));
}

/** Kayıt bu sunucuyu ANIYOR mu? (izin listesinde ya da gizli olmayan bir alanda) — aday bulmak için. */
function kayitSunucuyuAniyor(veri, baglam) {
  if (izinliSunucular(veri).some((d) => baglam.adaylar.some((ad) => sunucuEslesir(d, { host: ad, port: String(baglam.port) })))) return true;
  return (veri.fields || []).some((f) => !gizliMi(f) && baglam.adaylar.some((ad) => new RegExp(`(^|[^a-z0-9.-])${ad.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}([^a-z0-9.-]|$)`, "i").test(String(f.value || ""))));
}

/** Diskteki anahtar: içerik, açık anahtar, parmak izi. Okunamıyorsa / özel anahtar değilse null. */
export async function anahtarBilgisi(dosya) {
  const yol = evYolu(dosya);
  const ozel = await readFile(yol, "utf8").catch(() => null);
  if (!ozel || !/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(ozel)) return null;
  const acik = (await readFile(yol + ".pub", "utf8").catch(() => null))?.trim() || null;
  let iz = null, tur = "";
  try {
    // Parolalı anahtarda da parola istemeden çalışır. SSH_ASKPASS'siz: kendimizi çağırmayalım.
    const { stdout } = await execFileP("ssh-keygen", ["-lf", yol], { env: { PATH: process.env.PATH, HOME: os.homedir() }, timeout: 10000 });
    iz = (/(SHA256:\S+)/.exec(stdout) || [])[1] || null;
    tur = (/\(([A-Z0-9-]+)\)\s*$/.exec(stdout.trim()) || [])[1] || "";
  } catch { /* parmak izi olmadan da eşleşir (içerik) */ }
  return { yol, ad: path.basename(yol), ozel, acik, iz, tur };
}

/** Kayıt bu anahtarı içeriyor mu? (Dosya yolu, özel anahtar içeriği, açık anahtar ya da parmak izi) */
export function kayittaAnahtar(veri, bilgi) {
  // Dosya YOLU eşleşmesi yeterli değil: "~/.ssh/id_ed25519" her makinede başka bir anahtar olabilir.
  if (!bilgi) return false;
  if ((veri.fields || []).some((f) => gizliMi(f) && f.value && f.value.trim() === bilgi.ozel.trim())) return true;
  const blob = (s) => String(s || "").trim().split(/\s+/)[1] || null;
  const acik = alanDegeri(veri, "Açık anahtar");
  if (bilgi.acik && acik && blob(acik) && blob(acik) === blob(bilgi.acik)) return true;
  const iz = alanDegeri(veri, "Parmak izi");
  return Boolean(bilgi.iz && iz && iz.trim() === bilgi.iz);
}

export async function tumKayitlar(kasa) {
  const tum = [];
  for (const o of await kasa.liste()) {
    try { tum.push(await kasa.kayit(o.id)); } catch { /* çözülemeyen atlanır */ }
  }
  return tum;
}

/** İstenen sır için kaydı bulur. Yoksa KayitYokHatasi; belirsizse HATA (Claude PW_KAYIT ile belirtmeli). */
export async function kayitBul(kasa, { soru, baglam, kayitRef }) {
  if (kayitRef) return kasa.kayit(await kasa.coz(kayitRef));
  const tum = await tumKayitlar(kasa);
  let adaylar;
  if (soru.tur === "anahtar_parolasi") {
    const bilgi = await anahtarBilgisi(soru.dosya);
    const yol = evYolu(soru.dosya);
    const icerenler = tum.filter((k) => kayittaAnahtar(k.data, bilgi)
      || (!bilgi && alanDegeri(k.data, "Dosya") && evYolu(alanDegeri(k.data, "Dosya")) === yol));
    adaylar = icerenler.filter((k) => gizliAlan(k.data, "Anahtar parolası"));
    if (!adaylar.length) throw new KayitYokHatasi("bu anahtarın parolası passWault'ta yok", { icerenler });
  } else {
    adaylar = tum.filter((k) => gizliAlan(k.data, "Parola", "SSH parolası") && kayitSunucuyuAniyor(k.data, baglam)
      && (() => { const u = alanDegeri(k.data, "SSH kullanıcısı", "Kullanıcı adı"); return !u || !soru.kullanici || u === soru.kullanici; })());
    // Önce izinli olanlar: aynı sunucu için hem izinli hem izinsiz kayıt varsa izinliyi seç.
    const izinli = adaylar.filter((k) => kayitIzinli(k.data, baglam));
    if (izinli.length) adaylar = izinli;
    if (!adaylar.length) throw new KayitYokHatasi("bu bağlantı için passWault'ta uygun kayıt yok");
  }
  if (adaylar.length === 1) return adaylar[0];
  throw new Error(`birden fazla uygun kayıt var: ${adaylar.map((k) => k.preview?.title).join(" | ")} — PW_KAYIT="<başlık>" ile belirtin`);
}

// ------------------------------------------------------------------ kayda yazmak

const sunucuDeseni = (baglam) => (baglam.port && baglam.port !== 22 ? `${baglam.takma}:${baglam.port}` : baglam.takma);

/**
 * Kaydı günceller: istenirse bir GİZLİ alanı yazar/ekler ve istenirse bu sunucuyu izinlere işler.
 * Yalnız ajanın yazabildiği kayıtlarda (kendi kaydı ya da düzenlenebilir paylaşım).
 */
export async function kaydiGuncelle(kasa, k, { gizli = null, baglam = null } = {}) {
  if (!k.yazabilir) return { kaydedildi: false, neden: "kayıt ajana salt-okunur paylaşılmış (düzenleme izni verilmeli)" };
  const fields = (k.data.fields || []).map((f) => ({ ...f }));
  const ayarla = (etiket, deger, gizliMi_ = false) => {
    const i = fields.findIndex((f) => kucuk(f.label) === kucuk(etiket));
    if (i >= 0) fields[i] = { ...fields[i], value: deger, ...(gizliMi_ ? { type: "secret", secret: true } : {}) };
    else fields.push({ label: etiket, value: deger, type: gizliMi_ ? "secret" : "text", secret: gizliMi_ });
  };
  if (gizli) ayarla(gizli.etiket, gizli.deger, true);
  let desen = null;
  if (baglam) {
    const izin = new Set(izinler(k.data)); izin.add("ssh");
    ayarla(ALAN.IZIN, [...izin].join(", "));
    desen = sunucuDeseni(baglam);
    const liste = izinliSunucular(k.data);
    if (!liste.includes(desen)) liste.push(desen);
    ayarla(ALAN.SUNUCULAR, liste.join(", "));
  }
  await kasa.guncelle(k, { preview: k.preview, data: { ...k.data, fields }, sirDegisti: Boolean(gizli) });
  return { kaydedildi: true, desen };
}

/** Onaylanan sunucuyu kayda işler ("Ajan izni"ne ssh, "Ajan izinli sunucular"a hedef). */
export const kaydaIsle = (kasa, k, baglam) => kaydiGuncelle(kasa, k, { baglam });

const kaydeden = (makine) => `Claude bağlayıcısı kaydetti · ${makine} · ${new Date().toISOString().slice(0, 10)}`;

/** Yeni sunucunun parolası → ajanın kasasında yeni kayıt (sahibe düzenlenebilir paylaşılır). */
export async function parolaKaydiOlustur(kasa, { kullanici, baglam, parola, sormadan, makine = os.hostname() }) {
  const desen = sunucuDeseni(baglam);
  const sunucuMetni = baglam.sunucu && baglam.sunucu !== baglam.takma ? `${desen} (${baglam.sunucu})` : desen;
  const fields = [
    { label: "Sunucu", value: sunucuMetni, type: "text", secret: false },
    { label: "SSH kullanıcısı", value: kullanici || "", type: "text", secret: false },
    { label: "Parola", value: parola, type: "secret", secret: true },
    { label: ALAN.IZIN, value: sormadan ? "ssh" : "", type: "text", secret: false },
    { label: ALAN.SUNUCULAR, value: sormadan ? desen : "", type: "text", secret: false },
  ];
  const preview = { title: `SSH — ${kullanici ? kullanici + "@" : ""}${desen}`, kind: "login", tags: [], description: kaydeden(makine) };
  return kasa.olustur({ preview, data: { fields, notes: "" } });
}

/** Diskteki anahtar → yeni kayıt (içe aktarım betiğiyle aynı alanlar; geri yükleme bunu okur). */
export async function anahtarKaydiOlustur(kasa, bilgi, {
  parola = null, baglam = null, sormadan = false, makine = os.hostname(), yer = null, sunucular = [], notlar = "",
} = {}) {
  const desen = baglam ? sunucuDeseni(baglam) : "";
  const fields = [
    { label: "Özel anahtar", value: bilgi.ozel, type: "multiline", secret: true },
    ...(bilgi.acik ? [{ label: "Açık anahtar", value: bilgi.acik, type: "multiline", secret: false }] : []),
    { label: "Dosya", value: kisaYol(bilgi.yol), type: "text", secret: false },
    ...(bilgi.iz ? [{ label: "Parmak izi", value: bilgi.iz, type: "text", secret: false }] : []),
    { label: "Kullanıldığı yer", value: yer ?? desen, type: "text", secret: false },
    { label: "Makine", value: makine, type: "text", secret: false },
    ...(parola ? [{ label: "Anahtar parolası", value: parola, type: "secret", secret: true }] : []),
    { label: ALAN.IZIN, value: sormadan && baglam ? "ssh" : "", type: "text", secret: false },
    // İzin boşken sunucu listesi yalnız öneridir: kullanıcı "ssh" yazana dek kullanılmaz.
    { label: ALAN.SUNUCULAR, value: sormadan && baglam ? desen : sunucular.join(", "), type: "text", secret: false },
  ];
  const preview = { title: `SSH — ${bilgi.ad}`, kind: "custom", tags: [], description: `${kaydeden(makine)}${bilgi.tur ? " · " + bilgi.tur : ""}` };
  return kasa.olustur({ preview, data: { fields, notes: notlar } });
}

/** Bu bağlantıda denenebilecek, diskte olan ama passWault'ta OLMAYAN anahtarlar. */
export async function eksikAnahtarlar(kasa, baglam) {
  const bilgiler = (await Promise.all((baglam.kimlikler || []).map((d) => anahtarBilgisi(d)))).filter(Boolean);
  if (!bilgiler.length) return [];
  const tum = await tumKayitlar(kasa);
  return bilgiler.filter((b) => !tum.some((k) => kayittaAnahtar(k.data, b)));
}

// ------------------------------------------------------------------ "yeniden sordu" = reddedildi

/**
 * Aynı ssh süreci aynı soruyu tekrar sorarsa önceki yanıt REDDEDİLMİŞTİR. Durum dosyasında
 * yalnız süreç kimliği, soru ve kayıt kimliği durur — sır DEĞİL.
 */
export function durumDeposu(yol = process.env.PW_AJAN_DURUM
  || path.join(os.homedir(), ".local", "state", "passwault-ajan", "askpass-durum.json"), { omurMs = 5 * 60 * 1000, simdi = Date.now } = {}) {
  const oku = async () => { try { return JSON.parse(await readFile(yol, "utf8")); } catch { return {}; } };
  return {
    async al(anahtar) {
      const d = await oku();
      const g = d[anahtar];
      return g && simdi() - g.zaman < omurMs ? g : null;
    },
    async koy(anahtar, deger) {
      const d = await oku();
      for (const [a, g] of Object.entries(d)) if (simdi() - g.zaman >= omurMs) delete d[a];
      d[anahtar] = { ...deger, zaman: simdi() };
      await mkdir(path.dirname(yol), { recursive: true, mode: 0o700 });
      const gecici = `${yol}.${process.pid}`;
      await writeFile(gecici, JSON.stringify(d), { mode: 0o600 });
      await chmod(gecici, 0o600);
      await rename(gecici, yol);
    },
  };
}

/** Testler için bellek içi durum deposu. */
export function bellekDurumu() {
  const m = new Map();
  return { al: async (a) => m.get(a) ?? null, koy: async (a, d) => { m.set(a, { ...d, zaman: Date.now() }); } };
}

// ------------------------------------------------------------------ ana karar

/**
 * @returns {{ cikti: string|null, neden: string, kayit?: string }}  cikti → ssh'ye yazılacak yanıt
 * deps: { baglamGetir(ppid), kasaAc(), insanaSor({baslik, govde}), asla: [],
 *         insandanGirdi?({baslik, govde, alan, kalici}), insanaEvetHayir?({...}), durum? }
 * insandanGirdi yoksa yeni sır sorulmaz (eski davranış: kayıt yoksa verilmez).
 */
export async function askpass({ istem, ppid, ortam = process.env }, deps) {
  const soru = istemCoz(istem);
  if (soru.tur === "bilinmiyor") return { cikti: null, neden: `tanınmayan soru: ${soru.metin.slice(0, 80)}` };

  let baglam;
  try { baglam = await deps.baglamGetir(ppid); }
  catch (e) { return { cikti: null, neden: e.message }; }
  const kullanici = soru.kullanici || baglam.kullanici || null;
  const hedef = `${kullanici || "?"}@${baglam.takma}${baglam.port !== 22 ? ":" + baglam.port : ""}`;

  const yasak = (deps.asla || []).find((d) => baglam.adaylar.some((ad) => sunucuEslesir(d, { host: ad, port: String(baglam.port) })));
  if (yasak) return { cikti: null, neden: `${baglam.takma} bağlayıcının ASLA listesinde (${yasak})` };

  // Yeni sunucu anahtarı: yalnız insan onaylar. Yeni cihazda yedeklenmemiş anahtarlar önerilir.
  if (soru.tur === "sunucu_anahtari") {
    const c = await deps.insanaSor({ baslik: "passWault: yeni sunucu anahtarı", govde: `${hedef}\n\n${soru.metin}` });
    if (c === "red") return { cikti: null, neden: "kullanıcı sunucu anahtarını reddetti" };
    return { cikti: "yes", neden: "kullanıcı sunucu anahtarını onayladı" + await yeniCihazAnahtarlari(deps, baglam, hedef) };
  }

  // Doğrulama kodu (2FA): kullanıcı girer, kaydedilmez.
  if (soru.tur === "dogrulama_kodu") {
    if (!deps.insandanGirdi) return { cikti: null, neden: "doğrulama kodu sorusu (pencere yok)" };
    const g = await deps.insandanGirdi({ baslik: "passWault: doğrulama kodu", alan: "Kod", kalici: false,
      govde: `${hedef} ssh bağlantısı soruyor:\n${soru.metin}\n\nKod ssh'ye verilir, KAYDEDİLMEZ.` });
    return g ? { cikti: g.deger, neden: "kullanıcı doğrulama kodunu girdi (kaydedilmedi)" } : { cikti: null, neden: "kullanıcı vazgeçti" };
  }

  // Aynı ssh süreci aynı soruyu yeniden mi soruyor? (→ önceki yanıt yanlıştı)
  const durumAnahtari = `${ppid}:${baglam.baslangic || ""}:${istemCoz(istem).tur}:${soru.dosya || kullanici || ""}@${baglam.takma}:${baglam.port}`;
  const onceki = deps.durum ? await deps.durum.al(durumAnahtari).catch(() => null) : null;
  const sonuc = async (r) => {
    if (r.cikti !== null && deps.durum) await deps.durum.koy(durumAnahtari, { kayit: r.kayit ?? null }).catch(() => {});
    return r;
  };

  const kasa = await deps.kasaAc();
  let k = null;
  try { k = await kayitBul(kasa, { soru, baglam, kayitRef: ortam.PW_KAYIT }); }
  catch (e) {
    if (!(e instanceof KayitYokHatasi) || !deps.insandanGirdi) return { cikti: null, neden: e.message };
    return sonuc(await yeniSir(kasa, deps, { soru, baglam, hedef, kullanici, icerenler: e.icerenler, onceki }));
  }

  const etiket = soru.tur === "anahtar_parolasi" ? "Anahtar parolası" : (gizliAlan(k.data, "Parola") !== null ? "Parola" : "SSH parolası");
  const ne = soru.tur === "anahtar_parolasi"
    ? { yalin: "anahtar parolası", belirtme: "anahtar parolasını", iyelik: "anahtar parolasını" }
    : { yalin: "parola", belirtme: "parolayı", iyelik: "parolasını" };

  // Önceki yanıt reddedildi: doğrusunu kullanıcı girer, kayıt düzeltilir.
  if (onceki && deps.insandanGirdi) {
    const g = await deps.insandanGirdi({ baslik: `passWault: ${ne.yalin} reddedildi`, alan: etiket, kalici: false,
      govde: `${hedef} bağlantısı “${k.preview?.title}” kaydındaki ${ne.belirtme} KABUL ETMEDİ.\nDoğrusunu girin; kayıt güncellenecek (Claude görmez).` });
    if (!g) return { cikti: null, neden: `${ne.yalin} reddedildi; kullanıcı vazgeçti`, kayit: k.id };
    const r = await kaydiGuncelle(kasa, k, { gizli: { etiket, deger: g.deger } }).catch((e) => ({ kaydedildi: false, neden: e.message }));
    return sonuc({ cikti: g.deger, neden: r.kaydedildi ? `${ne.yalin} düzeltildi ve kayda yazıldı` : `bu sefer kullanıldı; kayda yazılamadı: ${r.neden}`, kayit: k.id });
  }

  const sir = gizliAlan(k.data, etiket);
  if (!sir) return { cikti: null, neden: `"${k.preview?.title}" kaydında istenen sır yok`, kayit: k.id };

  if (kayitIzinli(k.data, baglam)) return sonuc({ cikti: sir, neden: "izinli", kayit: k.id });

  const c = await deps.insanaSor({
    baslik: "passWault: SSH sırrı istendi",
    govde: `Claude, “${k.preview?.title}” kaydının ${ne.iyelik} ${hedef} bağlantısında kullanmak istiyor.`
      + `\nBu sunucu kaydın izin listesinde değil.`,
  });
  if (c === "red") return { cikti: null, neden: "kullanıcı reddetti", kayit: k.id };
  if (c === "her") {
    const r = await kaydaIsle(kasa, k, baglam).catch((e) => ({ kaydedildi: false, neden: e.message }));
    return sonuc({ cikti: sir, neden: r.kaydedildi ? `her zaman onaylandı → kayda işlendi (${r.desen})` : `bu sefer verildi; kayda işlenemedi: ${r.neden}`, kayit: k.id });
  }
  return sonuc({ cikti: sir, neden: "bu sefer onaylandı", kayit: k.id });
}

/** passWault'ta olmayan sır: kullanıcı pencereye girer → ssh'ye verilir ve passWault'a KAYDEDİLİR. */
async function yeniSir(kasa, deps, { soru, baglam, hedef, kullanici, icerenler, onceki }) {
  const anahtar = soru.tur === "anahtar_parolasi";
  if (anahtar && icerenler.length > 1) {
    return { cikti: null, neden: `anahtar birden fazla kayıtta: ${icerenler.map((k) => k.preview?.title).join(" | ")} — PW_KAYIT="<başlık>" ile belirtin` };
  }
  const mevcut = anahtar ? icerenler[0] || null : null;
  const bilgi = anahtar && !mevcut ? await anahtarBilgisi(soru.dosya) : null;
  if (anahtar && !mevcut && !bilgi) return { cikti: null, neden: `anahtar dosyası okunamadı: ${soru.dosya}` };

  const govde = anahtar
    ? (mevcut
      ? `Claude, ${hedef} bağlantısında “${mevcut.preview?.title}” anahtarını kullanıyor; parolası passWault'ta yok.\nParolayı girin: ssh'ye verilecek ve kayda EKLENECEK.`
      : `Claude, ${hedef} bağlantısında ${kisaYol(bilgi.yol)} anahtarını kullanıyor; anahtar passWault'ta yok.\nParolasını girin: anahtar dosyası ve parolası passWault'a KAYDEDİLECEK.`)
    : `Claude, ${hedef} sunucusuna ssh ile bağlanıyor; passWault'ta bu sunucunun parolası yok.\nParolayı girin: ssh'ye verilecek ve passWault'a KAYDEDİLECEK.`;
  const g = await deps.insandanGirdi({
    baslik: onceki ? "passWault: önceki parola reddedildi" : (anahtar ? "passWault: anahtar parolası" : "passWault: yeni sunucu parolası"),
    govde: `${onceki ? "Önceki deneme reddedildi.\n" : ""}${govde}\n(Değer Claude'a gösterilmez. passWault ana parolanızı buraya girmeyin.)`,
    alan: anahtar ? "Anahtar parolası" : "Parola",
    kalici: true,
  });
  if (!g) return { cikti: null, neden: "passWault'ta kayıt yok; kullanıcı vazgeçti" };

  try {
    if (mevcut) {
      const r = await kaydiGuncelle(kasa, mevcut, { gizli: { etiket: "Anahtar parolası", deger: g.deger }, baglam: g.sormadan ? baglam : null });
      return { cikti: g.deger, neden: r.kaydedildi ? `anahtar parolası “${mevcut.preview?.title}” kaydına eklendi` : `bu sefer kullanıldı; kayda yazılamadı: ${r.neden}`, kayit: mevcut.id };
    }
    const id = anahtar
      ? await anahtarKaydiOlustur(kasa, bilgi, { parola: g.deger, baglam, sormadan: g.sormadan })
      : await parolaKaydiOlustur(kasa, { kullanici, baglam, parola: g.deger, sormadan: g.sormadan });
    return { cikti: g.deger, neden: `yeni ${anahtar ? "anahtar" : "sunucu parolası"} passWault'a kaydedildi${g.sormadan ? " (bu sunucuda sormadan)" : ""}`, kayit: id };
  } catch (e) {
    // Kaydedilemese de kullanıcının girdiği değer bu bağlantıda kullanılır.
    return { cikti: g.deger, neden: `bu sefer kullanıldı; passWault'a KAYDEDİLEMEDİ: ${e.message}` };
  }
}

/** Yeni cihaz: bu bağlantıda kullanılabilecek, passWault'ta olmayan anahtarları kaydetmeyi önerir. */
async function yeniCihazAnahtarlari(deps, baglam, hedef) {
  if (!deps.insanaEvetHayir || !(baglam.kimlikler || []).length) return "";
  try {
    const kasa = await deps.kasaAc();
    const eksik = await eksikAnahtarlar(kasa, baglam);
    if (!eksik.length) return "";
    const evet = await deps.insanaEvetHayir({
      baslik: "passWault: anahtarlar yedekli değil",
      govde: `${hedef} yeni bir cihaz. Bu bağlantıda kullanılabilecek şu anahtarlar passWault'ta YOK:\n`
        + eksik.map((b) => `• ${kisaYol(b.yol)}${b.iz ? " (" + b.iz + ")" : ""}`).join("\n")
        + "\n\npassWault'a kaydedilsin mi? (Değerler Claude'a gösterilmez.)",
      evet: "Kaydet", hayir: "Şimdi değil",
    });
    if (!evet) return " · eksik anahtarlar kaydedilmedi (kullanıcı)";
    for (const b of eksik) await anahtarKaydiOlustur(kasa, b);
    return ` · ${eksik.length} anahtar passWault'a kaydedildi`;
  } catch (e) {
    return ` · anahtar yedek denetimi yapılamadı: ${e.message}`;
  }
}
