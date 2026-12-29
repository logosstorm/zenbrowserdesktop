#!/usr/bin/env node
/**
 * nar — passWault bağlayıcısı için etkileşimsiz kurulum yardımcısı (tarayıcının "Bağlantılar" ekranı çalıştırır).
 *
 * passWault'un kendi kurulumunu (clients/mcp/kur.mjs) izler, aynı fonksiyonları kullanır (src/kurulum.mjs, ayar.mjs,
 * anahtarlik.mjs); yalnız soruları terminal yerine tarayıcı sorar. Konuşma: stdin/stdout, satır başına bir JSON.
 *
 *   node passwault-kur.mjs --durum
 *       → {"kurulu":bool, "sunucu", "kullanici", "sahip", "anahtar":bool, "ayar": yol}
 *   node passwault-kur.mjs --kur
 *       ← {"sunucu","ajan","parola","totp","cihazAdi","sahip"}
 *       → {"adim":"parmak_izi","sahip":"…","parmak_izi":"…"}        (cihaz kaydedildi; sahip anahtarı TEYİT edilmeli)
 *       ← {"onay":true,"asla":["*.ornek.com"]}  ya da  {"onay":false}
 *       → {"adim":"tamam","ayar":"…","kullanici":"…"}
 *   Hata: {"hata":"…"} ve çıkış kodu 1.
 *
 * Parola ve 2FA kodu yalnız bu süreçte kullanılır (Argon2id ile türetilir, sunucuya gitmez); anahtarlığa cihaz token'ı ve
 * kasa ana anahtarı yazılır, ayar dosyasına sır yazılmaz. Hiçbir sır stdout'a ya da loga yazılmaz.
 */
import os from "node:os";
import { createInterface } from "node:readline";
import { existsSync } from "node:fs";

const BASE = new URL("./passwault/", import.meta.url);
const mod = (p) => import(new URL(p, BASE).href);
const out = (o) => process.stdout.write(JSON.stringify(o) + "\n");
const fail = (e) => { out({ hata: String(e?.message ?? e) }); process.exit(1); };

const lines = createInterface({ input: process.stdin });
const queue = [];
let waiter = null;
lines.on("line", (l) => { if (waiter) { const w = waiter; waiter = null; w(l); } else queue.push(l); });
const next = () => new Promise((r) => { if (queue.length) r(queue.shift()); else waiter = r; });
const nextJson = async () => { try { return JSON.parse(await next()); } catch { throw new Error("geçersiz girdi"); } };

async function durum() {
  const { AYAR_DOSYASI, ayarOku } = await mod("clients/mcp/src/ayar.mjs");
  if (!existsSync(AYAR_DOSYASI)) return out({ kurulu: false, ayar: AYAR_DOSYASI });
  const a = await ayarOku();
  let anahtar = false;
  try {
    const { anahtarlikAc, ANAHTAR } = await mod("clients/mcp/src/anahtarlik.mjs");
    anahtar = !!anahtarlikAc({ koleksiyon: a.anahtarlik_koleksiyonu ?? (process.platform === "linux" ? "Login" : null) }).oku(ANAHTAR.TOKEN);
  } catch { anahtar = false; }
  out({ kurulu: true, ayar: AYAR_DOSYASI, sunucu: a.sunucu, kullanici: a.kullanici, sahip: a.sahip?.kullanici ?? "", asla: a.asla ?? [], anahtar });
}

async function kur() {
  const { Istemci } = await mod("clients/mcp/src/istemci.mjs");
  const { anahtarlikAc } = await mod("clients/mcp/src/anahtarlik.mjs");
  const { ayarYaz, AYAR_DOSYASI } = await mod("clients/mcp/src/ayar.mjs");
  const { cihazKaydet, sahipBul, anahtarligaYaz } = await mod("clients/mcp/src/kurulum.mjs");
  const { izinListesiDenetle } = await mod("clients/mcp/src/politika.mjs");
  const { CLIENT_VERSION } = await mod("web/js/platform.js");

  let g = await nextJson();
  const sunucu = String(g.sunucu || "https://passwault.cemgora.com.tr").trim().replace(/\/+$/, "");
  const ajan = String(g.ajan || "").trim().toLowerCase();
  if (!ajan || !g.parola || !g.totp || !g.sahip) throw new Error("ajan kullanıcı adı, kasa parolası, 2FA kodu ve sahip gerekli");
  const sahipAdi = String(g.sahip).trim().toLowerCase();
  const istemci = new Istemci({ sunucu, surum: CLIENT_VERSION });
  const kayit = await cihazKaydet({ istemci, kullanici: ajan, parola: g.parola, totp: g.totp, cihazAdi: g.cihazAdi || `nar-browser — ${os.hostname()}` });
  g.parola = null; g.totp = null; g = null;
  const sahip = await sahipBul({ istemci, kullanici: sahipAdi });
  out({ adim: "parmak_izi", sahip: sahip.kullanici, parmak_izi: sahip.parmak_izi });

  const o = await nextJson();
  if (o.onay !== true) throw new Error("parmak izi teyit edilmedi; kurulum durduruldu (cihaz kaydedildi — passWault → Ayarlar → Cihazlar'dan iptal edebilirsiniz)");
  const asla = (Array.isArray(o.asla) ? o.asla : String(o.asla ?? "").split(",")).map((x) => String(x).trim().toLowerCase()).filter(Boolean);
  izinListesiDenetle([], asla);
  const koleksiyon = process.platform === "linux" ? "Login" : null;
  anahtarligaYaz(anahtarlikAc({ koleksiyon }), kayit);
  await ayarYaz({ sunucu, kullanici: kayit.kullanici, cihaz_id: kayit.cihazId, sahip, asla, anahtarlik_koleksiyonu: koleksiyon });
  out({ adim: "tamam", ayar: AYAR_DOSYASI, kullanici: kayit.kullanici });
}

const arg = process.argv[2];
try {
  if (arg === "--durum") await durum();
  else if (arg === "--kur") await kur();
  else throw new Error("kullanım: passwault-kur.mjs --durum | --kur");
  process.exit(0);
} catch (e) { fail(e); }
