/**
 * SSH anahtarlarını passWault'tan ~/.ssh'ye GERİ YÜKLER (bilgisayar çökmesinden sonra).
 *
 * Normal ssh'nin anahtarı beklediği yere koyar: geri yüklendikten sonra ssh, scp, rsync,
 * git hiçbir değişiklik olmadan çalışır. VAR OLAN DOSYANIN ÜSTÜNE YAZMAZ:
 *   aynı içerik → "zaten var"; farklı içerik → dokunulmaz, raporlanır.
 * ~/.ssh/config varsa dokunulmaz; passWault'taki sürüm yanına config.passwault olarak yazılır.
 */
import { mkdir, readFile, writeFile, chmod } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { gizliMi } from "./politika.mjs";

const kucuk = (s) => String(s || "").trim().toLocaleLowerCase("tr-TR");
const alan = (veri, etiket) => (veri.fields || []).find((f) => kucuk(f.label) === kucuk(etiket));

/** Kayıttan geri yüklenecek dosyalar: [{ yol, icerik, mod, tur }] */
export function kayittanDosyalar(k, sshDizini) {
  const veri = k.data || {};
  const dosyaAlani = alan(veri, "Dosya")?.value;
  const ozel = (veri.fields || []).find((f) => gizliMi(f) && /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(f.value || ""))?.value;
  const cikti = [];
  if (ozel && dosyaAlani) {
    const ad = path.basename(String(dosyaAlani).replace(/^~(?=\/)/, ""));
    if (!/^[A-Za-z0-9._-]+$/.test(ad) || ad.startsWith(".")) throw new Error(`"${k.preview?.title}": güvensiz dosya adı ${ad}`);
    cikti.push({ yol: path.join(sshDizini, ad), icerik: ozel.endsWith("\n") ? ozel : ozel + "\n", mod: 0o600, tur: "özel anahtar" });
    const acik = alan(veri, "Açık anahtar")?.value;
    if (acik) cikti.push({ yol: path.join(sshDizini, ad + ".pub"), icerik: acik.endsWith("\n") ? acik : acik + "\n", mod: 0o644, tur: "açık anahtar" });
  }
  const config = alan(veri, "~/.ssh/config")?.value;
  if (config) cikti.push({ yol: path.join(sshDizini, "config"), icerik: config, mod: 0o600, tur: "config", yanina: "config.passwault" });
  return cikti;
}

/** Plan: her dosya için ne yapılacağı (yaz / zaten_var / farkli / yanina). Diske bir şey yazmaz. */
export async function geriYuklemePlani(kasa, { sshDizini = path.join(os.homedir(), ".ssh") } = {}) {
  const plan = [];
  for (const o of await kasa.liste()) {
    let k;
    try { k = await kasa.kayit(o.id); } catch { continue; }
    let dosyalar;
    try { dosyalar = kayittanDosyalar(k, sshDizini); } catch (e) { plan.push({ kayit: o.preview?.title, hata: e.message }); continue; }
    for (const d of dosyalar) {
      const mevcut = await readFile(d.yol, "utf8").catch(() => null);
      const durum = mevcut === null ? "yaz" : mevcut === d.icerik ? "zaten_var" : d.yanina ? "yanina" : "farkli";
      plan.push({ kayit: k.preview?.title, ...d, durum });
    }
  }
  return plan;
}

/** Planı uygular: yalnız "yaz" ve "yanina" maddeleri yazılır. */
export async function planiUygula(plan, { sshDizini = path.join(os.homedir(), ".ssh") } = {}) {
  await mkdir(sshDizini, { recursive: true, mode: 0o700 });
  await chmod(sshDizini, 0o700);
  const yazilan = [];
  for (const m of plan) {
    if (m.hata) continue;
    if (m.durum === "yaz") {
      await writeFile(m.yol, m.icerik, { mode: m.mod, flag: "wx" });     // wx: araya biri girdiyse ÜSTÜNE YAZMA
      yazilan.push(m.yol);
    } else if (m.durum === "yanina") {
      const yol = path.join(path.dirname(m.yol), m.yanina);
      await writeFile(yol, m.icerik, { mode: m.mod });
      yazilan.push(yol);
    }
  }
  return yazilan;
}
