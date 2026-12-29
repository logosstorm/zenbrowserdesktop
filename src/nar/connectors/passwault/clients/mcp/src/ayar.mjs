/**
 * Bağlayıcı ayarları — GİZLİ DEĞİLDİR (sırlar anahtarlıkta). 0600 izinle yazılır.
 *
 * {
 *   "sunucu": "https://passwault.cemgora.com.tr",
 *   "kullanici": "claude-ajan",                    // ajan hesabı
 *   "cihaz_id": "…",
 *   "sahip": {                                      // ajanın kayıtlarını otomatik paylaştığı kişi
 *     "kullanici": "gora", "pk_box": "…", "pk_sign": "…", "parmak_izi": "…"
 *   },
 *   "asla": ["*.cemgora.com.tr", "192.168.1.8:5003"],  // sırrın HİÇBİR koşulda gitmeyeceği sunucular
 *   "anahtarlik_koleksiyonu": "Login"
 * }
 *
 * Sahibin açık anahtarı kurulumda SABİTLENİR: sunucu sonradan başka bir anahtar gösterirse
 * (ele geçirilmiş sunucu senaryosu) bağlayıcı o anahtara mühürlemeyi reddeder.
 */
import { mkdir, readFile, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

export const AJAN_DIZINI = process.env.PW_AJAN_DIZIN || path.join(os.homedir(), ".config", "passwault-ajan");
export const AYAR_DOSYASI = path.join(AJAN_DIZINI, "ayar.json");

export async function ayarOku(dosya = AYAR_DOSYASI) {
  let metin;
  try { metin = await readFile(dosya, "utf8"); }
  catch { throw new Error(`bağlayıcı kurulmamış (${dosya} yok) — kurulum: cd clients/mcp && npm run kur`); }
  const a = JSON.parse(metin);
  for (const k of ["sunucu", "kullanici", "sahip"]) if (!a[k]) throw new Error(`ayar eksik: ${k}`);
  a.asla = Array.isArray(a.asla) ? a.asla : [];
  return a;
}

export async function ayarYaz(ayar, dosya = AYAR_DOSYASI) {
  await mkdir(path.dirname(dosya), { recursive: true, mode: 0o700 });
  await writeFile(dosya, JSON.stringify(ayar, null, 2) + "\n", { mode: 0o600 });
}
