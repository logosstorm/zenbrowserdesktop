/**
 * Yerel kullanım günlüğü — hangi araç, hangi kayıt, nereye. DEĞER YAZILMAZ.
 * passWault'un kendi denetim günlüğüne (sunucu) ek olarak, bu makinede neyin
 * yapıldığını görebilmek için. JSON satırları, 0600.
 */
import { appendFile, mkdir } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

export const GUNLUK = process.env.PW_AJAN_GUNLUK
  || path.join(os.homedir(), ".local", "state", "passwault-ajan", "kullanim.log");

export async function kullanimYaz(kayit) {
  try {
    await mkdir(path.dirname(GUNLUK), { recursive: true, mode: 0o700 });
    await appendFile(GUNLUK, JSON.stringify({ zaman: new Date().toISOString(), ...kayit }) + "\n", { mode: 0o600 });
  } catch { /* günlük yazılamasa da araç çalışır */ }
}
