/**
 * Parola üretimi — değer bağlayıcıda üretilir ve doğrudan kayda yazılır; Claude GÖRMEZ.
 * Karışan karakterler (l, I, O, 0, 1) yok: test kullanıcısının parolasını bir gün bir insan
 * passWault'tan okuyup yazabilir.
 */
import { randomInt } from "node:crypto";

const KUCUK = "abcdefghijkmnopqrstuvwxyz";
const BUYUK = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const RAKAM = "23456789";
const SEMBOL = "!#%+-=?@_~";   // kabuk ve URL'de sorun çıkarmayan küçük bir küme

export function parolaUret({ uzunluk = 24, semboller = true } = {}) {
  const n = Math.trunc(Number(uzunluk));
  if (!Number.isFinite(n) || n < 12 || n > 128) throw new Error("parola uzunluğu 12–128 olmalı");
  const siniflar = [KUCUK, BUYUK, RAKAM, ...(semboller ? [SEMBOL] : [])];
  const hepsi = siniflar.join("");
  // Her sınıftan en az bir karakter; sonra karıştır (Fisher–Yates, kriptografik rastgele).
  const k = siniflar.map((s) => s[randomInt(s.length)]);
  while (k.length < n) k.push(hepsi[randomInt(hepsi.length)]);
  for (let i = k.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [k[i], k[j]] = [k[j], k[i]];
  }
  return k.join("");
}
