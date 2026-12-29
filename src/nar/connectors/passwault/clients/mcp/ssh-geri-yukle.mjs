#!/usr/bin/env node
/**
 * SSH anahtarlarını passWault'tan ~/.ssh'ye geri yükle (bilgisayar çökmesinden sonra).
 *
 *   cd clients/mcp && npm run ssh-geri-yukle
 *
 * Yeni bir makinede önce bağlayıcıyı kurun (npm ci && npm run kur — ajanın parolası ve
 * 2FA'sı kendi passWault kasanızda). Önce plan gösterilir; "evet" demeden hiçbir şey yazılmaz.
 * Var olan dosyaların ÜSTÜNE YAZILMAZ.
 */
import { ayarOku } from "./src/ayar.mjs";
import { anahtarlikAc } from "./src/anahtarlik.mjs";
import { Kasa } from "./src/kasa.mjs";
import { geriYuklemePlani, planiUygula } from "./src/geriyukle.mjs";
import { sor } from "./src/tty.mjs";
import { CLIENT_VERSION } from "../../web/js/platform.js";

const ayar = await ayarOku();
const kasa = await Kasa.ac({ ayar, anahtarlik: anahtarlikAc({ koleksiyon: ayar.anahtarlik_koleksiyonu ?? "Login" }), surum: CLIENT_VERSION });
const plan = await geriYuklemePlani(kasa);

if (!plan.length) {
  console.log("Ajana paylaşılmış SSH kaydı yok (passWault → Ayarlar → Kategoriler → \"SSH anahtarları\" → Paylaş).");
  process.exit(0);
}
const IS = { yaz: "YAZILACAK", zaten_var: "zaten var", farkli: "FARKLI — dokunulmayacak", yanina: "config var — yanına .passwault olarak" };
for (const m of plan) {
  if (m.hata) console.log(`  ✗ ${m.kayit}: ${m.hata}`);
  else console.log(`  ${m.durum === "yaz" ? "+" : m.durum === "zaten_var" ? "=" : "!"} ${m.yol.padEnd(48)} ${IS[m.durum]}  (${m.tur}, ${m.kayit})`);
}
const yazilacak = plan.filter((m) => m.durum === "yaz" || m.durum === "yanina");
if (!yazilacak.length) { console.log("\nYazılacak bir şey yok."); process.exit(0); }
if ((await sor(`\n${yazilacak.length} dosya yazılsın mı? (evet/hayır)`)).toLowerCase() !== "evet") {
  console.log("Vazgeçildi, hiçbir şey yazılmadı.");
  process.exit(0);
}
const yazilan = await planiUygula(plan);
console.log(`\n✓ ${yazilan.length} dosya yazıldı (anahtarlar 0600, ~/.ssh 0700).`);
console.log("Doğrulayın: ssh-keygen -lf ~/.ssh/<anahtar>.pub  →  passWault'taki \"Parmak izi\" alanıyla aynı olmalı.");
