#!/usr/bin/env node
/**
 * Bağlayıcı kurulumu — BİR KEZ, kullanıcı terminalde çalıştırır:  cd clients/mcp && npm run kur
 *
 * Sorulanlar: sunucu, ajan kullanıcı adı, ajan kasa parolası, 2FA kodu, sahip (sizin
 * kullanıcı adınız) ve asla listesi. Parola ve kod YALNIZ bu süreçte kullanılır; anahtarlığa
 * cihaz token'ı ve kasa ana anahtarı yazılır, ayar dosyasına sırlar yazılmaz.
 */
import os from "node:os";
import { Istemci } from "./src/istemci.mjs";
import { anahtarlikAc } from "./src/anahtarlik.mjs";
import { ayarYaz, AYAR_DOSYASI } from "./src/ayar.mjs";
import { cihazKaydet, sahipBul, anahtarligaYaz } from "./src/kurulum.mjs";
import { izinListesiDenetle } from "./src/politika.mjs";
import { sor, gizliSor } from "./src/tty.mjs";
import { CLIENT_VERSION } from "../../web/js/platform.js";

const sunucuAdresi = (await sor("passWault sunucusu", { varsayilan: "https://passwault.cemgora.com.tr" })).replace(/\/+$/, "");
const ajan = (await sor("Ajan hesabının kullanıcı adı", { varsayilan: "claude-ajan" })).toLowerCase();
const parola = await gizliSor(`${ajan} hesabının KASA parolası`);
const totp = await sor(`${ajan} hesabının 2FA kodu (Authenticator)`);
const cihazAdi = await sor("Cihaz adı (Ayarlar → Cihazlar'da görünür)", { varsayilan: `Claude bağlayıcısı — ${os.hostname()}` });

const istemci = new Istemci({ sunucu: sunucuAdresi, surum: CLIENT_VERSION });
console.log("\nAnahtar türetiliyor, cihaz kaydediliyor…");
const kayit = await cihazKaydet({ istemci, kullanici: ajan, parola, totp, cihazAdi });

const sahipAdi = await sor("\nKayıtların paylaşılacağı SAHİP (sizin passWault kullanıcı adınız)");
const sahip = await sahipBul({ istemci, kullanici: sahipAdi });
console.log(`\n${sahip.kullanici} kullanıcısının anahtar parmak izi:\n  ${sahip.parmak_izi}`);
console.log("passWault'ta Ayarlar → Güvenlik'te kendi parmak izinizle KARŞILAŞTIRIN.");
if ((await sor("Aynı mı? (evet/hayır)")).toLowerCase() !== "evet") {
  console.error("Kurulum durduruldu: parmak izi teyit edilmedi. (Cihaz kaydedildi; Ayarlar → Cihazlar'dan iptal edebilirsiniz.)");
  process.exit(1);
}

const asla = (await sor("\nASLA listesi — sırrın hiçbir koşulda gitmeyeceği sunucular (virgülle; ör. üretim alan adları)", { varsayilan: "" }))
  .split(",").map((x) => x.trim().toLowerCase()).filter(Boolean);
izinListesiDenetle([], asla);   // biçim denetimi (çözülemeyen desen hata verir)

const koleksiyon = process.platform === "linux" ? "Login" : null;
anahtarligaYaz(anahtarlikAc({ koleksiyon }), kayit);
await ayarYaz({
  sunucu: sunucuAdresi, kullanici: kayit.kullanici, cihaz_id: kayit.cihazId,
  sahip, asla, anahtarlik_koleksiyonu: koleksiyon,
});

console.log(`\n✓ Kuruldu. Ayar: ${AYAR_DOSYASI} (sır içermez). Kimlik işletim sisteminin anahtarlığında.`);
console.log("Claude Code'a ekleyin:");
console.log(`  claude mcp add passwault -- node ${new URL("./src/sunucu.mjs", import.meta.url).pathname}`);
console.log("Acil durdurma: passWault → Ayarlar → Cihazlar → bu cihazı iptal et.");
