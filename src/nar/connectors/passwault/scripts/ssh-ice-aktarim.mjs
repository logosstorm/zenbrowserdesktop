#!/usr/bin/env node
/**
 * SSH anahtarlarını passWault'a içe aktarılabilir ŞİFRELİ bir dosyaya dönüştürür.
 *
 * Her anahtar çifti için bir kayıt üretir (özel anahtar "gizli çok satırlı" alanda) ve
 * `~/.ssh/config` için ayrı bir kayıt. Hepsi "SSH anahtarları" kategorisine yerleşir
 * (PW_SSH_KATEGORI ile değiştirilebilir; kategori yoksa içe aktarım oluşturur). Dosya, passWault'un dışa aktarımıyla AYNI kodla
 * (web/js/crypto.js → encryptExport) sizin seçtiğiniz parolayla şifrelenir; passWault'ta
 * Ayarlar → Aktarım → İçe aktar ile yüklenir ve aynı parola sorulur.
 *
 * Bu betik anahtarları YALNIZ bu makinede okur; ağa hiçbir şey göndermez. Çıktı dosyası
 * 0600 izinle yazılır. İçe aktardıktan sonra silin:  shred -u <dosya>
 *
 * Kullanım:
 *   node scripts/ssh-ice-aktarim.mjs [ssh-dizini] [çıktı-dosyası]
 *     ssh-dizini     varsayılan ~/.ssh
 *     çıktı-dosyası  varsayılan ~/passwault-ssh-ice-aktarim-<makine>.json
 *
 * Parola etkileşimli terminalden, ekrana yazılmadan iki kez sorulur.
 * (PW_EXPORT_PASS ortam değişkeni YALNIZ otomatik testler içindir.)
 */
import { readFile, readdir, writeFile, stat } from "node:fs/promises";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";

const require_ = createRequire(import.meta.url);
const MAKINE = os.hostname();
const SSH_DIR = path.resolve(process.argv[2] || path.join(os.homedir(), ".ssh"));
const CIKTI = path.resolve(process.argv[3] || path.join(os.homedir(), `passwault-ssh-ice-aktarim-${MAKINE}.json`));
/** Kayıtların yerleşeceği kategori; içe aktarım yoksa oluşturur. */
const KATEGORI = process.env.PW_SSH_KATEGORI || "SSH anahtarları";

// ------------------------------------------------------------------ yardımcılar

/** OpenSSH açık anahtar satırından `ssh-keygen -lf` ile aynı SHA256 parmak izi. */
export function parmakIzi(pubSatiri) {
  const blob = Buffer.from(String(pubSatiri).trim().split(/\s+/)[1] || "", "base64");
  return "SHA256:" + createHash("sha256").update(blob).digest("base64").replace(/=+$/, "");
}

/**
 * ~/.ssh/config → { "<identity dosyası mutlak yolu>": ["vm101 192.168.1.101 (root@192.168.1.101)", ...] }
 * Basit ayrıştırıcı: Host blokları, HostName, User, IdentityFile. Match blokları yok sayılır.
 */
export function configEslesmeleri(metin, sshDir, ev = os.homedir()) {
  const sonuc = {};
  let blok = null;
  const ekle = () => {
    if (!blok) return;
    const hedef = blok.hostName ? `${blok.user ? blok.user + "@" : ""}${blok.hostName}` : null;
    const ad = blok.desen.join(" ") === "*" ? "her sunucu (Host *)" : blok.desen.join(" ") + (hedef ? ` (${hedef})` : "");
    for (const f of blok.kimlikler) (sonuc[f] ||= []).push(ad);
  };
  for (const ham of String(metin).split("\n")) {
    const satir = ham.replace(/#.*/, "").trim();
    if (!satir) continue;
    const m = /^(\S+)\s*=?\s*(.*)$/.exec(satir);
    if (!m) continue;
    const [, anahtar, deger] = m;
    const k = anahtar.toLowerCase();
    if (k === "host") { ekle(); blok = { desen: deger.split(/\s+/), kimlikler: [], hostName: "", user: "" }; }
    else if (k === "match") { ekle(); blok = null; }
    else if (!blok) continue;
    else if (k === "hostname") blok.hostName = deger;
    else if (k === "user") blok.user = deger;
    else if (k === "identityfile") {
      const yol = deger.replace(/^"|"$/g, "").replace(/^~(?=\/)/, ev);
      blok.kimlikler.push(path.resolve(sshDir, yol));
    }
  }
  ekle();
  return sonuc;
}

/**
 * ~/.ssh/config → { "<identity mutlak yolu>": ["vm101", "192.168.1.101", ...] }
 * Joker desenler ("*", "*.x") HARİÇ: bağlayıcının izin listesine yalnız somut sunucular girer.
 */
export function configSunuculari(metin, sshDir, ev = os.homedir()) {
  const sonuc = {};
  let blok = null;
  const ekle = () => {
    if (!blok) return;
    const somut = blok.desen.filter((d) => !/[*?!]/.test(d));
    if (!somut.length) return;                          // yalnız joker blok (Host *) → somut sunucu yok
    const hepsi = [...somut, ...(blok.hostName ? [blok.hostName] : [])].map((x) => x.toLowerCase());
    for (const f of blok.kimlikler) sonuc[f] = [...new Set([...(sonuc[f] || []), ...hepsi])];
  };
  for (const ham of String(metin).split("\n")) {
    const satir = ham.replace(/#.*/, "").trim();
    const m = /^(\S+)\s*=?\s*(.*)$/.exec(satir);
    if (!m) continue;
    const k = m[1].toLowerCase(), deger = m[2];
    if (k === "host") { ekle(); blok = { desen: deger.split(/\s+/), kimlikler: [], hostName: "" }; }
    else if (k === "match") { ekle(); blok = null; }
    else if (!blok) continue;
    else if (k === "hostname") blok.hostName = deger;
    else if (k === "identityfile") {
      blok.kimlikler.push(path.resolve(sshDir, deger.replace(/^"|"$/g, "").replace(/^~(?=\/)/, ev)));
    }
  }
  ekle();
  return sonuc;
}

async function parolaSor(soru) {
  if (process.env.PW_EXPORT_PASS) return process.env.PW_EXPORT_PASS;   // yalnız testler
  if (!process.stdin.isTTY) throw new Error("parola için etkileşimli bir terminal gerekli");
  process.stdout.write(soru);
  const stdin = process.stdin;
  return new Promise((resolve) => {
    let buf = "";
    const bitir = () => { stdin.setRawMode(false); stdin.pause(); stdin.off("data", oku); process.stdout.write("\n"); };
    const oku = (parca) => {
      for (const c of parca) {
        if (c === "\r" || c === "\n") { bitir(); return resolve(buf); }
        if (c === "\u0003") { bitir(); process.exit(130); }               // Ctrl+C
        if (c === "\u007f" || c === "\b") { buf = buf.slice(0, -1); continue; }
        buf += c;
      }
    };
    stdin.setRawMode(true);
    stdin.setEncoding("utf8");
    stdin.on("data", oku);
    stdin.resume();
  });
}

export const geriYuklemeNotu = (ad, iz) => [
  "Geri yükleme (yeni ya da kurtarılan makinede):",
  "1) Bu kayıtta \"Özel anahtar\" alanının ⧉ Kopyala düğmesine basın.",
  `2) Terminal:  umask 077; mkdir -p ~/.ssh; cat > ~/.ssh/${ad}`,
  "   yapıştırın, ardından Ctrl+D.",
  `3) "Açık anahtar" için aynısı:  cat > ~/.ssh/${ad}.pub   (yapıştır, Ctrl+D)`,
  `4) chmod 700 ~/.ssh; chmod 600 ~/.ssh/${ad}; chmod 644 ~/.ssh/${ad}.pub`,
  `5) Doğrulayın:  ssh-keygen -lf ~/.ssh/${ad}.pub   →  ${iz}`,
  "Ayrıca \"SSH config\" kaydındaki ~/.ssh/config içeriğini geri koyun.",
  "",
  "Claude bağlayıcısı: kayıt ajana paylaşılmışsa, Claude'un ssh'si bu kaydın sırrını istediğinde",
  "listede olmayan sunucular için size sorulur (bu sefer / her zaman / reddet).",
].join("\n");

// ------------------------------------------------------------------ ana akış

async function main() {
  const dosyalar = (await readdir(SSH_DIR)).sort();
  let configMetni = "";
  try { configMetni = await readFile(path.join(SSH_DIR, "config"), "utf8"); } catch { /* config yok */ }
  const eslesme = configEslesmeleri(configMetni, SSH_DIR);
  const somutSunucular = configSunuculari(configMetni, SSH_DIR);

  const items = [];
  const ozet = [];
  for (const pub of dosyalar.filter((f) => f.endsWith(".pub"))) {
    const ad = pub.slice(0, -4);
    const ozelYol = path.join(SSH_DIR, ad);
    let ozel;
    try {
      if (!(await stat(ozelYol)).isFile()) continue;
      ozel = await readFile(ozelYol, "utf8");
    } catch { continue; }                                   // özel anahtarı olmayan .pub
    if (!/^-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(ozel)) continue;

    const acik = await readFile(path.join(SSH_DIR, pub), "utf8");
    const iz = parmakIzi(acik);
    const yorum = acik.trim().split(/\s+/).slice(2).join(" ");
    const tur = acik.trim().split(/\s+/)[0];
    const yerler = eslesme[ozelYol] || [];

    items.push({
      category: KATEGORI,
      preview: {
        title: `SSH — ${ad}`,
        kind: "custom",
        tags: [],
        description: `${MAKINE} · ${tur}${yorum ? " · " + yorum : ""}`,
      },
      data: {
        fields: [
          { label: "Özel anahtar", value: ozel, type: "multiline", secret: true },
          { label: "Açık anahtar", value: acik, type: "multiline", secret: false },
          { label: "Dosya", value: `~/.ssh/${ad}`, type: "text", secret: false },
          { label: "Parmak izi", value: iz, type: "text", secret: false },
          { label: "Kullanıldığı yer", type: "text", secret: false,
            value: yerler.length ? yerler.join("; ") : "~/.ssh/config'te yok (ssh -i ile kullanılıyor olabilir)" },
          { label: "Makine", value: MAKINE, type: "text", secret: false },
          // Claude bağlayıcısı (clients/mcp): izin KASITLI OLARAK BOŞ — Claude bu anahtarı ancak
          // kullanıcı buraya "ssh" yazarsa kullanır. Sunucular config'ten (somut olanlar).
          { label: "Ajan izni", value: "", type: "text", secret: false },
          { label: "Ajan izinli sunucular", value: (somutSunucular[ozelYol] || []).join(", "), type: "text", secret: false },
        ],
        notes: geriYuklemeNotu(ad, iz),
      },
    });
    ozet.push(`  SSH — ${ad.padEnd(28)} ${iz}  ${yerler.length ? "→ " + yerler.join("; ") : ""}`);
  }

  if (configMetni) {
    items.push({
      category: KATEGORI,
      preview: { title: `SSH config — ${MAKINE}`, kind: "note", tags: [], description: `${MAKINE} · ~/.ssh/config` },
      data: {
        fields: [{ label: "~/.ssh/config", value: configMetni, type: "multiline", secret: false }],
        notes: "Geri yükleme: içeriği ~/.ssh/config dosyasına koyun, ardından  chmod 600 ~/.ssh/config",
      },
    });
    ozet.push(`  SSH config — ${MAKINE}`);
  }

  if (!items.length) throw new Error(`${SSH_DIR} içinde özel anahtarı olan bir anahtar çifti bulunamadı`);

  console.log(`${SSH_DIR} → ${items.length} kayıt (kategori: ${KATEGORI}):`);
  console.log(ozet.join("\n"));
  console.log("");

  const p1 = await parolaSor("İçe aktarım dosyası parolası (en az 12 karakter): ");
  if (p1.length < 12) throw new Error("parola en az 12 karakter olmalı");
  const p2 = await parolaSor("Parola (tekrar): ");
  if (p1 !== p2) throw new Error("parolalar eşleşmiyor");

  const sodium = require_("libsodium-wrappers-sumo");
  await sodium.ready;
  globalThis.sodium = sodium;
  const C = await import("../web/js/crypto.js");
  await C.ready();

  const dosya = await C.encryptExport({ items }, p1);
  await writeFile(CIKTI, JSON.stringify(dosya, null, 2), { mode: 0o600 });

  console.log(`\n✓ ${CIKTI}  (0600, şifreli)`);
  console.log("  passWault → Ayarlar → Aktarım → İçe aktar → bu dosya → aynı parola.");
  console.log(`  İçe aktardıktan sonra silin:  shred -u ${CIKTI}`);
}

// Testler fonksiyonları içe aktarabilsin diye ana akış yalnız doğrudan çalıştırılınca koşar.
if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((e) => { console.error("HATA:", e.message); process.exit(1); });
}
