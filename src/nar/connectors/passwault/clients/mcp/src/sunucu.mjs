#!/usr/bin/env node
/**
 * passWault Claude bağlayıcısı — MCP sunucusu (stdio).
 *
 * Claude Code'a ekleme:
 *   claude mcp add passwault -- node /var/www/passWault/clients/mcp/src/sunucu.mjs
 *
 * GÜVENLİK: Gizli bir değeri yalnız kayit_degeri döndürür — kayıtta "oku" izni varsa ya da
 * kullanıcı pencerede onaylarsa; ASLA listesine bağlı kayıt ve özel anahtar hiç (politika.mjs). Kullanım araçlarını
 * Claude Code'da "her zaman izin ver" listesine KOYMAYIN: her çağrıda onay sorulması,
 * okunan bir sayfanın ya da dosyanın oturumu kandırmasına karşı asıl korumadır.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { ayarOku } from "./ayar.mjs";
import { anahtarlikAc } from "./anahtarlik.mjs";
import { Kasa } from "./kasa.mjs";
import { kayitlariListele, kayitAyrinti, kayitDegeri, kayitOlustur, kayitGuncelle } from "./araclar.mjs";
import { sshAnahtariKaydet } from "./dis-kaynak.mjs";
import { kullanimYaz } from "./gunluk.mjs";
import { httpAraclari } from "./http.mjs";
import { insanaEvetHayir, insanaSor, insandanGirdi } from "./onay.mjs";
import { CLIENT_VERSION } from "../../../web/js/platform.js";

let kasaSozu = null;
/** Kasa ilk kullanımda açılır; açılamazsa bir sonraki çağrıda yeniden denenir. */
function kasa() {
  if (!kasaSozu) {
    kasaSozu = (async () => {
      const ayar = await ayarOku();
      return Kasa.ac({ ayar, anahtarlik: anahtarlikAc({ koleksiyon: ayar.anahtarlik_koleksiyonu ?? "Login" }), surum: CLIENT_VERSION });
    })().catch((e) => { kasaSozu = null; throw e; });
  }
  return kasaSozu;
}

const metin = (nesne) => ({ content: [{ type: "text", text: JSON.stringify(nesne, null, 2) }] });

/** Günlük için hedef sunucu (yalnız host; yol ve sorgu sır taşıyabilir). */
const hedefHost = (url) => { try { return new URL(String(url)).host; } catch { return undefined; } };

/** Aracı sarmalar: kasayı açar, sonucu JSON metne çevirir, kullanımı günlüğe (değersiz) yazar. */
const sar = (ad, fn) => async (girdi) => {
  const hedef = girdi?.url ? hedefHost(girdi.url) : undefined;
  try {
    const sonuc = await fn(await kasa(), girdi || {});
    await kullanimYaz({ arac: ad, kayit: girdi?.kayit ?? sonuc?.kayit?.id ?? sonuc?.id ?? null, hedef, sonuc: "tamam",
      ...(sonuc?.durum ? { durum: sonuc.durum } : {}), ...(sonuc?.izin ? { izin: sonuc.izin } : {}) });
    return metin(sonuc);
  } catch (e) {
    await kullanimYaz({ arac: ad, kayit: girdi?.kayit ?? null, hedef, sonuc: "hata", hata: String(e?.message || e) });
    return { isError: true, content: [{ type: "text", text: String(e?.message || e) }] };
  }
};

// Oturumlar (çerezler, tokenlar) bu sürecin belleğinde; bağlayıcı yeniden başlayınca silinir.
const http = httpAraclari({ insanaSor, insandanGirdi });

const alanSemasi = z.object({
  etiket: z.string().min(1).describe("Alan adı, ör. \"Kullanıcı adı\", \"Parola\", \"Giriş adresi\""),
  deger: z.string().optional().describe("Değer. Açık alanlar ve zaten bildiğiniz test değerleri (ör. seed dosyasından) için. "
    + "Diskteki ya da kullanıcının bildiği bir SIRRI okuyup buraya YAZMAYIN (konuşmaya girer): dosyadan, sor ya da uret kullanın"),
  dosyadan: z.string().optional().describe("Değeri bu dosyadan BAĞLAYICI okur (ör. ~/.config/arac/token); içerik size dönmez, kullanıcı pencerede onaylar. "
    + "Alan her zaman gizlidir. SSH özel anahtarı için ssh_anahtari_kaydet aracını kullanın"),
  sor: z.boolean().optional().describe("Değeri kullanıcı bir pencereye girer (ör. size söylenmemesi gereken bir parola); değer size dönmez"),
  uret: z.union([z.boolean(), z.object({ uzunluk: z.number().int().min(12).max(128).optional(), semboller: z.boolean().optional() })])
    .optional().describe("Parolayı bağlayıcı üretsin (değer size GÖSTERİLMEZ, doğrudan kayda yazılır)"),
  gizli: z.boolean().optional().describe("Alan gizli mi (parola, anahtar). uret ile varsayılan true"),
  tip: z.enum(["text", "secret", "url", "multiline", "email", "date"]).optional(),
  sil: z.boolean().optional().describe("Yalnız kayit_guncelle: bu alanı kaldır"),
});

const TALIMAT = [
  "passWault bağlayıcısı: sırlar (parola, token, özel anahtar) bu konuşmaya hiç girmeden passWault'ta saklanır ve kullanılır.",
  "Yeni bir sırrı kaydederken değeri KENDİNİZ OKUMAYIN ve deger olarak vermeyin:",
  "- diskteki SSH özel anahtarı → ssh_anahtari_kaydet {dosya: \"~/.ssh/ad\"} (öteki SSH kayıtlarıyla aynı biçim; parolasını kullanıcı girer);",
  "- diskteki başka bir sır (token dosyası, sertifika anahtarı) → kayit_olustur alanında {etiket, dosyadan: \"yol\"};",
  "- kullanıcının bildiği parola → {etiket, sor: true}; yeni parola → {etiket, uret: true}.",
  "Bu yollarla gelen değer size dönmez; kullanıcı her seferinde pencerede onaylar.",
  "Kullanım izni: kaydı oluştururken ajan_izni ve izinli_sunucular verin; kullanıcı onları aynı onay penceresinde görür.",
  "Sonradan izinli olmayan bir sunucu gerekirse doğrudan http_giris / http_istek (ya da ssh) çağırın: bağlayıcı kullanıcıya bir pencerede sorar (bu sefer / her zaman).",
  "Test kullanıcısının parolasını tarayıcıdaki bir forma ya da bir test betiğine YAZMANIZ gerekiyorsa kayit_degeri {kayit, alan: \"Parola\"} kullanın: "
    + "kayıtta \"oku\" izni varsa değer döner, yoksa kullanıcıya bir kez sorulur. Yeni test kullanıcısı oluştururken ajan_izni'ne \"oku\" ekleyin. "
    + "Yalnız bir HTTP API'ye giriş gerekiyorsa http_giris daha iyidir (değer konuşmaya girmez).",
  "Kullanıcıdan passWault'ta alan düzenlemesini istemeyin.",
].join("\n");

const sunucu = new McpServer({ name: "passwault", version: CLIENT_VERSION }, { instructions: TALIMAT });

sunucu.registerTool("kayitlari_listele", {
  title: "passWault kayıtlarını listele",
  description: "Bağlayıcının (claude-ajan hesabı) erişebildiği passWault kayıtlarının başlık, tür ve açıklamalarını listeler. "
    + "Kullanıcının ajana paylaştıkları ve ajanın kendi oluşturdukları. Alan değeri döndürmez.",
  inputSchema: { arama: z.string().optional().describe("Başlık ya da açıklamada geçen metin") },
  annotations: { readOnlyHint: true },
}, sar("kayitlari_listele", kayitlariListele));

sunucu.registerTool("kayit_ayrinti", {
  title: "passWault kaydının ayrıntısı",
  description: "Bir kaydın alanlarını gösterir. GİZLİ alanların değeri ASLA döndürülmez (yalnız dolu olup olmadığı). "
    + "Kayıt kimlikle ya da tam başlıkla verilir. İzinler ve izinli sunucular da gösterilir.",
  inputSchema: { kayit: z.string().describe("Kayıt kimliği (UUID) ya da tam başlığı") },
  annotations: { readOnlyHint: true },
}, sar("kayit_ayrinti", kayitAyrinti));

sunucu.registerTool("kayit_degeri", {
  title: "Test kullanıcısının parolasını al",
  description: "Bir kaydın GİZLİ alanının değerini döndürür — test kullanıcısının parolasını tarayıcıdaki giriş formuna ya da bir test "
    + "betiğine yazmak için. Değer konuşmaya girer: yalnız gerçekten yazmanız gerektiğinde çağırın; HTTP API girişinde http_giris kullanın. "
    + "Kayıtta \"oku\" izni varsa hemen döner, yoksa kullanıcıya ekranda sorulur (bu sefer / her zaman). "
    + "ASLA listesindeki sunuculara bağlı kayıtların ve özel anahtarların değeri hiçbir koşulda verilmez.",
  inputSchema: {
    kayit: z.string().describe("Kayıt kimliği (UUID) ya da tam başlığı"),
    alan: z.string().optional().describe("Gizli alanın etiketi, ör. \"Parola\" (verilmezse dolu gizli alanların hepsi)"),
  },
}, sar("kayit_degeri", (k, g) => kayitDegeri(k, g, { insanaSor })));

sunucu.registerTool("kayit_olustur", {
  title: "passWault'a yeni kayıt (ör. test kullanıcısı)",
  description: "Ajanın kasasında yeni kayıt oluşturur ve kullanıcıya DÜZENLEYEBİLİR paylaşır (kullanıcı passWault'ta görür). "
    + "Parolayı bilmiyorsanız {etiket:\"Parola\", uret:true} verin: bağlayıcı üretir, size göstermez. "
    + "Diskteki bir sır için {etiket, dosyadan:\"yol\"}, kullanıcının bildiği için {etiket, sor:true} (değer size dönmez; ajan_izni verirseniz kullanıcı onay penceresinde görür). "
    + "ajan_izni (ssh/http/komut/oku) ve izinli_sunucular yalnız OLUŞTURURKEN verilebilir. Test kullanıcısında \"oku\" verin: "
    + "parolayı sonra kayit_degeri ile alıp tarayıcıya yazabilirsiniz. ssh/http için izinli_sunucular gerekir.",
  inputSchema: {
    baslik: z.string().min(1),
    tur: z.enum(["login", "apikey", "cert", "note", "custom"]).optional(),
    aciklama: z.string().optional(),
    alanlar: z.array(alanSemasi).optional(),
    ajan_izni: z.array(z.enum(["ssh", "http", "komut", "oku"])).optional()
      .describe("ssh/http: sır bu sunuculara gider; oku: değeri kayit_degeri ile size verilir (test kullanıcıları için)"),
    izinli_sunucular: z.array(z.string()).optional().describe("Sırrın gönderilebileceği sunucular: \"test.ornek.com\", \"*.staging.ornek.com\", \"10.0.0.5:8080\""),
  },
}, sar("kayit_olustur", (k, g) => kayitOlustur(k, g, { insanaEvetHayir, insandanGirdi })));

sunucu.registerTool("kayit_guncelle", {
  title: "passWault kaydını güncelle",
  description: "Ajanın kaydını ya da ajana DÜZENLEYEBİLİR paylaşılmış kaydı günceller (salt-okunur paylaşımlar değiştirilemez). "
    + "Parola yenilemek için {etiket:\"Parola\", uret:true}; diskteki yeni değer için {etiket, dosyadan:\"yol\"}, kullanıcıdan {etiket, sor:true}. "
    + "İzin alanları bu araçla değiştirilemez.",
  inputSchema: {
    kayit: z.string().describe("Kayıt kimliği ya da tam başlığı"),
    baslik: z.string().optional(),
    aciklama: z.string().optional(),
    alanlar: z.array(alanSemasi).optional(),
  },
}, sar("kayit_guncelle", (k, g) => kayitGuncelle(k, g, { insanaEvetHayir, insandanGirdi })));

sunucu.registerTool("ssh_anahtari_kaydet", {
  title: "SSH anahtarını passWault'a kaydet (içerik size gösterilmez)",
  description: "Diskteki bir SSH ÖZEL anahtar dosyasını öteki SSH kayıtlarıyla aynı biçimde passWault'a kaydeder: özel ve açık anahtar, "
    + "parmak izi, ~/.ssh/config'teki kullanım yeri, geri yükleme notu. Dosyayı BAĞLAYICI okur; içerik size dönmez — anahtarı kendiniz okumayın. "
    + "Kullanıcı pencerede onaylar; anahtar parolalıysa parolayı kullanıcı girer. Anahtar zaten kayıtlıysa yeni kayıt açılmaz. "
    + "Kayıt kullanıcıya düzenlenebilir paylaşılır. Anahtarı bir sunucuda ilk kullandığınızda (ssh + passwault-askpass) kullanıcıya sorulur.",
  inputSchema: {
    dosya: z.string().min(1).describe("Özel anahtar dosyasının yolu, ör. ~/.ssh/id_ed25519_deploy (.pub DEĞİL)"),
    kullanildigi_yer: z.string().optional().describe("Anahtarın nerede kullanıldığı, ~/.ssh/config'te eşleşme yoksa yazılır; ör. \"vm101 (root@192.168.1.101)\""),
    parola: z.enum(["sor", "yok"]).optional().describe("Anahtar parolası: verilmezse, anahtar parolalıysa kullanıcıya sorulur. \"yok\": parola kaydedilmez"),
  },
}, sar("ssh_anahtari_kaydet", (k, g) => sshAnahtariKaydet(k, g, { insanaEvetHayir, insandanGirdi })));

const YER_TUTUCULAR = "Yer tutucular (değeri bağlayıcı koyar, size gösterilmez): {{kullanici}}, {{parola}}, "
  + "{{basic}} (base64 kullanıcı:parola), {{alan:Etiket}}, {{token}} / {{token:ad}} (oturumda yakalanan token).";
const istekAlanlari = {
  basliklar: z.record(z.string(), z.string()).optional().describe("İstek başlıkları; değerlerde yer tutucu kullanılabilir, ör. {\"Authorization\": \"Bearer {{token}}\"}"),
  json: z.any().optional().describe("JSON gövde (nesne); dizelerde yer tutucu kullanılabilir"),
  form: z.record(z.string(), z.string()).optional().describe("application/x-www-form-urlencoded gövde"),
  govde: z.string().optional().describe("Ham gövde (json/form yerine)"),
};

sunucu.registerTool("http_giris", {
  title: "Web uygulamasına giriş (parola görünmeden)",
  description: "Bir passWault kaydının kullanıcı adı ve parolasıyla giriş isteği atar. Çerezler ve yanıttaki tokenlar "
    + "bağlayıcının OTURUMUNDA kalır; size yalnız adları döner. Gövde verilmezse {\"username\":\"{{kullanici}}\",\"password\":\"{{parola}}\"} JSON gönderilir. "
    + YER_TUTUCULAR + " Adres kaydın 'Ajan izinli sunucular'ında değilse kullanıcıya ekranda sorulur. "
    + "kayit verilmezse url'nin sunucusuna uyan kayıt aranır; yoksa kullanıcıdan EKRANDAKİ PENCEREYLE kullanıcı adı ve parola istenir "
    + "ve passWault'a kaydedilir. Giriş 401/403 ile reddedilirse kullanıcıya doğru parola sorulur. Dönen 'oturum' adını http_istek'te kullanın.",
  inputSchema: {
    kayit: z.string().optional().describe("Kayıt kimliği ya da tam başlığı (verilmezse url'nin sunucusuna göre bulunur)"),
    url: z.string().optional().describe("Giriş ucu, ör. https://test.ornek.com/api/login (verilmezse kaydın 'Giriş adresi')"),
    yontem: z.string().optional().describe("Varsayılan POST"),
    oturum: z.string().optional().describe("Oturum adı (varsayılan: kaydın başlığı)"),
    ...istekAlanlari,
  },
}, sar("http_giris", (k, g) => http.giris(k, g)));

sunucu.registerTool("http_istek", {
  title: "Oturumlu ya da sırlı HTTP isteği",
  description: "http_giris oturumunun çerezleriyle ya da bir kaydın alanlarıyla istek atar. " + YER_TUTUCULAR
    + " Adres oturumun kaydının izinli sunucularında olmalı (değilse kullanıcıya sorulur). Yanıttaki sırlar ve tokenlar ••••. "
    + "Sır gerektirmeyen istekler için Bash'te curl kullanın.",
  inputSchema: {
    url: z.string().describe("Tam adres"),
    yontem: z.string().optional().describe("Varsayılan GET"),
    oturum: z.string().optional().describe("http_giris'in döndürdüğü oturum adı"),
    kayit: z.string().optional().describe("Oturum yoksa: alanları kullanılacak kayıt (ör. API anahtarı)"),
    ...istekAlanlari,
  },
}, sar("http_istek", (k, g) => http.istek(k, g)));

await sunucu.connect(new StdioServerTransport());
