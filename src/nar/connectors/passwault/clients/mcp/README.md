# passWault Claude bağlayıcısı (MCP)

Claude Code oturumlarının passWault'taki sırları **görmeden kullanmasını** sağlar. Tasarım
ve kararlar: [docs/CLAUDE-BAGLAYICI.md](../../docs/CLAUDE-BAGLAYICI.md).

- Claude kayıtların başlığını ve gizli olmayan alanlarını görür. **Gizli alanların değeri
  hiçbir araç sonucunda yoktur.**
- Bağlayıcı **ayrı bir passWault kullanıcısıdır** (`claude-ajan`). Yalnız ona paylaştığın
  kayıtları çözebilir. Kasanın geri kalanı kriptografik olarak görünmez.
- Ajanın oluşturduğu kayıtlar (ör. test kullanıcıları) sana **düzenleyebilir** paylaşılır,
  passWault'ta görür ve düzenlersin.

## Kurulum (bir kez)

**1. Ajan hesabını aç.** Davet bağlantısını kendin üret ve kendin aç: bağlantı bir kurulum
anahtarıdır, Claude'un görmesi gerekmez.

```bash
ssh root@192.168.1.8 'cd /opt/passwault && set -a && . /etc/passwault/passwault.env && set +a && node src/cli.ts user:create claude-ajan'
```

Çıkan bağlantıyı tarayıcıda aç. Ajan için **ayrı** bir kasa parolası belirle, 2FA'yı
Authenticator'a ekle ve kurtarma kodunu sakla.

**2. Bağlayıcıyı kur.** Terminalde, sırları sen gir:

```bash
cd /var/www/passWault/clients/mcp && npm ci && npm run kur
```

Sorulanlar: sunucu, ajan kullanıcı adı, ajanın kasa parolası, 2FA kodu, **sahip** (senin
kullanıcı adın) ve **asla listesi**. Sahibin anahtar parmak izi gösterilir. passWault'ta
Ayarlar → Güvenlik'teki kendi parmak izinle karşılaştır. Bu adımdan sonra:

- Anahtarlığa (Linux'ta girişle açılan **Login** koleksiyonu) cihaz token'ı ve ajanın kasa
  ana anahtarı yazılır.
- `~/.config/passwault-ajan/ayar.json` dosyasına yalnız sır olmayan ayarlar yazılır.

**3. Claude Code'a ekle:**

```bash
claude mcp add passwault -- node /var/www/passWault/clients/mcp/src/sunucu.mjs
```

**4. Kayıtları ajana ver.** passWault'ta Ayarlar → Kategoriler → **👥 Paylaş** ile bir
kategoriyi (ör. "SSH anahtarları") `claude-ajan` ile paylaş. Bir kaydı **kullanabilmesi**
için kayıtta iki alan gerekir:

| Alan | Örnek | Anlamı |
|---|---|---|
| `Ajan izni` | `ssh` · `http` · `komut` · `oku` | Bu sır neyle kullanılabilir. `oku`: değeri Claude'a verilir (test kullanıcıları). **Boşsa kullanılamaz** |
| `Ajan izinli sunucular` | `test.ornek.com, *.staging.ornek.com` | Sır yalnız bunlara gider |

Paylaşmak tek başına kullanım izni **değildir**. İzin alanlarını yalnız sen passWault'ta
değiştirirsin, bağlayıcının araçları bu alanlara dokunamaz.

## Araçlar

| Araç | Ne yapar |
|---|---|
| `kayitlari_listele` | Erişilebilen kayıtların başlık, tür ve açıklamaları |
| `kayit_ayrinti` | Alanlar. Gizli alanın yalnız dolu olup olmadığı görünür, notlar dönmez |
| `kayit_olustur` | Yeni kayıt, ör. test kullanıcısı. `{"etiket":"Parola","uret":true}` ile parolayı bağlayıcı üretir, Claude görmez. Sana düzenleyebilir paylaşılır |
| `kayit_guncelle` | Ajanın kaydı ya da ajana düzenleyebilir paylaşılmış kayıt. İzin alanları değiştirilemez |
| `kayit_degeri` | Gizli alanın **değerini** Claude'a verir: test kullanıcısının parolasını tarayıcıdaki forma ya da bir test betiğine yazmak için. Kayıtta `oku` varsa sormadan, yoksa sana sorulur (bu sefer / her zaman → kayda `oku` yazılır). Asla listesindeki sunuculara bağlı kayıtların ve özel anahtarların değeri hiçbir koşulda verilmez |
| `ssh_anahtari_kaydet` | Diskteki SSH özel anahtarını öteki SSH kayıtlarıyla aynı biçimde kaydeder (açık anahtar, parmak izi, config'teki kullanım yeri, geri yükleme notu). Sen onaylarsın; anahtar parolalıysa parolasını sen girersin |

### Claude'un görmediği sırlar

Bir oturum diskte bir sır oluşturduğunda (`ssh-keygen`, bir aracın yazdığı token dosyası)
içeriği okuyup `deger` olarak vermez; o zaman sır konuşmaya yazılırdı. Bunun yerine:

| Kaynak | Alan girdisi | Ne olur |
|---|---|---|
| Dosya | `{"etiket":"Token","dosyadan":"~/.config/arac/token"}` | Dosyayı bağlayıcı okur. Pencerede hangi dosyanın hangi alana yazılacağını görür, onaylarsın |
| Sen | `{"etiket":"Parola","sor":true}` | Değeri bir pencereye sen girersin |
| SSH özel anahtarı | `ssh_anahtari_kaydet {"dosya":"~/.ssh/ad"}` | Yukarıdaki tablo |

Bu yollarla gelen alan her zaman gizlidir ve değeri Claude'a dönmez. Reddedersen hiçbir şey
yazılmaz.

**Kullanım izni ayrıca sorulmaz, aynı pencerede durur.** Claude kaydı oluştururken
`ajan_izni` ve `izinli_sunucular` verirse onay penceresi "Claude bu kaydı http ile şu
sunucularda kullanabilecek: …" der; tek onay ikisini birden kapsar. Sonradan listede olmayan
bir sunucu gerekirse Claude doğrudan isteği yapar, bağlayıcı sorar (*bu sefer / her zaman /
reddet*); "her zaman" kayda yazılır. passWault'ta alan düzenlemen gerekmez.

Neden hiç sormadan değil: dosyadan gelen sırrı Claude üretmedi, diskteki gerçek bir anahtar ya
da token olabilir. Hem okuyup hem nereye gideceğine kendisi karar verebilseydi, okuduğu bir
sayfanın kandırdığı bir oturum herhangi bir dosyayı dışarı taşıyabilirdi. Claude'un kendi
ürettiği parola (`uret`) için onay sorulmaz.
Tek satırlık dosyanın sonundaki satır sonu değere girmez; dosya en çok 64 KiB, metin olmalı.
| `http_giris` | Kaydın kullanıcı adı ve parolasıyla web uygulamasına giriş. Çerezler ve tokenlar bağlayıcıda kalır |
| `http_istek` | Giriş oturumuyla ya da bir kaydın alanlarıyla (ör. API anahtarı) istek. Yanıttaki sırlar `••••` |

## SSH: normal ssh ile

Ayrı bir ssh çalıştırıcısı **yok**. Claude Bash'te `ssh`, `scp`, `rsync` ve `git` kullanır,
bağlayıcı bunlara dokunmaz. Diskteki anahtarlar her zamanki gibi çalışır.

**Parola ve anahtar parolası** passWault'tan, ssh'nin kendi mekanizmasıyla gelir. Claude Code'a
ekle (`~/.claude/settings.json`):

```json
"env": {
  "SSH_ASKPASS": "/var/www/passWault/clients/mcp/bin/passwault-askpass",
  "SSH_ASKPASS_REQUIRE": "force"
}
```

ssh parola ya da anahtar parolası isteyince `passwault-askpass` ilgili kaydı bulur ve değeri
**doğrudan ssh'ye** verir. Sunucu kaydın listesinde değilse ekrana düğmeli bir bildirim gelir:
**Bu sefer / Her zaman / Reddet**. "Her zaman" seçersen sunucu kayda yazılır ve bir daha
sorulmaz. Bunun için SSH kategorisi ajana **düzenleyebilir** paylaşılmış olmalı. Yanıt vermezsen
istek reddedilir. Yeni sunucu anahtarı onayı da sana sorulur.

Kayıt belirsizse Claude kaydı başlığıyla belirtir: `PW_KAYIT="Test sunucusu — deploy" ssh deploy@…`

**Yeni sırlar passWault'a kaydedilir.** passWault'ta kaydı olmayan bir sunucu parola isterse
ekrana bir parola penceresi gelir. Girdiğin parola ssh'ye verilir ve passWault'a yeni kayıt olarak
yazılır (`SSH — kullanıcı@sunucu`, sana düzenlenebilir paylaşılır). Pencerede *Sonraki
bağlantılarda* "Sormadan kullan" (varsayılan) ya da "Her seferinde sor" seçilir. Aynı durum
passWault'ta olmayan parolalı bir anahtar için de geçerlidir: anahtar dosyası ve parolası birlikte
kaydedilir. Anahtar kayıtlıysa ama parolası yoksa parola o kayda eklenir.

- **Yanlış parola kendini onarır:** ssh aynı soruyu aynı bağlantıda yeniden sorarsa önceki
  yanıt reddedilmiştir. Doğrusu sorulur ve kayıt güncellenir.
- **Yeni cihaz:** sunucu anahtarı ilk kez soruluyorsa, bu bağlantıda kullanılabilecek ve
  passWault'ta olmayan anahtarlar varsa kaydedilmeleri önerilir (*Kaydet / Şimdi değil*).
- **Doğrulama kodu (2FA):** pencereyle sana sorulur, ssh'ye verilir, kaydedilmez.

Bu kayıtlar ajanın kasasında oluşur. passWault'ta "SSH anahtarları" kategorisine sen taşırsın
(kategori kişiye özeldir).

> ⚠️ Pencereyi yalnız beklediğin bir bağlantıda doldur. Claude aynı kullanıcıyla çalıştığı için
> benzer bir pencere de açabilir. **passWault ana parolanı bu pencereye asla girme.**

**Çökmeden sonra geri yükleme:** Yeni makinede `npm ci && npm run kur` çalıştır, ardından:

```bash
npm run ssh-geri-yukle
```

Önce plan gösterilir. Var olan dosyaların üstüne yazılmaz. `~/.ssh/config` varsa
passWault'taki sürüm yanına `config.passwault` olarak yazılır.

## HTTP: web uygulamalarına giriş

Claude isteği **yer tutucularla** tarif eder, değerleri bağlayıcı koyar:

| Yer tutucu | Değer |
|---|---|
| `{{kullanici}}` | Kaydın "Kullanıcı adı" (ya da "E-posta") alanı |
| `{{parola}}` | Kaydın "Parola" alanı |
| `{{basic}}` | base64(kullanıcı:parola), `Authorization: Basic {{basic}}` için |
| `{{alan:Etiket}}` | Herhangi bir alan, ör. `{{alan:API anahtarı}}` |
| `{{token}}`, `{{token:ad}}` | Bu oturumda yakalanan token |

Örnek: `http_giris` ile `{"kayit":"Test uygulaması"}` gönderilir. Gövde verilmezse
`{"username":"{{kullanici}}","password":"{{parola}}"}` gider; adres kaydın "Giriş adresi"dir.
Ardından `http_istek` ile `{"oturum":"Test uygulaması","url":"…/api/me"}`.

- **Claude ne görür:** durum kodu, gövde, çerezlerin ve tokenların **adları**. Değerleri görmez.
  Kaydın gizli alanları, yakalanan tokenlar (JSON'da `token`, `jwt`, `session` gibi anahtarlar,
  `x-auth-token` gibi başlıklar) ve çerez değerleri yanıtta `••••` olur.
- **Nereye gider:** yalnız kaydın "Ajan izinli sunucular"ına ("Ajan izni"nde `http` olmalı).
  Değilse SSH'deki gibi bildirim gelir: *Bu sefer / Her zaman / Reddet*. Asla listesi sorulmadan
  reddedilir. Yönlendirme yalnız aynı ya da izinli sunucuya izlenir.
- **Yeni hesap kaydedilir:** `url`'nin sunucusuna uyan kayıt yoksa ekrana kullanıcı adı ve parola
  penceresi gelir. Girdiğin hesap kullanılır ve passWault'a `Web — kullanıcı@sunucu` olarak
  kaydedilir. *Sonraki bağlantılarda* "Sormadan kullan" seçersen sunucu izinlere de yazılır.
- **Yanlış parola kendini onarır:** giriş 401/403 ile reddedilirse doğru parola sorulur. Giriş
  yeniden denenir, başarılıysa kayıt güncellenir.
- Oturumlar bağlayıcının belleğindedir. Claude Code yeniden başlayınca yeniden giriş gerekir.
  TLS sertifikası her zaman doğrulanır.
- Sır gerektirmeyen istekler için Claude Bash'te `curl` kullanır.

Sonraki aşama ([tasarım §8](../../docs/CLAUDE-BAGLAYICI.md)): `komut_calistir`.

## Güvenlik

- **Onay:** Kullanım araçlarını Claude Code'da "her zaman izin ver" listesine koyma. Her
  çağrıda onay sorulması, okunan bir sayfanın ya da dosyanın oturumu kandırmasına karşı asıl
  korumadır.
- **Asla listesi:** Kayıtta yazsa bile sırrın gitmeyeceği sunucular (`ayar.json → asla`).
- **Acil durdurma:** passWault → Ayarlar → Cihazlar → "🤖 Claude bağlayıcısı" → iptal.
  Bağlayıcı o anda hiçbir şeye erişemez. Ardından paylaşımları kaldırıp etkilenen sırları
  değiştir.
- **Sahip anahtarı sabit:** Kurulumda teyit edilen sahip anahtarı değişirse bağlayıcı kayıt
  paylaşmayı reddeder.
- **Sınır:** Bağlayıcı, Claude'un aynı kullanıcı olarak çalışan Bash'ine karşı kesin bir sınır
  değil. Bash anahtarlığı da `~/.ssh`'yi de okuyabilir. Bağlayıcı kazara açığa çıkmayı ve araç
  yoluyla kandırılmayı önler. Asıl koruma Claude Code'un komut onaylarıdır.
- **Günlük:** Her kullanım (araç, kayıt, sonuç; değer yok)
  `~/.local/state/passwault-ajan/kullanim.log` dosyasına, ayrıca passWault'un denetim
  günlüğüne yazılır.
