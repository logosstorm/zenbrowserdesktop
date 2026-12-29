/**
 * İnsan onayı — bağlayıcı bir sırrı izin listesi dışında kullanmak istediğinde EKRANDAKİ
 * KULLANICIYA sorar. Model bu soruyu ne görür ne yanıtlayabilir: soru Claude'un bağlamına
 * değil, masaüstüne gider.
 *
 * Kanal sırası: (1) düğmeli masaüstü bildirimi (notify-send -A, GNOME bildirim sunucusu),
 * (2) zenity penceresi, (3) hiçbiri yoksa ya da yanıt gelmezse → REDDET. Varsayılan her zaman red.
 *
 * Dönüş: "bir" (bu sefer) | "her" (her zaman — kayda yazılır) | "red".
 */
import { spawn } from "node:child_process";

const SECENEK = { bir: "Bu sefer izin ver", her: "Her zaman izin ver", red: "Reddet" };

function calistir(komut, args, zamanAsimiMs) {
  return new Promise((resolve) => {
    let out = "";
    let p;
    try { p = spawn(komut, args, { stdio: ["ignore", "pipe", "ignore"] }); }
    catch { return resolve({ kod: -1, out: "" }); }
    const t = setTimeout(() => p.kill("SIGTERM"), zamanAsimiMs + 5000);
    p.stdout.on("data", (d) => { out += d; });
    p.on("error", () => { clearTimeout(t); resolve({ kod: -1, out: "" }); });
    p.on("close", (kod) => { clearTimeout(t); resolve({ kod, out: out.trim() }); });
  });
}

/** Bildirim/pencere metnindeki biçimlendirmeyi etkisizleştirir (kayıt başlığı, komut vb. dışarıdan gelir). */
const kacir = (s) => String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

export async function insanaSor({ baslik, govde, zamanAsimiSn = 120 }) {
  if (process.env.PW_AJAN_ONAY_YOK === "1") return "red";           // ör. başsız ortam: hiç sorma
  const ms = Math.max(10, Number(zamanAsimiSn) || 120) * 1000;

  // 1) Düğmeli bildirim. Kullanıcı bir düğmeye basınca eylem ADI stdout'a yazılır.
  const b = await calistir("notify-send", [
    "--app-name=passWault", "--urgency=critical", `--expire-time=${ms}`, "--icon=dialog-password",
    "-A", `bir=${SECENEK.bir}`, "-A", `her=${SECENEK.her}`, "-A", `red=${SECENEK.red}`,
    kacir(baslik), kacir(govde),
  ], ms);
  if (b.kod === 0 && ["bir", "her", "red"].includes(b.out)) return b.out;
  if (b.kod === 0) return "red";                                      // kapatıldı / zaman aşımı

  // 2) zenity. Tamam=bir (0), ek düğme=her (etiket stdout'ta), İptal=red (1), zaman aşımı (5).
  const z = await calistir("zenity", [
    "--question", "--no-markup", "--default-cancel", `--title=${baslik}`, `--text=${govde}`,
    `--ok-label=${SECENEK.bir}`, `--cancel-label=${SECENEK.red}`, `--extra-button=${SECENEK.her}`,
    `--timeout=${Math.round(ms / 1000)}`, "--width=460",
  ], ms);
  if (z.kod === 0) return "bir";
  if (z.out === SECENEK.her) return "her";
  return "red";
}

/**
 * Kullanıcıdan bir SIR alır (yeni sunucunun parolası, anahtar parolası, doğrulama kodu).
 * Değer pencereden doğrudan bağlayıcıya gelir; Claude'un bağlamına girmez.
 *
 * kalici=true → "Sonraki bağlantılarda" seçimi de sorulur: "sormadan" (varsayılan) | "sor".
 * kullaniciAlani="Kullanıcı adı" → parolanın ÜSTÜNDE düz bir alan da sorulur (yeni web hesabı).
 * Dönüş: { deger, sormadan, kullanici? } | null (iptal / zaman aşımı / pencere açılamadı).
 *
 * UYARI (tehdit modeli): Claude aynı kullanıcıyla komut çalıştırabildiği için bu pencerenin
 * BENZERİNİ de açabilir. Pencereyi yalnız kendi başlattığınız ya da beklediğiniz bir
 * bağlantıda doldurun; passWault ana parolanızı burada ASLA girmeyin.
 */
export async function insandanGirdi({ baslik, govde, alan = "Parola", kalici = false, kullaniciAlani = null, zamanAsimiSn = 180 }) {
  if (process.env.PW_AJAN_ONAY_YOK === "1") return null;
  const sn = Math.max(10, Number(zamanAsimiSn) || 180);
  const AYRAC = "\u001f";
  const args = ["--forms", "--no-markup", `--title=${baslik}`, `--text=${govde}`, `--separator=${AYRAC}`];
  if (kullaniciAlani) args.push(`--add-entry=${kullaniciAlani}`);
  args.push(`--add-password=${alan}`, `--timeout=${sn}`, "--width=480",
    `--ok-label=${kalici ? "Kaydet ve kullan" : "Gönder"}`, "--cancel-label=İptal");
  if (kalici) args.push("--add-combo=Sonraki bağlantılarda", "--combo-values=Sormadan kullan|Her seferinde sor");
  const z = await calistirHam("zenity", args, sn * 1000);
  if (z.kod !== 0) return null;
  const parcalar = z.out.replace(/\n$/, "").split(AYRAC);
  const kullanici = kullaniciAlani ? parcalar.shift().trim() : undefined;
  const [deger, secim = ""] = parcalar;
  if (!deger || (kullaniciAlani && !kullanici)) return null;
  return { deger, sormadan: secim !== "Her seferinde sor", ...(kullaniciAlani ? { kullanici } : {}) };
}

/** Evet/hayır sorusu (ör. "bu anahtarlar passWault'a kaydedilsin mi?"). Varsayılan hayır. */
export async function insanaEvetHayir({ baslik, govde, evet = "Evet", hayir = "Hayır", zamanAsimiSn = 120 }) {
  if (process.env.PW_AJAN_ONAY_YOK === "1") return false;
  const ms = Math.max(10, Number(zamanAsimiSn) || 120) * 1000;
  const b = await calistir("notify-send", [
    "--app-name=passWault", "--urgency=critical", `--expire-time=${ms}`, "--icon=dialog-password",
    "-A", `evet=${evet}`, "-A", `hayir=${hayir}`, kacir(baslik), kacir(govde),
  ], ms);
  if (b.kod === 0) return b.out === "evet";
  const z = await calistir("zenity", ["--question", "--no-markup", "--default-cancel", `--title=${baslik}`, `--text=${govde}`,
    `--ok-label=${evet}`, `--cancel-label=${hayir}`, `--timeout=${Math.round(ms / 1000)}`, "--width=460"], ms);
  return z.kod === 0;
}

/** calistir ile aynı, ama çıktıyı KIRPMAZ (parolanın baş/son boşlukları korunur). */
function calistirHam(komut, args, zamanAsimiMs) {
  return new Promise((resolve) => {
    let out = "";
    let p;
    try { p = spawn(komut, args, { stdio: ["ignore", "pipe", "ignore"] }); }
    catch { return resolve({ kod: -1, out: "" }); }
    const t = setTimeout(() => p.kill("SIGTERM"), zamanAsimiMs + 5000);
    p.stdout.on("data", (d) => { out += d; });
    p.on("error", () => { clearTimeout(t); resolve({ kod: -1, out: "" }); });
    p.on("close", (kod) => { clearTimeout(t); resolve({ kod, out }); });
  });
}
