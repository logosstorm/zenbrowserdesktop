/**
 * Ajanın kasası — açma, kayıtları çözme, oluşturma, güncelleme, sahibe paylaşma.
 *
 * Ajan AYRI bir passWault kullanıcısıdır: yalnız kendi kayıtlarını ve kendisine paylaşılan
 * kayıtları çözebilir (öğe anahtarları kriptografik olarak yalnız onlar için mühürlü).
 */
import { kripto } from "./kripto.mjs";
import { Istemci } from "./istemci.mjs";
import { ANAHTAR } from "./anahtarlik.mjs";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const kucuk = (s) => String(s || "").trim().toLocaleLowerCase("tr-TR");

export class Kasa {
  constructor({ C, istemci, vault, ayar }) {
    this.C = C;
    this.istemci = istemci;
    this.vault = vault;
    this.ayar = ayar;
  }

  /** Anahtarlıktaki cihaz token'ı ve ana anahtarla açar (kasa parolası GEREKMEZ). */
  static async ac({ ayar, anahtarlik, surum }) {
    const C = await kripto();
    const token = anahtarlik.oku(ANAHTAR.TOKEN);
    const kasaJson = anahtarlik.oku(ANAHTAR.KASA);
    if (!token || !kasaJson) throw new Error("anahtarlıkta bağlayıcı kimliği yok — kurulumu çalıştırın: cd clients/mcp && npm run kur");
    const istemci = new Istemci({ sunucu: ayar.sunucu, token, surum });
    const keys = await istemci.get("/api/vault/keys");
    const p = JSON.parse(kasaJson);
    if (p.v !== 1) throw new Error("anahtarlıktaki kasa anahtarı okunamadı (sürüm)");
    const vault = C.unlockWithMasterKey(C.unb64(p.mk), keys, p.searchKey ? C.unb64(p.searchKey) : null);
    return new Kasa({ C, istemci, vault, ayar });
  }

  /** Erişilebilen kayıtların ÖNİZLEMELERİ (gövde çözülmez → denetim günlüğüne okuma düşmez). */
  async liste() {
    const { C } = this;
    const r = await this.istemci.get("/api/items");
    const out = [];
    for (const i of r.items || []) {
      try {
        const k = C.unwrapItemKey(C.unb64(i.wrapped_key), this.vault.mk);
        out.push({ id: i.id, preview: C.openPreview(k, C.unb64(i.preview_blob)), benim: true, yazabilir: true, sahip: this.ayar.kullanici });
        C.wipe(k);
      } catch { /* çözülemeyen kayıt atlanır */ }
    }
    for (const i of r.shared || []) {
      try {
        const k = this.#paylasilanAnahtar(i.share, i.id);
        out.push({ id: i.id, preview: C.openPreview(k, C.unb64(i.preview_blob)), benim: false, yazabilir: i.readonly === false, sahip: i.share.owner_username });
        C.wipe(k);
      } catch { /* imzası doğrulanmayan ya da çözülemeyen paylaşım atlanır */ }
    }
    return out;
  }

  /** Tek kaydı TAM çözer (gövde dahil). Sonuç ASLA olduğu gibi Claude'a dönmez — politika.mjs. */
  async kayit(id) {
    const { C } = this;
    const d = await this.istemci.get(`/api/items/${id}`);
    const itemKey = d.mine
      ? C.unwrapItemKey(C.unb64(d.wrapped_key), this.vault.mk)
      : this.#paylasilanAnahtar(d.share, d.id);
    return {
      id: d.id,
      kind: d.kind,
      preview: C.openPreview(itemKey, C.unb64(d.preview_blob)),
      data: C.openData(itemKey, C.unb64(d.data_blob)),
      itemKey,
      benim: Boolean(d.mine),
      yazabilir: d.readonly === false,
      sahip: d.owner_username,
    };
  }

  /** Kimlik ya da TAM başlık (büyük/küçük harf duyarsız) → kimlik. Belirsizse adayları söyler. */
  async coz(ref) {
    const r = String(ref || "").trim();
    if (!r) throw new Error("kayıt belirtilmedi (kimlik ya da tam başlık)");
    if (UUID.test(r)) return r.toLowerCase();
    const adaylar = (await this.liste()).filter((k) => kucuk(k.preview?.title) === kucuk(r));
    if (adaylar.length === 1) return adaylar[0].id;
    if (!adaylar.length) throw new Error(`"${r}" başlıklı kayıt yok (kayitlari_listele ile bakın)`);
    throw new Error(`"${r}" başlıklı ${adaylar.length} kayıt var; kimlikle belirtin: ${adaylar.map((k) => k.id).join(", ")}`);
  }

  /** Ajanın kasasında yeni kayıt + sahibe YAZILABİLİR paylaşım. Paylaşım düşerse kayıt geri alınır. */
  async olustur({ preview, data }) {
    const { C } = this;
    const k = C.newItemKey();
    const r = await this.istemci.post("/api/items", {
      kind: preview.kind || "login",
      preview_blob: C.b64(C.sealPreview(k, preview)),
      data_blob: C.b64(C.sealData(k, data)),
      wrapped_key: C.b64(C.wrapItemKey(k, this.vault.mk)),
      tag_indexes: [],
      secret_rotated_at: new Date().toISOString(),
    });
    try {
      await this.sahibePaylas(r.id, k);
    } catch (e) {
      // Sahibin göremediği bir kayıt bırakmayalım (kullanıcı "hepsini görebilmeliyim" dedi).
      await this.istemci.del(`/api/items/${r.id}`).catch(() => {});
      throw new Error(`kayıt sahibe paylaşılamadığı için geri alındı: ${e.message}`);
    } finally {
      C.wipe(k);
    }
    return r.id;
  }

  /** Sahibin açık anahtarı kurulumda SABİTLENENLE aynı değilse mühürlemeyi REDDEDER. */
  async sahibePaylas(itemId, itemKey) {
    const { C } = this;
    const s = this.ayar.sahip;
    const r = await this.istemci.get(`/api/users/lookup?q=${encodeURIComponent(s.kullanici)}`);
    const u = (r.users || []).find((x) => x.username === s.kullanici);
    if (!u) throw new Error(`sahip kullanıcı "${s.kullanici}" bulunamadı`);
    if (u.pk_box !== s.pk_box || u.pk_sign !== s.pk_sign) {
      throw new Error(`sahibin açık anahtarı kurulumda sabitlenenden FARKLI (sabit parmak izi: ${s.parmak_izi}) — `
        + "sunucu başka bir anahtar gösteriyor; paylaşım yapılmadı. Sahip anahtarını yenilediyse kurulumu yeniden çalıştırın.");
    }
    const { sealedKey, signature } = C.shareItemKey(itemKey, C.unb64(u.pk_box), this.vault.skSign, itemId);
    await this.istemci.post(`/api/items/${itemId}/shares`, {
      recipient_username: u.username,
      recipient_pk_box: u.pk_box,
      sealed_key: C.b64(sealedKey),
      signature: C.b64(signature),
      can_write: true,
    });
  }

  /** İçeriği aynı öğe anahtarıyla yeniden şifreleyip yazar (sahip ya da yazılabilir paylaşım). */
  async guncelle(k, { preview, data, sirDegisti = false }) {
    const { C } = this;
    await this.istemci.patch(`/api/items/${k.id}`, {
      preview_blob: C.b64(C.sealPreview(k.itemKey, preview)),
      data_blob: C.b64(C.sealData(k.itemKey, data)),
      ...(sirDegisti ? { secret_rotated_at: new Date().toISOString() } : {}),
    });
  }

  /** Paylaşılan kaydın anahtarı: sahibin imzası DOĞRULANIR, sonra mühür açılır. */
  #paylasilanAnahtar(share, itemId) {
    const { C } = this;
    return C.openSharedItemKey(
      C.unb64(share.sealed_key), C.unb64(share.signature), C.unb64(share.owner_pk_sign),
      this.vault.pkBox, this.vault.skBox, itemId,
    );
  }
}
