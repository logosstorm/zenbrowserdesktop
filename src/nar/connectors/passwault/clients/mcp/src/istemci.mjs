/**
 * passWault API istemcisi — masaüstü/Android istemcisiyle aynı protokol.
 *
 * Kimlik: cihaz token'ı (`Authorization: Bearer pwd_…`). Çerez yok, dolayısıyla CSRF de yok.
 * `x-pw-client` başlığı ZORUNLU: sunucu cihaz oturumlarında istemcinin kendini tanıtmasını
 * ve asgari sürümü karşılamasını ister (src/server.ts → enforceClientVersion).
 */
export class ApiHatasi extends Error {
  constructor(status, code, message) {
    super(message || `sunucu ${status}`);
    this.status = status;
    this.code = code || "hata";
  }
}

export class Istemci {
  /** @param {{ sunucu: string, token?: string|null, surum: string }} o */
  constructor({ sunucu, token = null, surum }) {
    this.sunucu = String(sunucu).replace(/\/+$/, "");
    this.token = token;
    this.surum = surum;
  }

  async istek(yontem, yol, govde) {
    const headers = { "x-pw-client": `passwault-ajan/${this.surum}` };
    if (this.token) headers.authorization = `Bearer ${this.token}`;
    if (govde !== undefined) headers["content-type"] = "application/json";
    let res;
    try {
      res = await fetch(this.sunucu + yol, {
        method: yontem, headers, redirect: "error",
        body: govde === undefined ? undefined : JSON.stringify(govde),
      });
    } catch (e) {
      throw new ApiHatasi(0, "ag_hatasi", `passWault sunucusuna ulaşılamadı (${this.sunucu}): ${e.message}`);
    }
    const metin = await res.text();
    let veri = null;
    try { veri = metin ? JSON.parse(metin) : null; } catch { /* JSON değil */ }
    if (!res.ok) throw new ApiHatasi(res.status, veri?.code, veri?.error || veri?.message || `sunucu ${res.status}`);
    return veri;
  }

  get(yol) { return this.istek("GET", yol); }
  post(yol, govde = {}) { return this.istek("POST", yol, govde); }
  patch(yol, govde = {}) { return this.istek("PATCH", yol, govde); }
  put(yol, govde = {}) { return this.istek("PUT", yol, govde); }
  del(yol) { return this.istek("DELETE", yol); }
}
