import { describe, expect, it } from "vitest";
import { createApp, createDeps } from "../src/app.js";
import { cvKind, publishProblems, slugify } from "../src/domain.js";
import { loadEnv } from "../src/env.js";
import { rateLimiter } from "../src/http.js";
import { isVague, merge, readMessage } from "../src/search.js";

describe("axtarış mətni", () => {
  it("maaş, şəhər və peşəni oxuyur", () => {
    expect(readMessage("Bakıda minimum 2 000 ₼ maaşlı frontend işi axtarıram.")).toMatchObject({ minSalary: 2000, city: "Bakı", words: ["frontend"] });
  });
  it("sonrakı mesaj əvvəlkini daraldır", () => {
    const f = merge(readMessage("frontend 2000"), readMessage("Yalnız Yasamalda hibrid işləri göstər."));
    expect(f).toMatchObject({ words: ["frontend"], minSalary: 2000, district: "Yasamal", mode: "Hibrid" });
  });
  it("kateqoriyanı tanıyır, qeyri-müəyyəni soruşur", () => {
    expect(readMessage("İT və texnologiya sahəsində iş axtarıram").category).toBe("İT və texnologiya");
    expect(isVague(readMessage("Mənə iş tap"))).toBe(true);
  });
  it("rayonla birlikdə peşəni də oxuyur", () => {
    expect(readMessage("Nəsimidə ofisiant işi")).toMatchObject({ district: "Nəsimi", words: ["ofisiant"] });
  });
  it("təcrübə ilini maaş saymır", () => expect(readMessage("3 il təcrübəm var").minSalary).toBeUndefined());
});

describe("qaydalar", () => {
  it("azərbaycan hərflərindən slug", () => expect(slugify("Müştəri xidməti üzrə İşçi")).toBe("musteri-xidmeti-uzre-isci"));
  it("CV növü məzmundan", () => {
    expect(cvKind(Buffer.from("%PDF-1.7"))?.ext).toBe("pdf");
    expect(cvKind(Buffer.from("MZ virus.pdf"))).toBeNull();
    expect(cvKind(Buffer.from([0x50, 0x4b, 3, 4, 1, 2]))).toBeNull();
  });
  it("yarımçıq elan yayımlanmır", () => {
    const j = { city: "", description: "", lat: null, salary_min: 5, salary_max: 1 };
    expect(Object.keys(publishProblems(j, true)!)).toEqual(["salaryMax", "city", "description", "location"]);
    expect(publishProblems({ ...j, salary_max: 9 }, false)).toBeNull();
  });
  it("limit", () => {
    const hit = rateLimiter(2, 1000);
    hit("a"); hit("a"); hit("b");
    expect(() => hit("a")).toThrow(/Çox sayda/);
  });
});

describe("http", () => {
  const app = createApp(createDeps(loadEnv({ SUPABASE_URL: "http://127.0.0.1:1", SUPABASE_PUBLISHABLE_KEY: "x", ALLOWED_ORIGINS: "https://a.az" })));
  it("tokensiz panel bağlıdır", async () => expect((await app.request("/v1/me/jobs")).status).toBe(401));
  it("secret olmadan müraciət 503", async () => expect((await app.request("/v1/jobs/x/applications", { method: "POST" })).status).toBe(503));
  it("CORS yalnız icazəli ünvana", async () => {
    const get = async (o: string) => (await app.request("/healthz", { headers: { Origin: o } })).headers.get("access-control-allow-origin");
    expect(await get("https://a.az")).toBe("https://a.az");
    expect(await get("https://b.az")).toBeNull();
  });
});
