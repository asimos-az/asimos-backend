import { randomUUID } from "node:crypto";
import { Hono } from "hono";
import { z } from "zod";
import type { Deps } from "./app.js";
import { applicationSchema, CATEGORIES, cvKind, distanceKm, MODES, type JobRow } from "./domain.js";
import { ApiError, body, clientIp, must, notFound, parse, rateLimiter } from "./http.js";
import { isVague, merge, readMessage, type Filters } from "./search.js";

const COMPANY = "slug,name,sector,size,city,tagline,about,website";
const JOB = `id,slug,title,category,mode,experience,salary_min,salary_max,description,requirements,city,district,address,lat,lng,status,views,published_at,created_at,updated_at,company:companies!inner(${COMPANY})`;
type Company = { slug: string; name: string; sector: string; size: string; city: string; tagline: string; about: string; website: string };
type Row = JobRow & { company: Company };
type Point = { lat: number; lng: number };

export const publicJob = (j: Row, from?: Point) => ({
  slug: j.slug, title: j.title, category: j.category, mode: j.mode, experience: j.experience,
  salaryMin: j.salary_min, salaryMax: j.salary_max, description: j.description, requirements: j.requirements,
  city: j.city, district: j.district, address: j.address,
  location: j.lat !== null && j.lng !== null ? { lat: j.lat, lng: j.lng } : null,
  distanceKm: from && j.lat !== null && j.lng !== null ? Math.round(distanceKm(from, { lat: j.lat, lng: j.lng }) * 10) / 10 : null,
  publishedAt: j.published_at,
  company: { slug: j.company.slug, name: j.company.name, sector: j.company.sector, size: j.company.size },
});

/** PostgREST filtr sintaksisinə təsir edə bilən simvolları çıxarır. */
const safeTerm = (s: string) => s.replace(/[^\p{L}\p{N}\s/+#-]/gu, " ").replace(/\s+/g, " ").trim();
const num = (min: number, max: number) => z.coerce.number().min(min).max(max);
const listQuery = z.object({
  q: z.string().max(100).transform(safeTerm).optional(),
  category: z.enum(CATEGORIES).optional(),
  mode: z.enum(MODES).optional(),
  district: z.string().max(80).optional(),
  minSalary: num(0, 1_000_000).optional(),
  lat: num(-90, 90).optional(),
  lng: num(-180, 180).optional(),
  /** Vergüllə ayrılmış elan ünvanları (saxlanılanlar üçün). */
  slugs: z.string().max(8000).transform((v) => v.split(",").filter((x) => /^[a-z0-9-]{1,80}$/.test(x)).slice(0, 100)).optional(),
  limit: num(1, 100).default(30),
  offset: num(0, 10_000).default(0),
});

export function publicRoutes({ anon, admin }: Deps) {
  const r = new Hono();
  const applyLimit = rateLimiter(10, 60 * 60 * 1000);
  const searchLimit = rateLimiter(60, 60 * 1000);
  // Məsafəyə görə sıralama serverdə aparılır; elan sayı minləri keçəndə PostGIS-ə keçmək lazımdır.
  const NEAR_MAX = 1000;
  const active = (count = false) => anon.from("jobs").select(JOB, count ? { count: "exact" } : undefined).eq("status", "active");

  r.get("/jobs", async (c) => {
    const f = parse(listQuery, c.req.query());
    const from = f.lat !== undefined && f.lng !== undefined ? { lat: f.lat, lng: f.lng } : undefined;
    let q = active(true);
    if (f.q) q = q.or(`title.ilike.%${f.q}%,description.ilike.%${f.q}%`);
    if (f.category) q = q.eq("category", f.category);
    if (f.mode) q = q.eq("mode", f.mode);
    if (f.district) q = q.eq("district", f.district);
    if (f.minSalary) q = q.gte("salary_min", f.minSalary);
    if (f.slugs) q = q.in("slug", f.slugs);
    q = q.order("published_at", { ascending: false }).order("id");
    const res = await (from ? q.limit(NEAR_MAX) : q.range(f.offset, f.offset + f.limit - 1));
    // 416: offset siyahının sonundan kənardadır.
    if (res.error?.code === "PGRST103") return c.json({ items: [], total: 0 });
    let items = (must(res) as unknown as Row[]).map((j) => publicJob(j, from));
    if (from) items = items.sort((a, b) => (a.distanceKm ?? Infinity) - (b.distanceKm ?? Infinity)).slice(f.offset, f.offset + f.limit);
    return c.json({ items, total: res.count ?? items.length });
  });

  r.get("/jobs/:slug", async (c) => {
    const row = (must(await active().eq("slug", c.req.param("slug")).limit(1)) as unknown as Row[])[0];
    if (!row) throw notFound("Vakansiya");
    if (admin && c.req.query("view")) admin.rpc("record_job_view", { p_job: row.id }).then(({ error }) => error && console.error("Baxış sayılmadı", error.message));
    return c.json(publicJob(row));
  });

  r.post("/jobs/:slug/applications", async (c) => {
    if (!admin) throw new ApiError(503, "not_configured", "Müraciət qəbulu hələ aktiv deyil.");
    applyLimit(clientIp(c));
    let form: FormData;
    try {
      form = await c.req.formData();
    } catch (e) {
      if (e instanceof ApiError) throw e;
      throw new ApiError(400, "bad_form", "Sorğu multipart/form-data olmalıdır.");
    }
    const file = form.get("cv");
    const data = parse(applicationSchema, Object.fromEntries([...form].filter(([k]) => k !== "cv")));
    if (!(file instanceof File) || !file.size) throw new ApiError(422, "validation", "CV faylını əlavə edin.", { cv: "CV faylını əlavə edin." });
    if (file.size > 10 * 1024 * 1024) throw new ApiError(413, "too_large", "Fayl 10 MB-dan böyükdür.");
    const bytes = new Uint8Array(await file.arrayBuffer());
    const kind = cvKind(bytes);
    if (!kind) throw new ApiError(422, "validation", "Yalnız PDF, DOC və ya DOCX faylı seçin.", { cv: "Yalnız PDF, DOC və ya DOCX faylı seçin." });

    const job = (must(await anon.from("jobs").select("id").eq("status", "active").eq("slug", c.req.param("slug")).limit(1)) as { id: string }[])[0];
    if (!job) throw notFound("Vakansiya");

    const path = `${job.id}/${randomUUID()}.${kind.ext}`;
    const up = await admin.storage.from("cvs").upload(path, bytes, { contentType: kind.mime });
    if (up.error) throw new Error(`CV yüklənmədi: ${up.error.message}`);
    const ins = await admin.from("applications").insert({
      job_id: job.id, first_name: data.name, last_name: data.surname, email: data.email, phone: data.phone, letter: data.letter,
      cv_path: path, cv_name: file.name.replace(/[\p{Cc}/\\]/gu, "_").slice(-200) || `cv.${kind.ext}`,
    });
    if (ins.error) {
      await admin.storage.from("cvs").remove([path]);
      if (ins.error.code === "23505") throw new ApiError(409, "already_applied", "Bu vakansiyaya artıq müraciət etmisiniz.");
      must(ins);
    }
    return c.json({ ok: true }, 201);
  });

  r.post("/search", async (c) => {
    searchLimit(clientIp(c));
    const { message, history } = await body(c, z.object({ message: z.string().trim().min(1).max(500), history: z.array(z.string().max(500)).max(10).default([]) }));
    const f = [...history, message].map(readMessage).reduce<Filters>((acc, x) => merge(acc, x), { words: [] });
    if (isVague(f)) return c.json({ kind: "ask", filters: f, items: [] });
    let q = active();
    for (const w of f.words) q = q.ilike("title", `%${safeTerm(w)}%`);
    if (f.category) q = q.eq("category", f.category);
    if (f.mode) q = q.eq("mode", f.mode);
    if (f.district) q = q.eq("district", f.district);
    if (f.city) q = q.eq("city", f.city);
    if (f.minSalary) q = q.gte("salary_min", f.minSalary);
    if (f.noExperience) q = q.eq("experience", "Təcrübəsiz");
    const rows = must(await q.order("published_at", { ascending: false }).limit(20)) as unknown as Row[];
    return c.json({ kind: rows.length ? "results" : "empty", filters: f, items: rows.map((j) => publicJob(j)) });
  });

  r.get("/categories", async (c) => {
    const items = await Promise.all(CATEGORIES.map(async (name) => {
      const res = await anon.from("jobs").select("id", { count: "exact", head: true }).eq("status", "active").eq("category", name);
      if (res.error) throw new Error(`Kateqoriya sayı alınmadı: ${res.error.message}`);
      return { name, count: res.count ?? 0 };
    }));
    return c.json({ items });
  });

  r.get("/companies", async (c) => {
    const f = parse(z.object({ q: z.string().max(100).transform(safeTerm).optional(), sector: z.string().max(80).optional(), limit: num(1, 100).default(30), offset: num(0, 10_000).default(0) }), c.req.query());
    let q = anon.from("companies").select(`${COMPANY},jobs(count)`, { count: "exact" }).eq("jobs.status", "active");
    if (f.q) q = q.or(`name.ilike.%${f.q}%,sector.ilike.%${f.q}%`);
    if (f.sector) q = q.eq("sector", f.sector);
    const res = await q.order("name").order("slug").range(f.offset, f.offset + f.limit - 1);
    if (res.error?.code === "PGRST103") return c.json({ items: [], total: 0 });
    const rows = must(res) as unknown as (Company & { jobs: { count: number }[] })[];
    return c.json({ items: rows.map(({ jobs, ...x }) => ({ ...x, openJobs: jobs[0]?.count ?? 0 })), total: res.count ?? rows.length });
  });

  r.get("/companies/:slug", async (c) => {
    const company = (must(await anon.from("companies").select(COMPANY).eq("slug", c.req.param("slug")).limit(1)) as unknown as Company[])[0];
    if (!company) throw notFound("Şirkət");
    const jobs = must(await active().eq("company.slug", company.slug).order("published_at", { ascending: false }).limit(100)) as unknown as Row[];
    return c.json({ ...company, jobs: jobs.map((j) => publicJob(j)) });
  });
  return r;
}
