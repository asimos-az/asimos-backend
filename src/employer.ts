import { Hono } from "hono";
import { createMiddleware } from "hono/factory";
import { z } from "zod";
import type { Db, Deps } from "./app.js";
import { APPLICATION_STATUS, companySchema, jobCreateSchema, jobToRow, jobUpdateSchema, publishProblems, settingsSchema, uniqueSlug, type JobRow } from "./domain.js";
import { ApiError, body, must, notFound, parse } from "./http.js";

type Vars = { Variables: { db: Db; userId: string } };
type OwnerRow = Record<string, any>;
const JOB = "id,slug,title,category,mode,experience,salary_min,salary_max,description,requirements,city,district,address,lat,lng,status,views,published_at,created_at,updated_at";
const APP = "id,first_name,last_name,email,phone,letter,cv_name,status,created_at,job:jobs!inner(id,slug,title,company_id)";
const uuid = z.uuid();

const ownJob = (j: JobRow & { applications?: { count: number }[] }) => ({
  id: j.id, slug: j.slug, title: j.title, category: j.category, mode: j.mode, experience: j.experience, salaryMin: j.salary_min, salaryMax: j.salary_max,
  description: j.description, requirements: j.requirements, city: j.city, district: j.district, address: j.address,
  location: j.lat !== null && j.lng !== null ? { lat: j.lat, lng: j.lng } : null,
  status: j.status, views: j.views, applications: j.applications?.[0]?.count ?? 0, publishedAt: j.published_at, updatedAt: j.updated_at,
});
const application = (a: OwnerRow) => ({
  id: a.id, name: a.first_name, surname: a.last_name, email: a.email, phone: a.phone, letter: a.letter, cvName: a.cv_name,
  status: a.status, createdAt: a.created_at, job: { id: a.job.id, slug: a.job.slug, title: a.job.title },
});

export function employerRoutes({ anon, admin, asUser }: Deps) {
  const r = new Hono<Vars>();

  r.use(createMiddleware<Vars>(async (c, next) => {
    const token = /^Bearer (.+)$/.exec(c.req.header("authorization") ?? "")?.[1];
    if (!token) throw new ApiError(401, "unauthorized", "Hesaba daxil olun.");
    const { data, error } = await anon.auth.getUser(token);
    if (error || !data.user) throw new ApiError(401, "unauthorized", "Sessiya bitib. Yenidən daxil olun.");
    c.set("db", asUser(token));
    c.set("userId", data.user.id);
    await next();
  }));

  const findCompany = async (db: Db, userId: string) =>
    (must(await db.from("companies").select("*,private:company_private(*)").eq("owner_id", userId).limit(1)) as OwnerRow[])[0];
  /** Profili tam doldurulmuş şirkət; əks halda panelin qalan hissəsi bağlıdır. */
  const company = async (db: Db, userId: string) => {
    const row = await findCompany(db, userId);
    if (!row?.private) throw new ApiError(403, "profile_incomplete", "Əvvəlcə şirkət profilini tamamlayın.");
    return row;
  };
  const profile = (x: OwnerRow) => ({
    slug: x.slug, name: x.name, sector: x.sector, size: x.size, city: x.city, tagline: x.tagline, about: x.about, website: x.website,
    voen: x.private?.voen ?? "", address: x.private?.legal_address ?? "", phone: x.private?.phone ?? "", email: x.private?.email ?? "",
    person: x.private?.contact_name ?? "", position: x.private?.contact_position ?? "", personPhone: x.private?.contact_phone ?? "", personEmail: x.private?.contact_email ?? "",
    notifyApplications: x.private?.notify_applications ?? true, notifyPosts: x.private?.notify_posts ?? true, complete: !!x.private,
  });

  r.get("/company", async (c) => {
    const row = await findCompany(c.get("db"), c.get("userId"));
    return c.json({ company: row ? profile(row) : null });
  });

  r.put("/company", async (c) => {
    const v = await body(c, companySchema);
    const db = c.get("db");
    const owner = c.get("userId");
    const pub = Object.fromEntries(Object.entries({ name: v.name, sector: v.sector, size: v.size, city: v.city, tagline: v.tagline, about: v.about, website: v.website }).filter(([, x]) => x !== undefined));
    let row = await findCompany(db, owner);
    if (row) must(await db.from("companies").update(pub).eq("id", row.id).select("id"));
    else {
      const ins = await db.from("companies").insert({ ...pub, owner_id: owner, slug: uniqueSlug(v.name) });
      // Eyni anda iki sorğu gələndə ikincisi mövcud şirkəti istifadə edir.
      if (ins.error && ins.error.code !== "23505") must(ins);
      row = await findCompany(db, owner);
    }
    if (!row) throw new Error("Şirkət yaradılandan sonra oxunmadı");
    must(await db.from("company_private").upsert({
      company_id: row.id, voen: v.voen, legal_address: v.address, phone: v.phone, email: v.email,
      contact_name: v.person, contact_position: v.position, contact_phone: v.personPhone, contact_email: v.personEmail,
    }).select("company_id"));
    return c.json({ company: profile((await findCompany(db, owner))!) });
  });

  r.patch("/settings", async (c) => {
    const v = await body(c, settingsSchema);
    const db = c.get("db");
    const own = await company(db, c.get("userId"));
    const patch = { ...(v.notifyApplications !== undefined && { notify_applications: v.notifyApplications }), ...(v.notifyPosts !== undefined && { notify_posts: v.notifyPosts }) };
    if (Object.keys(patch).length) must(await db.from("company_private").update(patch).eq("company_id", own.id).select("company_id"));
    return c.json({ ok: true });
  });

  r.get("/dashboard", async (c) => {
    const db = c.get("db");
    const own = await company(db, c.get("userId"));
    const since = new Date(Date.now() - 7 * 86_400_000).toISOString();
    const [jobs, fresh, recent, total, last] = await Promise.all([
      db.from("jobs").select("status,views").eq("company_id", own.id),
      db.from("applications").select("id,job:jobs!inner(company_id)", { count: "exact", head: true }).eq("job.company_id", own.id).eq("status", "new"),
      db.from("applications").select("created_at,job:jobs!inner(company_id)").eq("job.company_id", own.id).gte("created_at", since),
      db.from("applications").select("id,job:jobs!inner(company_id)", { count: "exact", head: true }).eq("job.company_id", own.id),
      db.from("applications").select(APP).eq("job.company_id", own.id).order("created_at", { ascending: false }).limit(5),
    ]);
    for (const x of [fresh, total]) if (x.error) throw new Error(`Say alınmadı: ${x.error.message}`);
    const day = (d: Date) => d.toLocaleDateString("en-CA", { timeZone: "Asia/Baku" });
    const activity = Array.from({ length: 7 }, (_, i) => ({ date: day(new Date(Date.now() - (6 - i) * 86_400_000)), count: 0 }));
    for (const a of must(recent) as OwnerRow[]) {
      const slot = activity.find((x) => x.date === day(new Date(a.created_at)));
      if (slot) slot.count++;
    }
    const all = must(jobs) as { status: string; views: number }[];
    return c.json({
      company: own.name,
      activeJobs: all.filter((j) => j.status === "active").length,
      views: all.reduce((n, j) => n + j.views, 0),
      newApplications: fresh.count ?? 0,
      totalApplications: total.count ?? 0,
      activity,
      recentApplications: (must(last) as OwnerRow[]).map(application),
    });
  });

  r.get("/jobs", async (c) => {
    const db = c.get("db");
    const own = await company(db, c.get("userId"));
    const rows = must(await db.from("jobs").select(`${JOB},applications(count)`).eq("company_id", own.id).order("created_at", { ascending: false }).limit(500));
    return c.json({ items: (rows as unknown as JobRow[]).map(ownJob) });
  });

  const readJob = async (db: Db, companyId: string, id: string) => {
    if (!uuid.safeParse(id).success) throw notFound("Vakansiya");
    const row = (must(await db.from("jobs").select(`${JOB},applications(count)`).eq("company_id", companyId).eq("id", id).limit(1)) as unknown as JobRow[])[0];
    if (!row) throw notFound("Vakansiya");
    return row;
  };
  const check = (row: Pick<JobRow, "city" | "description" | "lat" | "salary_min" | "salary_max" | "status">) => {
    const f = publishProblems(row, row.status !== "draft");
    if (f) throw new ApiError(422, "validation", "Elan tam deyil.", f);
  };

  r.post("/jobs", async (c) => {
    const db = c.get("db");
    const own = await company(db, c.get("userId"));
    const row = { city: "", description: "", lat: null, status: "draft", ...jobToRow(await body(c, jobCreateSchema)) } as unknown as JobRow;
    check(row);
    const res = must(await db.from("jobs").insert({ ...row, company_id: own.id, slug: uniqueSlug(row.title) }).select(JOB)) as unknown as JobRow[];
    return c.json(ownJob(res[0]!), 201);
  });

  r.get("/jobs/:id", async (c) => {
    const db = c.get("db");
    return c.json(ownJob(await readJob(db, (await company(db, c.get("userId"))).id, c.req.param("id"))));
  });

  r.patch("/jobs/:id", async (c) => {
    const db = c.get("db");
    const own = await company(db, c.get("userId"));
    const old = await readJob(db, own.id, c.req.param("id"));
    const patch = jobToRow(await body(c, jobUpdateSchema));
    check({ ...old, ...patch });
    if (Object.keys(patch).length) must(await db.from("jobs").update(patch).eq("id", old.id).select("id"));
    return c.json(ownJob(await readJob(db, own.id, old.id)));
  });

  r.get("/applications", async (c) => {
    const db = c.get("db");
    const own = await company(db, c.get("userId"));
    const f = parse(z.object({ status: z.enum(APPLICATION_STATUS).optional(), jobId: uuid.optional(), limit: z.coerce.number().min(1).max(100).default(50), offset: z.coerce.number().min(0).default(0) }), c.req.query());
    let q = db.from("applications").select(APP, { count: "exact" }).eq("job.company_id", own.id);
    if (f.status) q = q.eq("status", f.status);
    if (f.jobId) q = q.eq("job_id", f.jobId);
    const res = await q.order("created_at", { ascending: false }).order("id").range(f.offset, f.offset + f.limit - 1);
    if (res.error?.code === "PGRST103") return c.json({ items: [], total: 0 });
    return c.json({ items: (must(res) as OwnerRow[]).map(application), total: res.count ?? 0 });
  });

  const readApplication = async (db: Db, companyId: string, id: string) => {
    if (!uuid.safeParse(id).success) throw notFound("Müraciət");
    const row = (must(await db.from("applications").select(`${APP},cv_path`).eq("job.company_id", companyId).eq("id", id).limit(1)) as OwnerRow[])[0];
    if (!row) throw notFound("Müraciət");
    return row;
  };

  r.get("/applications/:id", async (c) => {
    const db = c.get("db");
    return c.json(application(await readApplication(db, (await company(db, c.get("userId"))).id, c.req.param("id"))));
  });

  r.patch("/applications/:id", async (c) => {
    const db = c.get("db");
    const row = await readApplication(db, (await company(db, c.get("userId"))).id, c.req.param("id"));
    const { status } = await body(c, z.object({ status: z.enum(APPLICATION_STATUS) }));
    must(await db.from("applications").update({ status }).eq("id", row.id).select("id"));
    return c.json(application({ ...row, status }));
  });

  r.get("/applications/:id/cv", async (c) => {
    if (!admin) throw new ApiError(503, "not_configured", "CV anbarı hələ aktiv deyil.");
    const db = c.get("db");
    const row = await readApplication(db, (await company(db, c.get("userId"))).id, c.req.param("id"));
    const { data, error } = await admin.storage.from("cvs").createSignedUrl(row.cv_path, 60, { download: row.cv_name });
    if (error) throw new Error(`CV linki yaranmadı: ${error.message}`);
    c.header("Cache-Control", "no-store");
    return c.json({ url: data.signedUrl, expiresIn: 60 });
  });
  return r;
}
