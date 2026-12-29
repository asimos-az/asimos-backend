import { randomBytes } from "node:crypto";
import { z } from "zod";

export const CATEGORIES = ["Satış və xidmət", "İT və texnologiya", "Maliyyə", "Logistika", "Marketinq"] as const;
export const MODES = ["Tam ştat", "Hibrid", "Ofisdə", "Uzaqdan"] as const;
export const EXPERIENCE = ["Təcrübəsiz", "1–3 il", "3–5 il", "5+ il"] as const;
export const DISTRICTS = ["Yasamal", "Nərimanov", "Nəsimi", "Səbail", "Xətai"] as const;
export const CITIES = ["Bakı", "Sumqayıt", "Gəncə"] as const;
export const APPLICATION_STATUS = ["new", "viewed", "interview", "waiting", "rejected"] as const;

const text = (min: number, max: number) =>
  z.string({ error: "Bu xana məcburidir" }).trim().min(min, min > 1 ? `Ən azı ${min} simvol yazın` : "Bu xana məcburidir").max(max, `Ən çox ${max} simvol ola bilər`);
const optional = (max: number) => z.string().trim().max(max, `Ən çox ${max} simvol ola bilər`);
const email = z.string({ error: "Bu xana məcburidir" }).trim().toLowerCase().pipe(z.email("E-poçt düzgün deyil").max(200));
const phone = z.string({ error: "Bu xana məcburidir" }).trim().regex(/^\+?[\d\s()-]{7,30}$/, "Telefon nömrəsi düzgün deyil");

export const companySchema = z.object({
  name: text(2, 120),
  voen: z.string({ error: "Bu xana məcburidir" }).trim().regex(/^\d{10}$/, "VÖEN 10 rəqəmdən ibarət olmalıdır"),
  sector: text(2, 80),
  size: text(1, 40),
  city: text(2, 80),
  address: text(3, 200),
  phone,
  email,
  person: text(2, 120),
  position: text(2, 80),
  personPhone: phone,
  personEmail: email,
  tagline: optional(200).optional(),
  about: optional(3000).optional(),
  website: optional(200).optional(),
});

export const settingsSchema = z.object({ notifyApplications: z.boolean(), notifyPosts: z.boolean() }).partial();

const jobFields = z.object({
  title: text(3, 120),
  category: z.enum(CATEGORIES, "Kateqoriya seçin"),
  mode: z.enum(MODES, "İş modelini seçin"),
  experience: z.enum(EXPERIENCE, "Təcrübəni seçin"),
  salaryMin: z.number("Rəqəm yazın").int().min(0).max(1_000_000),
  salaryMax: z.number("Rəqəm yazın").int().min(0).max(1_000_000),
  description: optional(10_000),
  requirements: optional(10_000),
  city: optional(80),
  district: optional(80),
  address: optional(200),
  location: z.object({ lat: z.number().min(-90).max(90), lng: z.number().min(-180).max(180) }).nullable(),
  status: z.enum(["draft", "active", "closed"]),
});
export type JobInput = Partial<z.infer<typeof jobFields>>;
/** Yeni elan qaralama kimi yaranır, sonrakı addımlarda tamamlanır. */
export const jobCreateSchema = jobFields.partial().required({ title: true, category: true, mode: true, experience: true, salaryMin: true, salaryMax: true });
export const jobUpdateSchema = jobFields.partial();

export type JobRow = {
  id: string; slug: string; title: string; category: string; mode: string; experience: string;
  salary_min: number; salary_max: number; description: string; requirements: string;
  city: string; district: string; address: string; lat: number | null; lng: number | null;
  status: "draft" | "active" | "closed"; views: number; published_at: string | null; created_at: string; updated_at: string;
};

export function jobToRow(j: JobInput) {
  const row: Record<string, unknown> = {
    title: j.title, category: j.category, mode: j.mode, experience: j.experience, salary_min: j.salaryMin, salary_max: j.salaryMax,
    description: j.description, requirements: j.requirements, city: j.city, district: j.district, address: j.address, status: j.status,
  };
  if (j.location !== undefined) Object.assign(row, { lat: j.location?.lat ?? null, lng: j.location?.lng ?? null });
  return Object.fromEntries(Object.entries(row).filter(([, v]) => v !== undefined));
}

/** Elan yayımlanmazdan əvvəl nə çatışmır. Eyni qayda bazada da qorunur. */
export function publishProblems(j: Pick<JobRow, "city" | "description" | "lat" | "salary_min" | "salary_max">, active: boolean) {
  const f: Record<string, string> = {};
  if (j.salary_max < j.salary_min) f.salaryMax = "Maksimum maaş minimumdan az ola bilməz";
  if (active && !j.city) f.city = "Şəhər seçin";
  if (active && !j.description) f.description = "İşin təsvirini yazın";
  if (active && j.lat === null) f.location = "İş yerini xəritədə göstərin";
  return Object.keys(f).length ? f : null;
}

export const applicationSchema = z.object({
  name: text(1, 80),
  surname: text(1, 80),
  email,
  phone,
  letter: optional(3000).default(""),
  consent: z.literal(["on", "true"], "Davam etmək üçün razılıq lazımdır."),
});

const az: Record<string, string> = { ə: "e", ı: "i", ö: "o", ü: "u", ğ: "g", ş: "s", ç: "c" };
export const slugify = (s: string) =>
  s.toLocaleLowerCase("az").replace(/[əıöüğşç]/g, (c) => az[c]!).normalize("NFKD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60).replace(/-+$/, "") || "elan";
export const uniqueSlug = (s: string) => `${slugify(s)}-${randomBytes(3).toString("hex")}`;

export type CvKind = { ext: string; mime: string };
/** Fayl növü ada yox, məzmunun ilk baytlarına görə müəyyən edilir. */
export function cvKind(bytes: Uint8Array): CvKind | null {
  const starts = (...sig: number[]) => sig.every((b, i) => bytes[i] === b);
  if (starts(0x25, 0x50, 0x44, 0x46, 0x2d)) return { ext: "pdf", mime: "application/pdf" };
  if (starts(0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1)) return { ext: "doc", mime: "application/msword" };
  if (starts(0x50, 0x4b, 0x03, 0x04) && Buffer.from(bytes).includes("word/")) return { ext: "docx", mime: "application/vnd.openxmlformats-officedocument.wordprocessingml.document" };
  return null;
}

export function distanceKm(a: { lat: number; lng: number }, b: { lat: number; lng: number }) {
  const rad = Math.PI / 180;
  const h = Math.sin(((b.lat - a.lat) * rad) / 2) ** 2 + Math.cos(a.lat * rad) * Math.cos(b.lat * rad) * Math.sin(((b.lng - a.lng) * rad) / 2) ** 2;
  return 12742 * Math.asin(Math.sqrt(h));
}
