import { z } from "zod";

const schema = z.object({
  PORT: z.coerce.number().int().default(4000),
  SUPABASE_URL: z.url(),
  SUPABASE_PUBLISHABLE_KEY: z.string().min(1),
  /** Yoxdursa API işləyir, amma müraciət qəbulu və CV yükləmə 503 qaytarır. */
  SUPABASE_SECRET_KEY: z.string().optional().transform((v) => v || undefined),
  ALLOWED_ORIGINS: z.string().default("http://localhost:3000").transform((v) => v.split(",").map((s) => s.trim().replace(/\/$/, "")).filter(Boolean)),
});
export type Env = z.infer<typeof schema>;

export function loadEnv(source: Record<string, string | undefined> = process.env): Env {
  const parsed = schema.safeParse(source);
  if (!parsed.success) throw new Error(`Mühit dəyişənləri səhvdir: ${parsed.error.issues.map((i) => i.path.join(".")).join(", ")}`);
  return parsed.data;
}
