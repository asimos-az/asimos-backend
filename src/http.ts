import type { PostgrestError } from "@supabase/supabase-js";
import type { Context } from "hono";
import { HTTPException } from "hono/http-exception";
import type { z } from "zod";

export type FieldErrors = Record<string, string>;

export class ApiError extends HTTPException {
  constructor(status: 400 | 401 | 403 | 404 | 409 | 413 | 422 | 429 | 503, readonly code: string, message: string, readonly fields?: FieldErrors) {
    super(status, { message });
  }
}
export const notFound = (what: string) => new ApiError(404, "not_found", `${what} tapılmadı.`);

export function parse<T extends z.ZodType>(schema: T, value: unknown): z.infer<T> {
  const r = schema.safeParse(value);
  if (r.success) return r.data;
  const fields: FieldErrors = {};
  for (const i of r.error.issues) fields[i.path.join(".") || "_"] ??= i.message;
  throw new ApiError(422, "validation", "Məlumatlar düzgün deyil.", fields);
}

export async function body<T extends z.ZodType>(c: Context, schema: T): Promise<z.infer<T>> {
  let json: unknown;
  try {
    json = await c.req.json();
  } catch {
    throw new ApiError(400, "bad_json", "Sorğunun gövdəsi JSON olmalıdır.");
  }
  return parse(schema, json);
}

/** Supabase xətası gözlənilməzdirsə 500 kimi qalxır, detalı yalnız serverin loqunda qalır. */
export function must<T>(r: { data: T; error: PostgrestError | null }): NonNullable<T> {
  if (r.error) throw new Error(`Baza xətası ${r.error.code}: ${r.error.message}`);
  return r.data as NonNullable<T>;
}

/** Sadə yaddaşdaxili limit: bir server nüsxəsi üçün yetərlidir. */
export function rateLimiter(max: number, windowMs: number) {
  const hits = new Map<string, { n: number; until: number }>();
  return (key: string) => {
    const now = Date.now();
    if (hits.size > 5000) for (const [k, v] of hits) if (v.until < now) hits.delete(k);
    const h = hits.get(key);
    if (!h || h.until < now) return void hits.set(key, { n: 1, until: now + windowMs });
    if (++h.n > max) throw new ApiError(429, "rate_limited", "Çox sayda sorğu göndərildi. Bir az sonra yenidən cəhd edin.");
  };
}

/** Render trafiki Cloudflare-dən keçir, bu başlığı müştəri dəyişə bilmir. */
export const clientIp = (c: Context) => c.req.header("cf-connecting-ip") ?? "local";
