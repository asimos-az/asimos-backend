import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { cors } from "hono/cors";
import { secureHeaders } from "hono/secure-headers";
import { employerRoutes } from "./employer.js";
import type { Env } from "./env.js";
import { ApiError } from "./http.js";
import { publicRoutes } from "./public.js";

export type Db = SupabaseClient<any, "public", any>;
export type Deps = { env: Env; anon: Db; admin: Db | null; asUser: (token: string) => Db };

const options = { auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false } };

export function createDeps(env: Env): Deps {
  return {
    env,
    anon: createClient(env.SUPABASE_URL, env.SUPABASE_PUBLISHABLE_KEY, options),
    admin: env.SUPABASE_SECRET_KEY ? createClient(env.SUPABASE_URL, env.SUPABASE_SECRET_KEY, options) : null,
    // İşəgötürən sorğuları istifadəçinin öz tokeni ilə gedir, yəni bazadakı RLS qaydaları işləyir.
    asUser: (token) => createClient(env.SUPABASE_URL, env.SUPABASE_PUBLISHABLE_KEY, { ...options, global: { headers: { Authorization: `Bearer ${token}` } } }),
  };
}

export function createApp(deps: Deps) {
  const app = new Hono();
  app.use(secureHeaders());
  app.use(cors({ origin: deps.env.ALLOWED_ORIGINS, allowMethods: ["GET", "POST", "PUT", "PATCH", "OPTIONS"], allowHeaders: ["Authorization", "Content-Type"], maxAge: 86400 }));
  app.use(bodyLimit({ maxSize: 11 * 1024 * 1024, onError: () => { throw new ApiError(413, "too_large", "Fayl 10 MB-dan böyükdür."); } }));

  app.get("/healthz", (c) => c.json({ ok: true, applications: deps.admin !== null }));
  app.route("/v1/me", employerRoutes(deps));
  app.route("/v1", publicRoutes(deps));

  app.notFound((c) => c.json({ error: { code: "not_found", message: "Ünvan tapılmadı." } }, 404));
  app.onError((e, c) => {
    if (e instanceof ApiError) return c.json({ error: { code: e.code, message: e.message, fields: e.fields } }, e.status);
    console.error(c.req.method, c.req.path, e);
    return c.json({ error: { code: "internal", message: "Serverdə xəta baş verdi." } }, 500);
  });
  return app;
}
