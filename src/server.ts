import { serve } from "@hono/node-server";
import { createApp, createDeps } from "./app.js";
import { loadEnv } from "./env.js";

const env = loadEnv();
if (!env.SUPABASE_SECRET_KEY) console.warn("SUPABASE_SECRET_KEY yoxdur: müraciət qəbulu və CV-lər bağlıdır.");
const server = serve({ fetch: createApp(createDeps(env)).fetch, port: env.PORT, hostname: "0.0.0.0" }, (i) => console.log(`API ${i.port} portunda işləyir`));
process.on("SIGTERM", () => server.close(() => process.exit(0)));
