# Asimos backend

Asimos iş platformasının API-si: Node.js, [Hono](https://hono.dev), Supabase (Postgres, Auth, Storage). Render-də işləyir.

## Başlamaq

Node 22.12 və ya daha yeni lazımdır.

```bash
npm install
cp .env.example .env   # açarları doldur
npm run dev            # http://localhost:4000
npm test
```

| Dəyişən | Haradan |
|---|---|
| `SUPABASE_PUBLISHABLE_KEY` | Supabase → Settings → API Keys |
| `SUPABASE_SECRET_KEY` | Eyni səhifə. Gizlidir. Boş olsa, müraciət qəbulu və CV-lər 503 qaytarır |
| `ALLOWED_ORIGINS` | Frontend ünvanları, vergüllə |

## API

Açıq:

| | |
|---|---|
| `GET /v1/jobs` | `q, category, mode, district, minSalary, slugs, lat, lng, limit, offset`. `lat` və `lng` verilsə, məsafəyə görə sıralanır |
| `GET /v1/jobs/:slug` | Vakansiya. `?view=1` baxış sayını artırır |
| `POST /v1/jobs/:slug/applications` | `multipart/form-data`: `name, surname, email, phone, letter, consent, cv` |
| `POST /v1/search` | `{ message, history }` → `results`, `empty` və ya `ask` |
| `GET /v1/categories`, `/v1/companies`, `/v1/companies/:slug` | |

İşəgötürən (`Authorization: Bearer <Supabase access token>`):

| | |
|---|---|
| `GET, PUT /v1/me/company` | Şirkət profili. Tamamlanmayanda digər ünvanlar `profile_incomplete` qaytarır |
| `PATCH /v1/me/settings` | Bildiriş seçimləri |
| `GET /v1/me/dashboard` | İcmal |
| `GET, POST /v1/me/jobs`, `GET, PATCH /v1/me/jobs/:id` | `status`: `draft`, `active`, `closed` |
| `GET /v1/me/applications`, `GET, PATCH /v1/me/applications/:id` | |
| `GET /v1/me/applications/:id/cv` | 60 saniyəlik yükləmə linki |

Xəta formatı: `{ "error": { "code", "message", "fields"? } }`.

## Təhlükəsizlik

İşəgötürən sorğuları istifadəçinin öz tokeni ilə bazaya gedir, sahiblik RLS qaydaları ilə yoxlanır. Secret key yalnız müraciət yazmaq, CV anbarı və baxış sayı üçün istifadə olunur. Sxem `supabase/migrations` qovluğundadır.
