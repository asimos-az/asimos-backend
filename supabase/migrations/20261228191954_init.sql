-- Asimos: şirkətlər, vakansiyalar, müraciətlər.
-- Giriş modeli: ziyarətçi yalnız aktiv elanları və şirkətin açıq məlumatını oxuyur,
-- işəgötürən yalnız öz sətirlərini görür, müraciəti isə yalnız server (secret key) yazır.

create table public.companies (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null unique references auth.users (id) on delete cascade,
  slug text not null unique check (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
  name text not null check (char_length(name) between 2 and 120),
  sector text not null check (char_length(sector) between 2 and 80),
  size text not null check (char_length(size) between 1 and 40),
  city text not null check (char_length(city) between 2 and 80),
  tagline text not null default '' check (char_length(tagline) <= 200),
  about text not null default '' check (char_length(about) <= 3000),
  website text not null default '' check (char_length(website) <= 200),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- VÖEN və əlaqə məlumatı: yalnız şirkət sahibi görür.
create table public.company_private (
  company_id uuid primary key references public.companies (id) on delete cascade,
  voen text not null check (voen ~ '^[0-9]{10}$'),
  legal_address text not null check (char_length(legal_address) between 3 and 200),
  phone text not null check (char_length(phone) between 7 and 30),
  email text not null check (char_length(email) between 5 and 200),
  contact_name text not null check (char_length(contact_name) between 2 and 120),
  contact_position text not null check (char_length(contact_position) between 2 and 80),
  contact_phone text not null check (char_length(contact_phone) between 7 and 30),
  contact_email text not null check (char_length(contact_email) between 5 and 200),
  notify_applications boolean not null default true,
  notify_posts boolean not null default true,
  updated_at timestamptz not null default now()
);

create table public.jobs (
  id uuid primary key default gen_random_uuid(),
  company_id uuid not null references public.companies (id) on delete cascade,
  slug text not null unique check (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
  title text not null check (char_length(title) between 3 and 120),
  category text not null check (category in ('Satış və xidmət', 'İT və texnologiya', 'Maliyyə', 'Logistika', 'Marketinq')),
  mode text not null check (mode in ('Tam ştat', 'Hibrid', 'Ofisdə', 'Uzaqdan')),
  experience text not null check (experience in ('Təcrübəsiz', '1–3 il', '3–5 il', '5+ il')),
  salary_min integer not null check (salary_min >= 0),
  salary_max integer not null check (salary_max <= 1000000),
  description text not null default '' check (char_length(description) <= 10000),
  requirements text not null default '' check (char_length(requirements) <= 10000),
  city text not null default '' check (char_length(city) <= 80),
  district text not null default '' check (char_length(district) <= 80),
  address text not null default '' check (char_length(address) <= 200),
  lat double precision check (lat between -90 and 90),
  lng double precision check (lng between -180 and 180),
  status text not null default 'draft' check (status in ('draft', 'active', 'closed')),
  views integer not null default 0,
  published_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (salary_max >= salary_min),
  check ((lat is null) = (lng is null)),
  -- Yarımçıq elan yalnız qaralama ola bilər.
  check (status = 'draft' or (city <> '' and description <> '' and lat is not null))
);
create index jobs_company_idx on public.jobs (company_id, created_at desc);
create index jobs_active_idx on public.jobs (published_at desc) where status = 'active';

create table public.applications (
  id uuid primary key default gen_random_uuid(),
  job_id uuid not null references public.jobs (id) on delete cascade,
  first_name text not null check (char_length(first_name) between 1 and 80),
  last_name text not null check (char_length(last_name) between 1 and 80),
  email text not null check (email = lower(email) and char_length(email) between 5 and 200),
  phone text not null check (char_length(phone) between 7 and 30),
  letter text not null default '' check (char_length(letter) <= 3000),
  cv_path text not null,
  cv_name text not null check (char_length(cv_name) between 1 and 200),
  status text not null default 'new' check (status in ('new', 'viewed', 'interview', 'waiting', 'rejected')),
  created_at timestamptz not null default now(),
  unique (job_id, email)
);
create index applications_job_idx on public.applications (job_id, created_at desc);

create function public.touch_updated_at() returns trigger
language plpgsql set search_path = '' as $$
begin
  new.updated_at := now();
  return new;
end $$;

create function public.set_published_at() returns trigger
language plpgsql set search_path = '' as $$
begin
  if new.status = 'active' and new.published_at is null then new.published_at := now(); end if;
  return new;
end $$;

create trigger companies_touch before update on public.companies for each row execute function public.touch_updated_at();
create trigger company_private_touch before update on public.company_private for each row execute function public.touch_updated_at();
create trigger jobs_publish before insert or update of status on public.jobs for each row execute function public.set_published_at();
-- views artımı "son dəyişiklik" sayılmasın.
create trigger jobs_touch before update on public.jobs for each row when (old.views = new.views) execute function public.touch_updated_at();

create function public.record_job_view(p_job uuid) returns void
language sql set search_path = '' as $$
  update public.jobs set views = views + 1 where id = p_job and status = 'active';
$$;

-- Hüquqlar: əvvəl hamısı alınır, sonra yalnız lazım olan verilir.
revoke all on public.companies, public.company_private, public.jobs, public.applications from anon, authenticated;
revoke all on function public.record_job_view(uuid), public.touch_updated_at(), public.set_published_at() from public, anon, authenticated;

grant select, insert, update, delete on public.companies, public.company_private, public.jobs, public.applications to service_role;
grant execute on function public.record_job_view(uuid) to service_role;

grant select (id, slug, name, sector, size, city, tagline, about, website, created_at) on public.companies to anon;
grant select on public.companies to authenticated;
grant select on public.jobs to anon, authenticated;
grant insert (owner_id, slug, name, sector, size, city, tagline, about, website), update (name, sector, size, city, tagline, about, website) on public.companies to authenticated;
grant select, insert, update on public.company_private to authenticated;
grant insert (company_id, slug, title, category, mode, experience, salary_min, salary_max, description, requirements, city, district, address, lat, lng, status),
  update (title, category, mode, experience, salary_min, salary_max, description, requirements, city, district, address, lat, lng, status) on public.jobs to authenticated;
grant select, update (status) on public.applications to authenticated;

alter table public.companies enable row level security;
alter table public.company_private enable row level security;
alter table public.jobs enable row level security;
alter table public.applications enable row level security;

create policy "şirkətlər hamıya açıqdır" on public.companies for select to anon, authenticated using (true);
create policy "istifadəçi öz şirkətini yaradır" on public.companies for insert to authenticated with check (owner_id = (select auth.uid()));
create policy "sahib şirkətini dəyişir" on public.companies for update to authenticated
  using (owner_id = (select auth.uid())) with check (owner_id = (select auth.uid()));

create policy "sahib gizli məlumatı oxuyur" on public.company_private for select to authenticated
  using (company_id in (select id from public.companies where owner_id = (select auth.uid())));
create policy "sahib gizli məlumatı yazır" on public.company_private for insert to authenticated
  with check (company_id in (select id from public.companies where owner_id = (select auth.uid())));
create policy "sahib gizli məlumatı dəyişir" on public.company_private for update to authenticated
  using (company_id in (select id from public.companies where owner_id = (select auth.uid())))
  with check (company_id in (select id from public.companies where owner_id = (select auth.uid())));

create policy "aktiv elanlar hamıya açıqdır" on public.jobs for select to anon using (status = 'active');
create policy "aktiv və öz elanları" on public.jobs for select to authenticated
  using (status = 'active' or company_id in (select id from public.companies where owner_id = (select auth.uid())));
-- Profil tamamlanmadan (company_private) elan yaratmaq olmur.
create policy "sahib elan yaradır" on public.jobs for insert to authenticated
  with check (company_id in (select c.id from public.companies c join public.company_private p on p.company_id = c.id where c.owner_id = (select auth.uid())));
create policy "sahib elanı dəyişir" on public.jobs for update to authenticated
  using (company_id in (select id from public.companies where owner_id = (select auth.uid())))
  with check (company_id in (select id from public.companies where owner_id = (select auth.uid())));

create policy "sahib müraciətləri oxuyur" on public.applications for select to authenticated
  using (job_id in (select j.id from public.jobs j join public.companies c on c.id = j.company_id where c.owner_id = (select auth.uid())));
create policy "sahib müraciət statusunu dəyişir" on public.applications for update to authenticated
  using (job_id in (select j.id from public.jobs j join public.companies c on c.id = j.company_id where c.owner_id = (select auth.uid())))
  with check (job_id in (select j.id from public.jobs j join public.companies c on c.id = j.company_id where c.owner_id = (select auth.uid())));

-- CV-lər qapalı anbardadır; birbaşa giriş yoxdur, API qısamüddətli link verir.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('cvs', 'cvs', false, 10485760, array['application/pdf', 'application/msword', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document']);
