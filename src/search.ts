import { CATEGORIES, CITIES, DISTRICTS } from "./domain.js";

export type Filters = { minSalary?: number; mode?: string; district?: string; city?: string; category?: string; noExperience?: boolean; words: string[] };

const lower = (s: string) => s.toLocaleLowerCase("az");
const MODE_WORDS: [RegExp, string][] = [[/hibrid/, "Hibrid"], [/uzaqdan|remote|evdən/, "Uzaqdan"], [/ofisdə/, "Ofisdə"], [/tam ştat/, "Tam ştat"]];
const CATEGORY_WORDS: [RegExp, (typeof CATEGORIES)[number]][] = [
  [/satış|satıcı|kassir/, "Satış və xidmət"],
  [/(^|\s)(it|ит)(\s|$)|texnologiya|proqram|developer|frontend|backend|react/, "İT və texnologiya"],
  [/maliyyə|mühasib|bank/, "Maliyyə"],
  [/logistika|anbar|kuryer|sürücü/, "Logistika"],
  [/marketinq|smm|reklam/, "Marketinq"],
];
/** Elanın başlığında axtarılan peşə sözləri. */
const ROLE = /frontend|front-end|backend|react|developer|dizayner|designer|ui\/ux|satış|satıcı|kassir|operator|analitik|mühasib|menecer|kuryer|sürücü|mütəxəssis|smm|proqramçı|tester|ofisiant|barista|barmen|aşpaz|qabyuyan|həkim|tibb bacısı|əczaçı|müəllim|tərbiyəçi|dayə|mühəndis|memar|elektrik|santexnik|qaynaqçı|çilingər|fəhlə|usta|anbardar|mühafizəçi|təmizlikçi|xadimə|bərbər|kosmetoloq|dərzi|hüquqşünas|vəkil|tərcüməçi|katib|administrator|resepşn|jurnalist|fotoqraf|köməkçi|direktor/g;

/** Azad mətni filtrə çevirir. Qaydalar sabitdir, xarici AI xidmətinə heç nə göndərilmir. */
export function readMessage(message: string): Filters {
  const s = lower(message);
  const f: Filters = { words: [...new Set(s.match(ROLE) ?? [])] };
  const pay = [...s.matchAll(/\d{1,3}(?:[ .,\u00a0]\d{3})+|\d{3,6}/g)].map((m) => Number(m[0].replace(/\D/g, ""))).filter((n) => n >= 100);
  if (pay.length) f.minSalary = pay[0];
  f.mode = MODE_WORDS.find(([re]) => re.test(s))?.[1];
  f.district = DISTRICTS.find((d) => s.includes(lower(d)));
  f.city = CITIES.find((c) => s.includes(lower(c)));
  if (!f.words.length) f.category = CATEGORY_WORDS.find(([re]) => re.test(s))?.[1];
  if (/təcrübəsiz/.test(s)) f.noExperience = true;
  return f;
}

/** Növbəti mesaj əvvəlki şərtləri dəqiqləşdirir. */
export function merge(prev: Filters, next: Filters): Filters {
  const newRole = next.words.length > 0 || !!next.category;
  return {
    minSalary: next.minSalary ?? prev.minSalary,
    mode: next.mode ?? prev.mode,
    district: next.district ?? prev.district,
    city: next.city ?? prev.city,
    noExperience: next.noExperience ?? prev.noExperience,
    category: newRole ? next.category : prev.category,
    words: newRole ? next.words : prev.words,
  };
}
export const isVague = (f: Filters) => !f.words.length && !f.category && !f.district && !f.mode && !f.minSalary && !f.noExperience;
