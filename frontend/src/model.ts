// Catalog loading and the client-side recommender, ported from the original
// web/app.js. Behaviour is unchanged: per-viewer state lives in localStorage
// under the same key, so existing watch history carries over.

export type Source = "youtube" | "podcast" | "website";
export const SOURCES: Source[] = ["youtube", "podcast", "website"];
export const SOURCE_LABEL: Record<Source, string> = { youtube: "YouTube", podcast: "Podcast", website: "Web" };

export interface Item {
  id: string;
  title: string;
  source: Source;
  creator: string;
  topics: string[];
  url: string;
  published_at: string | null;
  description: string;
  duration_seconds: number | null;
  is_example: boolean;
}

export interface Entry { watched: boolean; liked: null | 1 | -1; watchedAt: number | null }
export type State = Record<string, Entry>;
export interface Meta { generated_at?: string; error?: string }
export interface Taste { topic: Record<string, number>; source: Record<string, number>; creator: Record<string, number> }
export interface Ranked { it: Item; s: number; reasons: string[] }
export interface Filters { topics: Set<string>; sources: Set<Source> }

const STORE_KEY = "ahwn.state.v1";

export function loadState(): State {
  try { return JSON.parse(localStorage.getItem(STORE_KEY) || "null") || {}; } catch { return {}; }
}
export function saveState(state: State): void {
  try { localStorage.setItem(STORE_KEY, JSON.stringify(state)); } catch { /* private mode */ }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function normalize(it: any): Item {
  return {
    id: String(it.id),
    title: it.title || "(untitled)",
    source: SOURCES.includes(it.source) ? it.source : "website",
    creator: it.creator || "",
    topics: Array.isArray(it.topics) && it.topics.length ? it.topics : ["Other"],
    url: it.url || "#",
    published_at: it.published_at || null,
    description: it.description || "",
    duration_seconds: it.duration_seconds || null,
    is_example: !!it.is_example,
  };
}

export async function loadCatalog(): Promise<{ items: Item[]; meta: Meta }> {
  try {
    // Cloud Run / Flask: the catalog comes from MySQL via the API.
    // Static hosting (http.server, GitHub Pages): fall back to the JSON file.
    let res = await fetch("../api/catalog", { cache: "no-store" }).catch(() => null);
    if (!res || !res.ok) res = await fetch("../data/catalog.json", { cache: "no-store" });
    const data = await res.json();
    return { items: (data.items || []).map(normalize), meta: data };
  } catch (e) {
    return { items: [], meta: { error: String(e) } };
  }
}

export function buildTaste(catalog: Item[], state: State): Taste {
  const t: Taste = { topic: {}, source: {}, creator: {} };
  for (const item of catalog) {
    const e = state[item.id];
    if (!e || e.liked == null) continue;
    const w = e.liked;
    item.topics.forEach(tp => { t.topic[tp] = (t.topic[tp] || 0) + w; });
    t.source[item.source] = (t.source[item.source] || 0) + w;
    if (item.creator) t.creator[item.creator] = (t.creator[item.creator] || 0) + w;
  }
  return t;
}

function recencyScore(item: Item): number {
  if (!item.published_at) return 0;
  const ts = Date.parse(item.published_at);
  if (isNaN(ts)) return 0;
  const days = (Date.now() - ts) / 8.64e7;
  return Math.max(0, 1 - days / 365);
}

function score(item: Item, taste: Taste): { s: number; reasons: string[] } {
  let s = 0;
  const reasons: string[] = [];
  for (const tp of item.topics) {
    const a = taste.topic[tp] || 0;
    if (a) { s += a * 2.0; if (a > 0) reasons.push(`you like ${tp}`); }
  }
  const sa = taste.source[item.source] || 0;
  if (sa) { s += sa * 1.0; if (sa > 0) reasons.push(`more ${SOURCE_LABEL[item.source]}`); }
  const ca = taste.creator[item.creator] || 0;
  if (ca) { s += ca * 1.5; if (ca > 0) reasons.push(`from ${item.creator}`); }
  s += recencyScore(item) * 1.2;
  return { s, reasons };
}

export function passesFilters(item: Item, f: Filters): boolean {
  if (f.topics.size && !item.topics.some(t => f.topics.has(t))) return false;
  if (f.sources.size && !f.sources.has(item.source)) return false;
  return true;
}

const byDateDesc = (a: Item, b: Item) => Date.parse(b.published_at || "0") - Date.parse(a.published_at || "0");

export function ranked(catalog: Item[], state: State, f: Filters, watched: boolean): Ranked[] {
  const taste = buildTaste(catalog, state);
  return catalog
    .filter(it => !!state[it.id]?.watched === watched)
    .filter(it => passesFilters(it, f))
    .map(it => ({ it, ...score(it, taste) }))
    .sort((a, b) => b.s - a.s || byDateDesc(a.it, b.it));
}

export function byNewest(items: Item[]): Item[] {
  return [...items].sort(byDateDesc);
}

export function formatDuration(sec: number | null): string | null {
  if (!sec) return null;
  const h = Math.floor(sec / 3600), m = Math.round((sec % 3600) / 60);
  return h ? `${h}h ${m}m` : `${m} min`;
}
