import { AlertDialog, Button, Chip, Meter, Tabs, ToggleButton } from "@heroui/react";
import { useCallback, useEffect, useMemo, useState, type Key } from "react";
import { Empty, MetaLine, OpenLink, SOURCE_VAR, SectionLabel, TopicChips, TrackRow } from "./components";
import { IconCheck, IconMoon, IconPlay, IconRadar, IconReset, IconSkip, IconSun } from "./icons";
import {
  SOURCES, SOURCE_LABEL, buildTaste, byNewest, loadCatalog, loadState, passesFilters, ranked, saveState,
  type Filters, type Item, type Meta, type Source, type State,
} from "./model";

const QUEUE_PREVIEW = 12;

type View = "next" | "browse" | "library" | "stats";
type Theme = "light" | "dark";

function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(() => (document.documentElement.dataset.theme === "dark" ? "dark" : "light"));
  useEffect(() => {
    const root = document.documentElement;
    root.dataset.theme = theme;
    root.classList.toggle("dark", theme === "dark");
  }, [theme]);
  const toggle = useCallback(() => {
    setTheme(t => {
      const next = t === "dark" ? "light" : "dark";
      try { localStorage.setItem("ahwn.theme", next); } catch { /* private mode */ }
      return next;
    });
  }, []);
  return [theme, toggle];
}

export default function App() {
  const [catalog, setCatalog] = useState<Item[]>([]);
  const [meta, setMeta] = useState<Meta>({});
  const [loaded, setLoaded] = useState(false);
  const [state, setState] = useState<State>(loadState);
  const [view, setView] = useState<View>("next");
  const [topics, setTopics] = useState<Set<string>>(new Set());
  const [sources, setSources] = useState<Set<Source>>(new Set());
  const [skipped, setSkipped] = useState<Set<string>>(new Set());
  const [theme, toggleTheme] = useTheme();

  useEffect(() => {
    loadCatalog().then(({ items, meta }) => { setCatalog(items); setMeta(meta); setLoaded(true); });
  }, []);
  useEffect(() => { saveState(state); }, [state]);

  const filters: Filters = useMemo(() => ({ topics, sources }), [topics, sources]);
  const allTopics = useMemo(() => [...new Set(catalog.flatMap(i => i.topics))].sort(), [catalog]);

  const markWatched = (id: string) =>
    setState(s => ({ ...s, [id]: { ...(s[id] ?? { liked: null }), watched: true, watchedAt: Date.now() } }));
  const rate = (id: string, val: 1 | -1) =>
    setState(s => {
      const e = s[id] ?? { watched: false, liked: null, watchedAt: null };
      const liked = e.liked === val ? null : val; // same value again clears it
      return { ...s, [id]: { watched: liked != null ? true : e.watched, liked, watchedAt: e.watchedAt ?? (liked != null ? Date.now() : null) } };
    });
  const toggleIn = <T,>(set: Set<T>, v: T) => { const n = new Set(set); n.has(v) ? n.delete(v) : n.add(v); return n; };
  const filtersActive = topics.size + sources.size > 0;

  const footer = meta.error
    ? "Could not load the catalog — serve this folder over http (see README)."
    : `${catalog.length} items · ${meta.generated_at === "seed" ? "seed data — run the fetcher for live content" : "updated " + (meta.generated_at || "")}`;

  return (
    <div className="min-h-dvh">
      {/* Top bar */}
      <header className="sticky top-0 z-20 border-b border-stroke-soft-200 bg-bg-page/85 backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <span className="grid size-9 place-items-center rounded-10 bg-bg-strong-950 text-text-white-0 shadow-regular-xs">
              <IconRadar width={18} height={18} />
            </span>
            <div className="leading-tight">
              <p className="text-label-md text-text-strong-950">Watch Next</p>
              <p className="text-paragraph-xs text-text-sub-600">Antigravity &amp; Hermes · YouTube, podcasts &amp; the web</p>
            </div>
          </div>
          <Button isIconOnly size="sm" variant="ghost" aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`} onPress={toggleTheme}>
            {theme === "dark" ? <IconSun /> : <IconMoon />}
          </Button>
        </div>
      </header>

      <div className="mx-auto grid max-w-6xl gap-8 px-4 pt-6 pb-16 sm:px-6 lg:grid-cols-[232px_1fr]">
        {/* Control rail */}
        <aside className={`space-y-6 lg:sticky lg:top-24 lg:self-start ${view === "stats" ? "max-lg:hidden" : ""}`}>
          <div>
            <div className="mb-2 flex items-center justify-between">
              <h2 className="text-subheading-xs uppercase text-text-soft-400">Source</h2>
              {filtersActive && (
                <button className="text-label-xs text-primary-base hover:underline" onClick={() => { setTopics(new Set()); setSources(new Set()); }}>
                  Clear
                </button>
              )}
            </div>
            <div className="flex flex-wrap gap-1.5 lg:flex-col">
              {SOURCES.map(src => (
                <ToggleButton key={src} size="sm" isSelected={sources.has(src)} onChange={() => setSources(s => toggleIn(s, src))} className="filter-toggle lg:justify-start">
                  <span className="size-2 rounded-full" style={{ background: SOURCE_VAR[src] }} />
                  {SOURCE_LABEL[src]}
                  <span className="rank ml-auto pl-2 text-text-soft-400">{catalog.filter(i => i.source === src).length}</span>
                </ToggleButton>
              ))}
            </div>
          </div>
          {allTopics.length > 0 && (
            <div>
              <h2 className="mb-2 text-subheading-xs uppercase text-text-soft-400">Topic</h2>
              <div className="flex flex-wrap gap-1.5">
                {allTopics.map(t => (
                  <ToggleButton key={t} size="sm" isSelected={topics.has(t)} onChange={() => setTopics(s => toggleIn(s, t))} className="filter-toggle">{t}</ToggleButton>
                ))}
              </div>
            </div>
          )}
          <TasteMini catalog={catalog} state={state} />
        </aside>

        {/* Main */}
        <Tabs selectedKey={view} onSelectionChange={(k: Key) => setView(k as View)} className="min-w-0">
          <Tabs.ListContainer>
            <Tabs.List aria-label="Views" className="sm:w-fit">
              {([["next", "Up Next"], ["browse", "Browse"], ["library", "Library"], ["stats", "Stats"]] as const).map(([id, label]) => (
                <Tabs.Tab key={id} id={id}>
                  {label}
                  {id === "library" && <UnratedDot catalog={catalog} state={state} />}
                  <Tabs.Indicator />
                </Tabs.Tab>
              ))}
            </Tabs.List>
          </Tabs.ListContainer>

          <Tabs.Panel id="next" className="pt-6">
            <UpNext
              loaded={loaded} catalog={catalog} state={state} filters={filters} skipped={skipped}
              onSkip={id => setSkipped(s => new Set(s).add(id))} onWatched={markWatched} onRate={rate}
              onClearSkips={() => setSkipped(new Set())}
            />
          </Tabs.Panel>
          <Tabs.Panel id="browse" className="pt-6">
            <Browse catalog={catalog} state={state} filters={filters} onWatched={markWatched} onRate={rate} />
          </Tabs.Panel>
          <Tabs.Panel id="library" className="pt-6">
            <Library catalog={catalog} state={state} filters={filters} onWatched={markWatched} onRate={rate} />
          </Tabs.Panel>
          <Tabs.Panel id="stats" className="pt-6">
            <Stats catalog={catalog} state={state} />
          </Tabs.Panel>
        </Tabs>
      </div>

      <footer className="border-t border-stroke-soft-200">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-4 text-paragraph-xs text-text-soft-400 sm:px-6">
          <span>{footer}</span>
          <ResetHistory onReset={() => { setState({}); setSkipped(new Set()); }} />
        </div>
      </footer>
    </div>
  );
}

/* ---------------------------------------------------------------- views */

interface ViewProps {
  catalog: Item[];
  state: State;
  filters: Filters;
  onWatched: (id: string) => void;
  onRate: (id: string, v: 1 | -1) => void;
}

function UpNext({ loaded, catalog, state, filters, skipped, onSkip, onWatched, onRate, onClearSkips }: ViewProps & {
  loaded: boolean; skipped: Set<string>; onSkip: (id: string) => void; onClearSkips: () => void;
}) {
  const [showAll, setShowAll] = useState(false);
  const all = ranked(catalog, state, filters, false);
  // "Skip for now" moves an item to the back of the queue for this session.
  const q = [...all.filter(x => !skipped.has(x.it.id)), ...all.filter(x => skipped.has(x.it.id))];
  if (!loaded) return <OnDeckSkeleton />;
  if (!q.length) {
    return catalog.length
      ? <Empty title="You're all caught up">No unwatched items match your filters. Clear filters or check your Library.</Empty>
      : <Empty title="No items yet">Run <code className="rounded bg-bg-soft-200 px-1">scripts/fetch_media.py</code> to pull live videos, episodes and articles.</Empty>;
  }
  const [top, ...rest] = q;
  const shown = showAll ? rest : rest.slice(0, QUEUE_PREVIEW);
  return (
    <>
      <section className="signal-grid relative overflow-hidden rounded-20 bg-bg-card shadow-complex">
        <div className="absolute inset-y-0 left-0 w-1" style={{ background: SOURCE_VAR[top.it.source] }} />
        <div className="grid gap-6 p-6 sm:p-8 md:grid-cols-[1fr_200px]">
          <div className="min-w-0 space-y-4">
            <div className="flex items-center gap-3">
              <span className="eq" aria-hidden><i /><i /><i /></span>
              <span className="text-subheading-xs uppercase text-primary-base">On deck for you</span>
            </div>
            <h1 className="text-title-h5 text-balance text-text-strong-950 sm:text-title-h4">{top.it.title}</h1>
            <MetaLine item={top.it} />
            {top.it.description && <p className="max-w-2xl text-paragraph-md text-text-sub-600">{top.it.description}</p>}
            <div className="flex flex-wrap gap-1.5"><TopicChips topics={top.it.topics} /></div>
            <div className="flex flex-wrap gap-2 pt-2">
              <OpenLink href={top.it.url} size="md" variant="primary"><IconPlay /> Watch / Open</OpenLink>
              <Button variant="secondary" onPress={() => onWatched(top.it.id)}><IconCheck /> I watched this</Button>
              <Button variant="ghost" onPress={() => onSkip(top.it.id)}><IconSkip /> Skip for now</Button>
            </div>
          </div>
          <div className="flex flex-col justify-between gap-4 rounded-10 bg-bg-weak-50/80 p-4 md:border-l md:border-stroke-soft-200 md:bg-transparent md:p-0 md:pl-6">
            <div>
              <p className="text-subheading-2xs uppercase text-text-soft-400">Why this</p>
              <p className="mt-1 text-paragraph-sm text-text-strong-950">
                {top.reasons.length ? `Because ${top.reasons.slice(0, 2).join(" · ")}` : "A fresh pick to get you started"}
              </p>
            </div>
            <div>
              <p className="text-subheading-2xs uppercase text-text-soft-400">Queue</p>
              <p className="rank mt-1 text-title-h5 text-text-strong-950">01<span className="text-text-soft-400">/{String(q.length).padStart(2, "0")}</span></p>
            </div>
          </div>
        </div>
      </section>

      {rest.length > 0 && (
        <>
          <SectionLabel aside={skipped.size ? <button className="text-primary-base hover:underline" onClick={onClearSkips}>Restore {skipped.size} skipped</button> : `${rest.length} more`}>
            Then, in order
          </SectionLabel>
          <ol className="space-y-2.5">
            {shown.map((x, i) => (
              <TrackRow key={x.it.id} item={x.it} rank={i + 2} entry={state[x.it.id]} reasons={x.reasons}
                onWatched={() => onWatched(x.it.id)} onRate={v => onRate(x.it.id, v)} />
            ))}
          </ol>
          {rest.length > QUEUE_PREVIEW && (
            <div className="mt-4 flex justify-center">
              <Button variant="secondary" size="sm" onPress={() => setShowAll(v => !v)}>
                {showAll ? "Show fewer" : `Show all ${rest.length} in queue`}
              </Button>
            </div>
          )}
        </>
      )}
    </>
  );
}

function Browse({ catalog, state, filters, onWatched, onRate }: ViewProps) {
  const items = byNewest(catalog.filter(it => passesFilters(it, filters)));
  if (!items.length) return <Empty title="Nothing here">No items match your filters.</Empty>;
  return (
    <>
      <SectionLabel aside={`${items.length} items`}>Everything, newest first</SectionLabel>
      <ul className="space-y-2.5">
        {items.map(it => (
          <TrackRow key={it.id} item={it} entry={state[it.id]} onWatched={() => onWatched(it.id)} onRate={v => onRate(it.id, v)} />
        ))}
      </ul>
    </>
  );
}

function Library({ catalog, state, filters, onWatched, onRate }: ViewProps) {
  const watched = ranked(catalog, state, filters, true);
  const unrated = watched.filter(x => state[x.it.id]?.liked == null);
  const rated = watched.filter(x => state[x.it.id]?.liked != null);
  if (!watched.length) return <Empty title="No history yet">Items you mark as watched land here so you can rate them.</Empty>;
  return (
    <>
      {unrated.length > 0 && (
        <div className="mb-2 flex items-center gap-3 rounded-10 bg-primary-lighter px-4 py-3 text-paragraph-sm text-primary-dark dark:bg-primary-alpha-10 dark:text-primary-base">
          <span className="rank grid size-7 place-items-center rounded-full bg-primary-base text-label-xs text-white">{unrated.length}</span>
          watched item{unrated.length > 1 ? "s" : ""} waiting for a rating — each one sharpens your recommendations.
        </div>
      )}
      {unrated.length > 0 && <SectionLabel>Needs a rating</SectionLabel>}
      <ul className="space-y-2.5">
        {unrated.map(x => (
          <TrackRow key={x.it.id} item={x.it} entry={state[x.it.id]} showRate onWatched={() => onWatched(x.it.id)} onRate={v => onRate(x.it.id, v)} />
        ))}
      </ul>
      {rated.length > 0 && <SectionLabel>Rated</SectionLabel>}
      <ul className="space-y-2.5">
        {rated.map(x => (
          <TrackRow key={x.it.id} item={x.it} entry={state[x.it.id]} showRate onWatched={() => onWatched(x.it.id)} onRate={v => onRate(x.it.id, v)} />
        ))}
      </ul>
    </>
  );
}

function Stats({ catalog, state }: { catalog: Item[]; state: State }) {
  const ids = Object.keys(state);
  const watched = ids.filter(id => state[id].watched);
  const liked = ids.filter(id => state[id].liked === 1).length;
  const disliked = ids.filter(id => state[id].liked === -1).length;
  const bySource: Record<string, number> = {};
  watched.forEach(id => { const it = catalog.find(c => c.id === id); if (it) bySource[it.source] = (bySource[it.source] || 0) + 1; });
  const maxS = Math.max(1, ...Object.values(bySource));
  const taste = buildTaste(catalog, state);
  const up = Object.entries(taste.topic).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]);
  const down = Object.entries(taste.topic).filter(([, v]) => v < 0).sort((a, b) => a[1] - b[1]);
  const tiles: [string, number][] = [["In catalog", catalog.length], ["Watched", watched.length], ["Liked", liked], ["Not for me", disliked]];
  return (
    <>
      <div className="grid grid-cols-2 gap-px overflow-hidden rounded-20 bg-stroke-soft-200 shadow-complex md:grid-cols-4">
        {tiles.map(([label, n]) => (
          <div key={label} className="bg-bg-card p-5">
            <p className="text-subheading-2xs uppercase text-text-soft-400">{label}</p>
            <p className="rank mt-2 text-title-h4 text-text-strong-950">{n}</p>
          </div>
        ))}
      </div>

      <SectionLabel>What you watch, by source</SectionLabel>
      <div className="space-y-4 rounded-20 bg-bg-card p-5 shadow-complex">
        {SOURCES.map(src => {
          const v = bySource[src] || 0;
          return (
            <div key={src} className="grid grid-cols-[80px_1fr_32px] items-center gap-3">
              <span className="text-label-sm text-text-sub-600">{SOURCE_LABEL[src]}</span>
              <Meter aria-label={`${SOURCE_LABEL[src]} watched`} value={(v / maxS) * 100} size="sm">
                <Meter.Track>
                  <Meter.Fill style={{ background: SOURCE_VAR[src] }} />
                </Meter.Track>
              </Meter>
              <span className="rank text-right text-label-sm text-text-strong-950">{v}</span>
            </div>
          );
        })}
      </div>

      <SectionLabel>Your taste so far</SectionLabel>
      <div className="rounded-20 bg-bg-card p-5 shadow-complex">
        {!up.length && !down.length && <p className="text-paragraph-sm text-text-sub-600">Rate a few items to build your profile.</p>}
        {up.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-label-xs text-text-sub-600">Leaning into</span>
            {up.map(([k]) => <Chip key={k} size="sm" color="success" variant="soft">{k}</Chip>)}
          </div>
        )}
        {down.length > 0 && (
          <div className="mt-3 flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-label-xs text-text-sub-600">Less of</span>
            {down.map(([k]) => <Chip key={k} size="sm" color="danger" variant="soft">{k}</Chip>)}
          </div>
        )}
      </div>
    </>
  );
}

/* ---------------------------------------------------------------- bits */

function TasteMini({ catalog, state }: { catalog: Item[]; state: State }) {
  const taste = buildTaste(catalog, state);
  const top = Object.entries(taste.topic).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]).slice(0, 4);
  if (!top.length) return null;
  return (
    <div className="max-lg:hidden">
      <h2 className="mb-2 text-subheading-xs uppercase text-text-soft-400">Tuned to</h2>
      <div className="flex flex-wrap gap-1.5">
        {top.map(([k]) => <Chip key={k} size="sm" color="accent" variant="soft">{k}</Chip>)}
      </div>
    </div>
  );
}

function UnratedDot({ catalog, state }: { catalog: Item[]; state: State }) {
  const n = catalog.filter(i => state[i.id]?.watched && state[i.id]?.liked == null).length;
  if (!n) return null;
  return <span className="rank ml-1.5 rounded-full bg-primary-base px-1.5 text-[10px] leading-4 text-white">{n}</span>;
}

function OnDeckSkeleton() {
  return <div className="signal-grid h-72 animate-pulse rounded-20 bg-bg-card shadow-complex" aria-busy="true" aria-label="Loading catalog" />;
}

function ResetHistory({ onReset }: { onReset: () => void }) {
  return (
    <AlertDialog>
      <Button size="sm" variant="ghost"><IconReset /> Reset my history</Button>
      <AlertDialog.Backdrop>
        <AlertDialog.Container size="sm">
          <AlertDialog.Dialog>
            {({ close }) => (
              <>
                <AlertDialog.Header>
                  <AlertDialog.Icon status="danger" />
                  <AlertDialog.Heading>Clear your history?</AlertDialog.Heading>
                </AlertDialog.Header>
                <AlertDialog.Body>
                  This removes every watched and liked mark stored on this device. Recommendations start from scratch.
                </AlertDialog.Body>
                <AlertDialog.Footer>
                  <Button variant="tertiary" onPress={close}>Cancel</Button>
                  <Button variant="danger" onPress={() => { onReset(); close(); }}>Clear history</Button>
                </AlertDialog.Footer>
              </>
            )}
          </AlertDialog.Dialog>
        </AlertDialog.Container>
      </AlertDialog.Backdrop>
    </AlertDialog>
  );
}
