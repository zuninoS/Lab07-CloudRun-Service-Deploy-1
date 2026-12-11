import { Button, Chip, ToggleButton, Tooltip, buttonVariants } from "@heroui/react";
import type { ReactNode } from "react";
import { IconCheck, IconExternal, IconThumbDown, IconThumbUp } from "./icons";
import { SOURCE_LABEL, formatDuration, type Entry, type Item, type Source } from "./model";

export const SOURCE_VAR: Record<Source, string> = {
  youtube: "var(--color-src-youtube)",
  podcast: "var(--color-src-podcast)",
  website: "var(--color-src-website)",
};

/** Small coloured source marker: a dot plus the label in AlignUI subheading style. */
export function SourceTag({ source }: { source: Source }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-subheading-2xs uppercase text-text-sub-600">
      <span className="size-1.5 rounded-full" style={{ background: SOURCE_VAR[source] }} />
      {SOURCE_LABEL[source]}
    </span>
  );
}

export function TopicChips({ topics }: { topics: string[] }) {
  return (
    <>
      {topics.map(t => (
        <Chip key={t} size="sm" variant="tertiary">{t}</Chip>
      ))}
    </>
  );
}

export function MetaLine({ item }: { item: Item }) {
  const dur = formatDuration(item.duration_seconds);
  const bits = [item.creator, item.published_at, dur].filter(Boolean);
  return (
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-paragraph-xs text-text-sub-600">
      <SourceTag source={item.source} />
      {bits.map((b, i) => (
        <span key={i} className="before:mr-2 before:text-text-soft-400 before:content-['/']">{b}</span>
      ))}
      {item.is_example && (
        <Tooltip delay={300}>
          <Tooltip.Trigger>
            <span className="rounded-md bg-bg-soft-200 px-1.5 py-0.5 text-subheading-2xs uppercase text-text-sub-600">seed</span>
          </Tooltip.Trigger>
          <Tooltip.Content>Seed example — run the fetcher for live items</Tooltip.Content>
        </Tooltip>
      )}
    </div>
  );
}

export function OpenLink({ href, children, size = "sm", variant = "secondary" }: {
  href: string; children: ReactNode; size?: "sm" | "md" | "lg"; variant?: "primary" | "secondary" | "tertiary";
}) {
  return (
    <a className={buttonVariants({ size, variant })} href={href} target="_blank" rel="noopener noreferrer">
      {children}
      <IconExternal />
    </a>
  );
}

export function RateControl({ entry, onRate }: { entry: Entry | undefined; onRate: (v: 1 | -1) => void }) {
  const liked = entry?.liked ?? null;
  return (
    <div className="flex items-center gap-2">
      <span className="text-label-xs text-text-sub-600">{liked == null ? "Did you like it?" : "Your rating"}</span>
      <ToggleButton
        size="sm" isIconOnly aria-label="Liked it" isSelected={liked === 1} onChange={() => onRate(1)}
        className="data-[selected=true]:!bg-success-lighter data-[selected=true]:!text-success-base"
      >
        <IconThumbUp />
      </ToggleButton>
      <ToggleButton
        size="sm" isIconOnly aria-label="Not for me" isSelected={liked === -1} onChange={() => onRate(-1)}
        className="data-[selected=true]:!bg-error-lighter data-[selected=true]:!text-error-base"
      >
        <IconThumbDown />
      </ToggleButton>
    </div>
  );
}

/**
 * One row of a ranked list ("setlist"). The left edge carries the source
 * colour and the big mono rank number; this replaces the generic card grid.
 */
export function TrackRow({ item, rank, entry, reasons, onWatched, onRate, showRate }: {
  item: Item;
  rank?: number;
  entry?: Entry;
  reasons?: string[];
  onWatched: () => void;
  onRate: (v: 1 | -1) => void;
  showRate?: boolean;
}) {
  const watched = !!entry?.watched;
  const tone = entry?.liked === 1 ? "ring-success-base/40" : entry?.liked === -1 ? "opacity-70" : "";
  return (
    <li
      className={`group relative grid grid-cols-[auto_1fr] gap-x-4 rounded-20 bg-bg-card py-4 pr-4 pl-5 shadow-complex transition hover:-translate-y-px sm:grid-cols-[auto_1fr_auto] ${tone}`}
    >
      <span aria-hidden className="absolute top-4 bottom-4 left-0 w-[3px] rounded-r-full" style={{ background: SOURCE_VAR[item.source] }} />
      <span className="rank w-8 pt-0.5 text-label-lg text-text-soft-400 group-hover:text-text-strong-950">
        {rank != null ? String(rank).padStart(2, "0") : watched ? <IconCheck className="mt-1 text-success-base" /> : "—"}
      </span>
      <div className="min-w-0 space-y-1.5">
        <MetaLine item={item} />
        <h3 className="text-label-md text-pretty text-text-strong-950">{item.title}</h3>
        {item.description && <p className="line-clamp-2 text-paragraph-sm text-text-sub-600">{item.description}</p>}
        <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
          <TopicChips topics={item.topics} />
          {reasons && reasons.length > 0 && (
            <span className="text-paragraph-xs text-primary-base">· {reasons.slice(0, 2).join(" · ")}</span>
          )}
        </div>
        {(watched || showRate) && <div className="pt-1"><RateControl entry={entry} onRate={onRate} /></div>}
      </div>
      <div className="col-span-2 mt-3 flex items-start gap-2 sm:col-span-1 sm:mt-0 sm:flex-col sm:items-end">
        <OpenLink href={item.url}>Open</OpenLink>
        {!watched && (
          <Button size="sm" variant="ghost" onPress={onWatched}>
            <IconCheck /> Watched
          </Button>
        )}
      </div>
    </li>
  );
}

export function Empty({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="signal-grid rounded-20 border border-dashed border-stroke-soft-200 px-6 py-14 text-center">
      <h3 className="text-label-lg text-text-strong-950">{title}</h3>
      <p className="mx-auto mt-1 max-w-md text-paragraph-sm text-text-sub-600">{children}</p>
    </div>
  );
}

export function SectionLabel({ children, aside }: { children: ReactNode; aside?: ReactNode }) {
  return (
    <div className="mb-3 mt-8 flex items-baseline justify-between">
      <h2 className="text-subheading-xs uppercase text-text-soft-400">{children}</h2>
      {aside && <span className="text-paragraph-xs text-text-soft-400">{aside}</span>}
    </div>
  );
}
