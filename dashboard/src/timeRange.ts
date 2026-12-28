/** The time frame of a host's graphs: the last so many hours, up to now, or two fixed times. */
export type TimeRange = { kind: 'last'; hours: number } | { kind: 'between'; since: number; until: number };

export const HOUR_MS = 3_600_000;
export const DAY_MS = 24 * HOUR_MS;

/** The longest window the server answers. */
export const MAX_RANGE_DAYS = 366;

export const RANGE_PRESETS: readonly { hours: number; label: string; name: string }[] = [
  { hours: 1, label: '1h', name: 'Last hour' },
  { hours: 6, label: '6h', name: 'Last 6 hours' },
  { hours: 24, label: '24h', name: 'Last 24 hours' },
  { hours: 7 * 24, label: '7d', name: 'Last 7 days' },
  { hours: 30 * 24, label: '30d', name: 'Last 30 days' },
  { hours: 90 * 24, label: '90d', name: 'Last 90 days' },
];

export const DEFAULT_RANGE: TimeRange = { kind: 'last', hours: 24 };

export function rangeWindow(range: TimeRange, now: number): { since: number; until: number } {
  if (range.kind === 'between') return { since: range.since, until: range.until };
  return { since: now - range.hours * HOUR_MS, until: now };
}

/** Tells two ranges apart. */
export function rangeKey(range: TimeRange): string {
  return range.kind === 'last' ? `last-${range.hours}` : `${range.since}-${range.until}`;
}

/**
 * How often graphs that run up to now are read again: about as often as a new point appears, but no more than
 * every 15 seconds and at least every 5 minutes. A range between two fixed times is read once.
 */
export function rangePollMs(range: TimeRange): number | undefined {
  if (range.kind === 'between') return undefined;
  return Math.min(Math.max((range.hours * HOUR_MS) / 300, 15_000), 300_000);
}

/** A time as a `datetime-local` input holds it: local time, to the minute. */
export function toLocalInput(timestamp: number): string {
  const date = new Date(timestamp);
  const two = (value: number) => String(value).padStart(2, '0');
  return `${date.getFullYear()}-${two(date.getMonth() + 1)}-${two(date.getDate())}T${two(date.getHours())}:${two(date.getMinutes())}`;
}

/** The range two `datetime-local` values give, or why they give none. */
export function parseCustomRange(from: string, to: string): { range: TimeRange } | { error: string } {
  const since = new Date(from).getTime();
  const until = new Date(to).getTime();
  if (Number.isNaN(since) || Number.isNaN(until)) return { error: 'Enter both a start and an end.' };
  if (since < 0) return { error: 'The start is too long ago.' };
  if (since >= until) return { error: 'The start must be before the end.' };
  if (until - since > MAX_RANGE_DAYS * DAY_MS) return { error: `The range can be at most ${MAX_RANGE_DAYS} days.` };
  return { range: { kind: 'between', since, until } };
}

const MINUTE_MS = 60_000;
const TICK_STEPS = [1, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440, 2880, 7200, 10080, 20160, 43200, 86400].map((minutes) => minutes * MINUTE_MS);

/** Round local times across a window, at most `most` of them, and the step between them. */
export function timeTicks(since: number, until: number, most: number): { step: number; ticks: number[] } {
  const step = TICK_STEPS.find((candidate) => (until - since) / candidate <= most) ?? TICK_STEPS[TICK_STEPS.length - 1];
  // Counted in local time, so ticks a day apart fall on midnight here.
  const offset = new Date(since).getTimezoneOffset() * MINUTE_MS;
  const ticks: number[] = [];
  for (let tick = Math.ceil((since - offset) / step) * step + offset; tick <= until; tick += step) ticks.push(tick);
  return { step, ticks };
}

/** The label of a tick: the time of day, or the date where a day starts. */
export function tickLabel(tick: number, step: number): string {
  const date = new Date(tick);
  if (step >= DAY_MS || (date.getHours() === 0 && date.getMinutes() === 0)) return date.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  return date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
}
