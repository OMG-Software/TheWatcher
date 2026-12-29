import type { MetricHistory, MetricSeries, SeriesMeasure, SeriesUnit } from '../models';

/** A series whose every reading is in `values`: no two of them share a point. */
export function metricSeries(measure: SeriesMeasure, unit: SeriesUnit, values: (number | null)[], item = ''): MetricSeries {
  const readings = values.filter((value) => value !== null);
  // The server sends a series only once it has a reading, so there is no summary to make up for one without.
  if (readings.length === 0) throw new Error(`The ${measure} series needs a reading`);
  const summary = {
    avg: readings.reduce((sum, value) => sum + value, 0) / readings.length,
    min: Math.min(...readings),
    max: Math.max(...readings),
    p95: Math.max(...readings),
    last: readings[readings.length - 1],
  };
  return { measure, item, unit, avg: values, min: values, max: values, summary };
}

/** A history of one point a minute from `since`, with 30 seconds between readings. */
export function metricHistory(series: MetricSeries[], overrides: Partial<MetricHistory> = {}): MetricHistory {
  const since = overrides.since ?? 1_000_000;
  const points = series[0]?.avg.length ?? 0;
  const times = Array.from({ length: points }, (_, index) => since + (index + 1) * 60_000);
  return {
    agent_id: 'agent-1',
    since,
    until: since + (points + 1) * 60_000,
    bucket_ms: 60_000,
    sample_ms: 1000,
    collection_interval: 30,
    samples: points,
    first_sample: times[0] ?? null,
    last_sample: times[points - 1] ?? null,
    times,
    series,
    ...overrides,
  };
}
