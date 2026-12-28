import React from 'react';
import { chartScale, formatValue, gapMs, lineRuns, reportingSpans, type HostChart } from '../hostCharts';
import { colorLabel } from '../uiLogic';
import type { MetricHistory } from '../models';
import { formatDuration } from '../status';
import { tickLabel, timeTicks } from '../timeRange';

const PLOT = { top: 10, left: 62, height: 170, axis: 22 };
const PLAIN_GUTTER = 14;
/** The width of a character of a limit's name, which is written to the right of the graph. */
const LABEL_CHAR = 6.2;
const LABEL_GAP = 12;
/** The width before the page is measured (and in tests, which have no layout). */
const DEFAULT_WIDTH = 640;

/** The width of an element, followed as the page is resized. */
function useWidth(): [React.RefObject<HTMLDivElement | null>, number] {
  const ref = React.useRef<HTMLDivElement>(null);
  const [width, setWidth] = React.useState(DEFAULT_WIDTH);
  React.useLayoutEffect(() => {
    const element = ref.current;
    if (!element || typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(([entry]) => {
      if (entry.contentRect.width > 0) setWidth(entry.contentRect.width);
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  return [ref, width];
}

const timeText = (timestamp: number) => new Date(timestamp).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });

/** Pushes limit names apart where their lines are closer than a line of text. */
function spreadLabels(positions: number[]): number[] {
  const order = positions.map((_, index) => index).sort((a, b) => positions[a] - positions[b]);
  const placed = [...positions];
  let previous = Number.NEGATIVE_INFINITY;
  for (const index of order) {
    placed[index] = Math.max(positions[index], previous + LABEL_GAP);
    previous = placed[index];
  }
  return placed;
}

function TimeAxis({ history, right, x, y }: { history: MetricHistory; right: number; x: (time: number) => number; y: number }) {
  const { step, ticks } = timeTicks(history.since, history.until, Math.max(2, Math.floor((right - PLOT.left) / 80)));
  return ticks.map((tick) => (
    <text className="chart-tick" key={tick} textAnchor="middle" x={x(tick)} y={y}>{tickLabel(tick, step)}</text>
  ));
}

/** One card of the host page: title and status, the summary table, and the graph or its numbers. */
export function ChartCard({ chart, history }: { chart: HostChart; history: MetricHistory }) {
  const [table, setTable] = React.useState(false);
  return (
    <section aria-label={chart.title} className="chart-card">
      <header className="chart-header">
        <h2>
          {chart.color ? <span aria-hidden="true" className={`dot small-dot ${chart.color}`} /> : null}
          {chart.title}
          {chart.color ? <span className="sr-only">: {colorLabel(chart.color)}</span> : null}
        </h2>
        {chart.note ? <span className="chart-note">{chart.note}</span> : null}
        <button aria-pressed={table} className="text-button chart-switch" onClick={() => setTable((shown) => !shown)} type="button">{table ? 'Graph' : 'Table'}</button>
      </header>
      {table ? <ReadingsTable chart={chart} history={history} /> : <Plot chart={chart} history={history} />}
      <div className="chart-summary-scroll"><SummaryTable chart={chart} /></div>
    </section>
  );
}

/** What is normal for this host over the time frame. Its colour keys make it the legend too. */
function SummaryTable({ chart }: { chart: HostChart }) {
  return (
    <table className="chart-summary">
      <thead>
        <tr>
          <th><span className="sr-only">Series</span></th>
          <th>Average</th>
          <th title="95 of 100 readings were at or below this">95% below</th>
          <th>Lowest</th>
          <th>Highest</th>
          <th>Latest</th>
        </tr>
      </thead>
      <tbody>
        {chart.lines.map(({ label, series }, index) => (
          <tr key={series.measure}>
            <th scope="row">
              {chart.lines.length > 1 ? <span aria-hidden="true" className={`chart-key series-${index + 1}`} /> : null}
              {label}
            </th>
            {[series.summary.avg, series.summary.p95, series.summary.min, series.summary.max, series.summary.last].map((value, column) => (
              <td key={column}>{formatValue(value, series.unit)}</td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function ReadingsTable({ chart, history }: { chart: HostChart; history: MetricHistory }) {
  return (
    <div className="chart-readings">
      <table>
        <thead>
          <tr>
            <th>Time</th>
            {chart.lines.map(({ label, series }) => (
              <th key={series.measure}>{label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {history.times.map((time, index) => (
            <tr key={time}>
              <th scope="row">{timeText(time)}</th>
              {chart.lines.map(({ series }) => (
                <td key={series.measure}>{pointText(series, index)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** "12%", or "12% (8% to 31%)" where a point stands for several different readings. */
function pointText(series: HostChart['lines'][number]['series'], index: number): string {
  const [avg, min, max] = [series.avg[index], series.min[index], series.max[index]];
  if (avg === null || min === null || max === null) return 'no reading';
  const value = formatValue(avg, series.unit);
  const [low, high] = [formatValue(min, series.unit), formatValue(max, series.unit)];
  return low === high ? value : `${value} (${low} to ${high})`;
}

function Plot({ chart, history }: { chart: HostChart; history: MetricHistory }) {
  const [ref, width] = useWidth();
  const [active, setActive] = React.useState<number | null>(null);
  const { times } = history;
  const { ticks, top, limitsShown } = chartScale(chart);
  const limitNames = limitsShown.map((limit) => `${limit.label} ${formatValue(limit.value, chart.unit)}`);
  const gutter = Math.max(PLAIN_GUTTER, ...limitNames.map((name) => name.length * LABEL_CHAR + 8));
  const right = Math.max(PLOT.left + 60, width - gutter);
  const bottom = PLOT.top + PLOT.height;
  const x = (time: number) => PLOT.left + ((time - history.since) / (history.until - history.since)) * (right - PLOT.left);
  const y = (value: number) => bottom - (Math.min(value, top) / top) * PLOT.height;
  const gap = gapMs(history);
  const limitLabels = spreadLabels(limitsShown.map((limit) => y(limit.value)));
  // A refresh can bring fewer points than the one being read.
  const shown = active === null || active >= times.length ? null : active;

  const last = times.length - 1;
  const at = shown ?? last;
  const reading = chart.lines.map(({ label, series }) => (chart.lines.length > 1 ? `${label} ${pointText(series, at)}` : pointText(series, at))).join(', ');

  const nearest = (clientX: number) => {
    const box = ref.current?.getBoundingClientRect();
    if (!box) return;
    const at = clientX - box.left;
    let best = 0;
    times.forEach((time, index) => {
      if (Math.abs(x(time) - at) < Math.abs(x(times[best]) - at)) best = index;
    });
    setActive(best);
  };
  const onKeyDown = (event: React.KeyboardEvent) => {
    // The first arrow key shows the latest reading, the one the slider stands at until then.
    const target = { ArrowLeft: Math.max(0, (shown ?? times.length) - 1), ArrowRight: Math.min(last, (shown ?? last) + 1), Home: 0, End: last }[event.key];
    if (target !== undefined) {
      event.preventDefault();
      setActive(target);
    } else if (event.key === 'Escape') setActive(null);
  };

  return (
    <div
      aria-label={`${chart.title} graph`}
      aria-valuemax={last}
      aria-valuemin={0}
      aria-valuenow={at}
      aria-valuetext={`${reading}, ${timeText(times[at])}`}
      className="chart-plot"
      onBlur={() => setActive(null)}
      onKeyDown={onKeyDown}
      onPointerDown={(event) => nearest(event.clientX)}
      onPointerLeave={() => setActive(null)}
      onPointerMove={(event) => nearest(event.clientX)}
      ref={ref}
      // Moving along the time axis one reading at a time, with a slider's keys.
      role="slider"
      tabIndex={0}
    >
      <svg aria-hidden="true" height={bottom + PLOT.axis} width={width}>
        {ticks.map((tick) => (
          <g key={tick}>
            <line className={tick === 0 ? 'chart-base' : 'chart-grid'} x1={PLOT.left} x2={right} y1={y(tick)} y2={y(tick)} />
            <text className="chart-tick" dominantBaseline="middle" textAnchor="end" x={PLOT.left - 8} y={y(tick)}>{formatValue(tick, chart.unit)}</text>
          </g>
        ))}
        <TimeAxis history={history} right={right} x={x} y={bottom + 16} />
        {/* The first line, the one the title and the limits are about, is drawn last: on top. */}
        {[...chart.lines.entries()].reverse().map(([index, { plain, series }]) => {
          const point = (at: number, value: number | null) => `${x(times[at]).toFixed(1)},${y(value ?? 0).toFixed(1)}`;
          return (
            <g className={`series-${index + 1}`} key={series.measure}>
              {lineRuns(times, series.avg, gap).map(([first, last]) => {
                const indexes = Array.from({ length: last - first + 1 }, (_, offset) => first + offset);
                if (first === last) {
                  const [low, high] = [series.min[first] ?? 0, series.max[first] ?? 0];
                  return (
                    <React.Fragment key={first}>
                      {plain || low === high ? null : <line className="chart-range" x1={x(times[first])} x2={x(times[first])} y1={y(low)} y2={y(high)} />}
                      <circle className="chart-point" cx={x(times[first])} cy={y(series.avg[first] ?? 0)} r={2.5} />
                    </React.Fragment>
                  );
                }
                return (
                  <React.Fragment key={first}>
                    {plain ? null : <polygon className="chart-band" points={[...indexes.map((at) => point(at, series.max[at])), ...[...indexes].reverse().map((at) => point(at, series.min[at]))].join(' ')} />}
                    <polyline className="chart-line" points={indexes.map((at) => point(at, series.avg[at])).join(' ')} />
                  </React.Fragment>
                );
              })}
            </g>
          );
        })}
        {limitsShown.map((limit, index) => (
          <g key={limit.label}>
            <line className="chart-limit" x1={PLOT.left} x2={right} y1={y(limit.value)} y2={y(limit.value)} />
            <text className="chart-tick" dominantBaseline="middle" x={right + 6} y={limitLabels[index]}>{limitNames[index]}</text>
          </g>
        ))}
        {shown === null ? null : (
          <g>
            <line className="chart-crosshair" x1={x(times[shown])} x2={x(times[shown])} y1={PLOT.top} y2={bottom} />
            {chart.lines.map(({ series }, index) => {
              const value = series.avg[shown];
              return value === null ? null : <circle className={`chart-point chart-marker series-${index + 1}`} cx={x(times[shown])} cy={y(value)} key={series.measure} r={4} />;
            })}
          </g>
        )}
      </svg>
      {/* The slider's value says the same to a screen reader. */}
      <div aria-hidden="true">
        {shown === null ? null : (
          <div className="chart-tooltip" style={x(times[shown]) > width / 2 ? { right: width - x(times[shown]) + 12 } : { left: x(times[shown]) + 12 }}>
            {chart.lines.map(({ label, series }, index) => (
              <div key={series.measure}>
                {chart.lines.length > 1 ? <span aria-hidden="true" className={`chart-key series-${index + 1}`} /> : null}
                <strong>{pointText(series, shown)}</strong> {chart.lines.length > 1 ? label : null}
              </div>
            ))}
            <div className="chart-tooltip-time">{timeText(times[shown])}</div>
          </div>
        )}
      </div>
    </div>
  );
}

/** When the host reported over the time frame: the history of its heartbeat light, as far as readings show it. */
export function ReportingCard({ history }: { history: MetricHistory }) {
  const [ref, width] = useWidth();
  const { reporting, missing } = reportingSpans(history);
  const right = width - PLAIN_GUTTER;
  const x = (time: number) => PLOT.left + ((time - history.since) / (history.until - history.since)) * (right - PLOT.left);
  const missingSeconds = missing.reduce((sum, span) => sum + (span.until - span.since), 0) / 1000;
  return (
    <section aria-label="Reporting" className="chart-card chart-card-wide">
      <header className="chart-header">
        <h2>Reporting</h2>
        <span className="chart-note">
          {missing.length === 0
            ? 'Readings arrived all the time'
            : `No readings for ${missingSeconds < 60 ? 'under a minute' : formatDuration(missingSeconds)} in ${missing.length} ${missing.length === 1 ? 'gap' : 'gaps'}`}
        </span>
      </header>
      <div ref={ref}>
        <svg aria-hidden="true" height={14 + PLOT.axis} width={width}>
          <rect className="chart-track" height={10} rx={2} width={Math.max(0, right - PLOT.left)} x={PLOT.left} y={2} />
          {reporting.map((span) => (
            <rect className="chart-reporting" height={10} key={span.since} rx={2} width={Math.max(2, x(span.until) - x(span.since))} x={x(span.since)} y={2}>
              <title>{`Reporting ${timeText(span.since)} to ${timeText(span.until)}`}</title>
            </rect>
          ))}
          <TimeAxis history={history} right={right} x={x} y={28} />
        </svg>
      </div>
      {missing.length > 0 ? (
        <ul className="sr-only">
          {missing.map((span) => (
            <li key={span.since}>No readings from {timeText(span.since)} to {timeText(span.until)}</li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}
