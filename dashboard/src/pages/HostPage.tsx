import React from 'react';
import { ArrowLeft, History, SlidersHorizontal } from 'lucide-react';
import { fetchMetricSeries } from '../api';
import { ChartCard, ReportingCard } from '../components/HistoryChart';
import { LoadFailed } from '../components/LoadFailed';
import { StatusDot } from '../components/StatusDot';
import { StatusHistoryModal } from '../components/StatusHistoryModal';
import { TimeRangePicker } from '../components/TimeRangePicker';
import { buildHostCharts, gapMs } from '../hostCharts';
import { usePolling } from '../hooks/usePolling';
import type { DashboardAgent, MetricHistory } from '../models';
import { formatDuration, hostStatusLabel } from '../status';
import { rangeKey, rangePollMs, rangeWindow, type TimeRange } from '../timeRange';

/** One host: a graph of everything monitored on it, over a time frame the user picks. */
export function HostPage({
  agent,
  canConfigure,
  hostId,
  onBack,
  onConfigure,
  range,
  setRange,
}: {
  /** Null when no approved host has this id (deleted, or an old bookmark). */
  agent: DashboardAgent | null;
  canConfigure: (agent: DashboardAgent) => boolean;
  hostId: string;
  onBack: () => void;
  onConfigure: (agentId: string) => void;
  range: TimeRange;
  setRange: (range: TimeRange) => void;
}) {
  const [historyOpen, setHistoryOpen] = React.useState(false);
  const back = (
    <button className="text-button" onClick={onBack} type="button">
      <ArrowLeft aria-hidden="true" size={14} /> All hosts
    </button>
  );
  if (agent === null) {
    return (
      <main className="table-wrap management-wrap">
        {back}
        <div className="banner" role="status">Host {hostId} was not found: it may have been deleted or you may not have access to it.</div>
      </main>
    );
  }
  return (
    <main className="table-wrap management-wrap">
      {back}
      <div className="management-header host-header">
        <div>
          <h1>{agent.name}</h1>
          <div className="management-counts">
            <StatusDot color={agent.status} label={hostStatusLabel(agent)} />
            <span>{agent.ipAddress || 'IP unknown'}</span>
            <span>Up {agent.uptime}</span>
            {agent.description ? <span>{agent.description}</span> : null}
          </div>
        </div>
        <div className="host-actions">
          <button className="text-button" onClick={() => setHistoryOpen(true)} type="button">
            <History aria-hidden="true" size={14} /> Status history
          </button>
          {canConfigure(agent) ? (
            <button className="text-button" onClick={() => onConfigure(agent.id)} type="button">
              <SlidersHorizontal aria-hidden="true" size={14} /> Configure
            </button>
          ) : null}
        </div>
      </div>
      <TimeRangePicker onChange={setRange} range={range} />
      <Graphs agent={agent} range={range} />
      {historyOpen ? <StatusHistoryModal agentId={agent.id} agentName={agent.name} onClose={() => setHistoryOpen(false)} /> : null}
    </main>
  );
}

function Graphs({ agent, range }: { agent: DashboardAgent; range: TimeRange }) {
  const wanted = rangeKey(range);
  const intervalMs = rangePollMs(range);
  const { data, error, loading, refresh, reload } = usePolling(
    React.useCallback(
      async (signal: AbortSignal) => {
        const { since, until } = rangeWindow(range, Date.now());
        return { key: rangeKey(range), history: await fetchMetricSeries(agent.id, since, until, signal) };
      },
      [agent.id, range],
    ),
    { intervalMs },
  );
  // A new time frame is read at once. Where it also changes how often to poll, the poll has already started over.
  const loaded = React.useRef({ wanted, intervalMs });
  React.useEffect(() => {
    const before = loaded.current;
    loaded.current = { wanted, intervalMs };
    if (before.wanted !== wanted && before.intervalMs === intervalMs) void reload();
  }, [wanted, intervalMs, reload]);

  if (data === null) {
    if (error) return <LoadFailed message={error} onRetry={() => void refresh()} what="graphs" />;
    return loading ? <div className="banner" role="status">Loading graphs...</div> : null;
  }
  // The old graphs stay, dimmed, until those of the new time frame arrive.
  const outdated = data.key !== wanted;
  const { history } = data;
  return (
    <>
      {error ? <LoadFailed message={error} onRetry={() => void refresh()} stale what="graphs" /> : null}
      <div aria-busy={outdated} className={outdated ? 'host-graphs is-outdated' : 'host-graphs'}>
        <RangeNotes history={history} />
        {history.samples === 0 ? null : (
          <div className="chart-grid-layout">
            {buildHostCharts(agent, history).map((chart) => (
              <ChartCard chart={chart} history={history} key={chart.id} />
            ))}
            <ReportingCard history={history} />
          </div>
        )}
      </div>
    </>
  );
}

/** Says where the graphs show less than the time frame asked for. */
function RangeNotes({ history }: { history: MetricHistory }) {
  if (history.first_sample === null) return <div className="banner" role="status">No readings in this time frame.</div>;
  const intervalMs = history.collection_interval * 1000;
  const notes: string[] = [];
  if (history.first_sample - history.since > gapMs(history)) {
    notes.push(`The first reading is from ${new Date(history.first_sample).toLocaleString()}. Older readings may have passed the metrics retention period.`);
  }
  if (history.sample_ms > intervalMs) {
    const seconds = Math.ceil(history.sample_ms / 1000);
    notes.push(`This time frame is long, so at most one reading every ${seconds < 120 ? `${seconds} seconds` : formatDuration(seconds)} is used, and a short peak may not show. Pick a shorter one to see every reading.`);
  }
  return notes.map((note) => <p className="form-note" key={note}>{note}</p>);
}
