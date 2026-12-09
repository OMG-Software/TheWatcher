import type React from 'react';
import { InfoTip } from './InfoTip';
import type { AnomalyConfig, NetworkThresholds, PercentThresholds } from '../models';

/** A numeric column of a metric table: its heading, help, and the range its inputs accept. */
export interface NumberColumn<K extends string> {
  key: K;
  label: string;
  help: string;
  min: number;
  step?: number;
}

export const PERCENT_COLUMNS: readonly NumberColumn<keyof PercentThresholds>[] = [
  { key: 'warning_percent', label: 'Warn %', help: 'Usage percent that raises warning status.', min: 1 },
  { key: 'degraded_percent', label: 'Degrade %', help: 'Usage percent that raises degraded status.', min: 1 },
  { key: 'critical_percent', label: 'Critical %', help: 'Usage percent that raises critical status.', min: 1 },
];

export const MBPS_COLUMNS: readonly NumberColumn<keyof NetworkThresholds>[] = [
  { key: 'warning_mbps', label: 'Warn Mb/s', help: 'Throughput in megabits per second that raises warning status.', min: 1 },
  { key: 'degraded_mbps', label: 'Degrade Mb/s', help: 'Throughput in megabits per second that raises degraded status.', min: 1 },
  { key: 'critical_mbps', label: 'Critical Mb/s', help: 'Throughput in megabits per second that raises critical status.', min: 1 },
];

const ANOMALY_COLUMNS: readonly NumberColumn<keyof AnomalyConfig>[] = [
  { key: 'multiplier', label: 'Anomaly multiplier', help: 'Multiplier above the learned baseline required before anomaly status is raised. Zero turns anomaly detection off.', min: 0, step: 0.1 },
  { key: 'baseline_window_hours', label: 'Baseline hours', help: 'Hours of recent samples used to calculate the normal baseline for anomaly detection.', min: 1 },
];

/** A column heading, with help beside it if there is any. */
export function ColumnHeading({ help, label }: { help?: string; label: string }) {
  return (
    <span className="config-table-heading">
      <span>{label}</span>
      {help ? <InfoTip label={label} text={help} /> : null}
    </span>
  );
}

/**
 * Threshold and anomaly settings, one row per monitored item, under a single set of column
 * headings. Every metric table has the same columns, so the CPU, disk and network numbers line up
 * down the whole dialog.
 */
export function MetricTable({
  children,
  columns,
  nameHeading,
  nameHelp,
}: {
  children: React.ReactNode;
  columns: readonly NumberColumn<string>[];
  nameHeading: string;
  nameHelp?: string;
}) {
  return (
    <div className="config-table metric-columns">
      <div className="config-table-head">
        <ColumnHeading help={nameHelp} label={nameHeading} />
        {[...columns, ...ANOMALY_COLUMNS].map((column) => (
          <ColumnHeading help={column.help} key={column.key} label={column.label} />
        ))}
      </div>
      {children}
    </div>
  );
}

/** One input of a table row. It has no visible label of its own, so it is named after its row and column. */
function NumberCell({ column, onChange, rowLabel, value }: { column: NumberColumn<string>; onChange: (value: number) => void; rowLabel: string; value: number }) {
  return (
    <input
      aria-label={`${rowLabel} ${column.label}`}
      min={column.min}
      step={column.step ?? 1}
      type="number"
      value={value}
      onChange={(event) => onChange(Number(event.target.value))}
    />
  );
}

export function MetricRow<K extends string>({
  anomaly,
  columns,
  label,
  name,
  off = false,
  onAnomaly,
  onThreshold,
  thresholds,
}: {
  anomaly: AnomalyConfig;
  columns: readonly NumberColumn<K>[];
  /** Names the row's inputs for screen readers, such as "CPU" or "/var". */
  label: string;
  /** The first cell: plain text, or a checkbox with the item's name. */
  name: React.ReactNode;
  /** Monitoring is switched off for this item: its name is dimmed, its numbers stay editable. */
  off?: boolean;
  onAnomaly: (field: keyof AnomalyConfig, value: number) => void;
  onThreshold: (field: K, value: number) => void;
  thresholds: Record<K, number>;
}) {
  return (
    <div className={off ? 'config-table-row is-off' : 'config-table-row'}>
      <div className="config-table-name">{name}</div>
      {columns.map((column) => (
        <NumberCell column={column} key={column.key} rowLabel={label} value={thresholds[column.key]} onChange={(value) => onThreshold(column.key, value)} />
      ))}
      {ANOMALY_COLUMNS.map((column) => (
        <NumberCell column={column} key={column.key} rowLabel={label} value={anomaly[column.key]} onChange={(value) => onAnomaly(column.key, value)} />
      ))}
    </div>
  );
}
