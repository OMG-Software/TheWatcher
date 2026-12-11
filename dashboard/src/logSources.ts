import type { LogMonitorConfig, LogSource } from './models';

export interface LogSourceOption {
  value: LogSource;
  /** Shown in the Source picker. */
  label: string;
  /** Accessible name of the input that names what the watch reads. */
  locationLabel: string;
  placeholder: string;
}

export const LOG_SOURCES: readonly LogSourceOption[] = [
  { value: 'file', label: 'File', locationLabel: 'Log file path', placeholder: '/var/log/syslog' },
  { value: 'journal', label: 'Journal (Linux)', locationLabel: 'Journal unit', placeholder: 'nginx.service' },
  { value: 'eventlog', label: 'Event Log (Windows)', locationLabel: 'Event Log channel', placeholder: 'System' },
];

/** A watch saved before sources existed has none, and reads a file. */
export function logSourceOf(log: LogMonitorConfig): LogSource {
  return log.source ?? 'file';
}

export function logSourceOption(log: LogMonitorConfig): LogSourceOption {
  const source = logSourceOf(log);
  return LOG_SOURCES.find((option) => option.value === source) ?? LOG_SOURCES[0];
}

/** What the watch reads: the file's path, or the unit or channel name. */
export function logLocation(log: LogMonitorConfig): string {
  return logSourceOf(log) === 'file' ? log.path : (log.target ?? '');
}

/**
 * Sets what the watch reads. A file goes in `path` and a unit or channel in `target`, with the
 * other left empty: the server refuses a journal or Event Log watch with a path, because agents
 * that predate sources would tail that path as a file.
 */
export function withLogLocation(log: LogMonitorConfig, location: string): LogMonitorConfig {
  return logSourceOf(log) === 'file'
    ? { ...log, source: 'file', path: location, target: '' }
    : { ...log, path: '', target: location };
}

/** Changes the source, keeping what was typed so the name can be entered before the source is picked. */
export function withLogSource(log: LogMonitorConfig, source: LogSource): LogMonitorConfig {
  return withLogLocation({ ...log, source }, logLocation(log));
}
