import { describe, expect, it } from 'vitest';
import { logLocation, logSourceOf, logSourceOption, withLogLocation, withLogSource } from './logSources';
import type { LogMonitorConfig } from './models';

const fileWatch: LogMonitorConfig = {
  path: '/var/log/syslog',
  pattern: 'error',
  indicator_name: 'syslog',
  severity: 'red',
  enabled: true,
};

describe('GIVEN a log watch saved before sources existed', () => {
  it('WHEN its source is read THEN it is a file watch named by its path', () => {
    expect(logSourceOf(fileWatch)).toBe('file');
    expect(logSourceOption(fileWatch).locationLabel).toBe('Log file path');
    expect(logLocation(fileWatch)).toBe('/var/log/syslog');
  });
});

describe('GIVEN a journal or Event Log watch', () => {
  it('WHEN its location is set THEN it goes in target and the path stays empty', () => {
    const journal = withLogLocation({ ...fileWatch, path: '', source: 'journal', target: '' }, 'nginx.service');

    expect(journal).toMatchObject({ source: 'journal', path: '', target: 'nginx.service' });
    expect(logLocation(journal)).toBe('nginx.service');
    expect(logSourceOption(journal).locationLabel).toBe('Journal unit');
  });

  it('WHEN a file watch is switched to the Event Log THEN what was typed moves from path to target', () => {
    const eventLog = withLogSource({ ...fileWatch, path: 'System' }, 'eventlog');

    expect(eventLog).toMatchObject({ source: 'eventlog', path: '', target: 'System' });
  });

  it('WHEN it is switched back to a file THEN the name moves to path and target is emptied', () => {
    const file = withLogSource({ ...fileWatch, path: '', source: 'journal', target: '/var/log/app.log' }, 'file');

    expect(file).toMatchObject({ source: 'file', path: '/var/log/app.log', target: '' });
  });
});
