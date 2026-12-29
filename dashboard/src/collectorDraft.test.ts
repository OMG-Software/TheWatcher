import { describe, expect, it } from 'vitest';
import { buildCollectorDraft, collectorDraftForSave } from './collectorDraft';
import type { DashboardAgent } from './models';

// Only the fields buildCollectorDraft reads; the rest of DashboardAgent is irrelevant here.
function agentWith(overrides: Record<string, unknown>): DashboardAgent {
  return {
    collectionInterval: 30,
    heartbeatInterval: 5,
    processLimit: 10,
    runbookMarkdown: '## CPU',
    collectorConfig: undefined,
    ...overrides,
  } as unknown as DashboardAgent;
}

describe('GIVEN an agent opened in the configure modal', () => {
  it('WHEN the draft is built THEN agent-level settings are copied and defaults fill the collector config', () => {
    const draft = buildCollectorDraft(agentWith({}));

    expect(draft.collection_interval).toBe(30);
    expect(draft.heartbeat_interval).toBe(5);
    expect(draft.process_limit).toBe(10);
    expect(draft).not.toHaveProperty('group_ids');
    expect(draft.runbook_markdown).toBe('## CPU');
    expect(draft.collector_config.cpu.warning_percent).toBe(80);
    expect(draft.collector_config.disks).toEqual([]);
    expect(draft.collector_config.logins).toEqual({ enabled: true, warning_users: 0, degraded_users: 0, critical_users: 1, readings: 1 });
  });

  it('WHEN the agent reports disks and interfaces that are not configured THEN they are offered enabled, except loopback', () => {
    const draft = buildCollectorDraft(
      agentWith({
        metrics: {
          disks: [{ mount_point: '/data', device: '/dev/sdb1' }],
          networks: [{ interface_name: 'eth0', is_up: true }, { interface_name: 'lo', is_up: true }],
        },
      }),
    );

    expect(draft.collector_config.disks.map((d) => [d.mount_point, d.enabled])).toEqual([['/data', true]]);
    expect(draft.collector_config.networks.map((n) => [n.interface_name, n.enabled])).toEqual([['eth0', true]]);
  });

  it('WHEN no interfaces are configured THEN down, loopback and pseudo interfaces are offered disabled, as the server leaves them unchecked', () => {
    const draft = buildCollectorDraft(
      agentWith({
        metrics: {
          disks: [],
          networks: [
            { interface_name: 'eth0', is_up: true },
            { interface_name: 'docker0', is_up: false },
            { interface_name: 'lo0', is_up: true, is_loopback: true },
            { interface_name: 'Teredo Tunneling Pseudo-Interface', is_up: true },
          ],
        },
      }),
    );

    expect(draft.collector_config.networks.map((n) => [n.interface_name, n.enabled])).toEqual([
      ['eth0', true],
      ['docker0', false],
      ['lo0', false],
      ['Teredo Tunneling Pseudo-Interface', false],
    ]);
  });

  it('WHEN some disks and interfaces are already configured THEN newly reported ones are offered disabled, as the server does not check them', () => {
    const draft = buildCollectorDraft(
      agentWith({
        collectorConfig: {
          disks: [{ mount_point: '/', device: 'sda1', enabled: true, thresholds: { warning_percent: 80, degraded_percent: 90, critical_percent: 95 } }],
          networks: [{ interface_name: 'eth0', enabled: true, thresholds: { warning_mbps: 100, degraded_mbps: 200, critical_mbps: 300 } }],
        },
        metrics: {
          disks: [{ mount_point: '/', device: 'sda1' }, { mount_point: '/data', device: 'sdb1' }],
          networks: [{ interface_name: 'eth0', is_up: true }, { interface_name: 'eth1', is_up: true }],
        },
      }),
    );

    expect(draft.collector_config.disks.map((d) => [d.mount_point, d.enabled])).toEqual([
      ['/', true],
      ['/data', false],
    ]);
    expect(draft.collector_config.networks.map((n) => [n.interface_name, n.enabled])).toEqual([
      ['eth0', true],
      ['eth1', false],
    ]);
  });

  it('WHEN editing the draft THEN the agent snapshot is not mutated', () => {
    const agent = agentWith({ metrics: { disks: [{ mount_point: '/', device: 'sda' }], networks: [] } });
    const draft = buildCollectorDraft(agent);
    draft.collector_config.cpu.warning_percent = 1;

    expect(buildCollectorDraft(agent).collector_config.cpu.warning_percent).toBe(80);
  });

  it('WHEN no disks or interfaces are saved and an unrelated change is saved THEN both lists go back empty, so the server keeps choosing', () => {
    const agent = agentWith({
      metrics: {
        disks: [{ mount_point: '/', device: 'sda1' }],
        networks: [{ interface_name: 'eth0', is_up: true }, { interface_name: 'wlan0', is_up: false }],
      },
    });
    const draft = buildCollectorDraft(agent);
    draft.collector_config.cpu_readings = 3;

    const sent = collectorDraftForSave(agent, draft);

    expect(sent.collector_config.cpu_readings).toBe(3);
    expect(sent.collector_config.disks).toEqual([]);
    expect(sent.collector_config.networks).toEqual([]);
  });

  it('WHEN no interfaces are saved and one interface row is edited THEN every interface row is sent', () => {
    const agent = agentWith({
      metrics: { disks: [], networks: [{ interface_name: 'eth0', is_up: true }, { interface_name: 'wlan0', is_up: false }] },
    });
    const draft = buildCollectorDraft(agent);
    draft.collector_config.networks = draft.collector_config.networks.map((n) => (n.interface_name === 'wlan0' ? { ...n, enabled: true } : n));

    const sent = collectorDraftForSave(agent, draft);

    expect(sent.collector_config.networks.map((n) => [n.interface_name, n.enabled])).toEqual([
      ['eth0', true],
      ['wlan0', true],
    ]);
  });

  it('WHEN some interfaces are saved THEN the rows are sent as they are, even unedited', () => {
    const agent = agentWith({
      collectorConfig: {
        networks: [{ interface_name: 'eth0', enabled: true, thresholds: { warning_mbps: 100, degraded_mbps: 200, critical_mbps: 300 } }],
      },
      metrics: { disks: [], networks: [{ interface_name: 'eth0', is_up: true }, { interface_name: 'eth1', is_up: true }] },
    });

    const sent = collectorDraftForSave(agent, buildCollectorDraft(agent));

    expect(sent.collector_config.networks.map((n) => [n.interface_name, n.enabled])).toEqual([
      ['eth0', true],
      ['eth1', false],
    ]);
  });
});
