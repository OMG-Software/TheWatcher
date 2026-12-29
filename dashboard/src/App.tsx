import React from 'react';
import { canManageAgent } from './agentActions';
import { fetchTenants, setActingTenant } from './api';
import { ActionErrorBanner } from './components/ActionError';
import { AgentConfigModal } from './components/AgentConfigModal';
import { AgentIdentity } from './components/AgentIdentity';
import { AppFooter } from './components/AppFooter';
import { LoadFailed } from './components/LoadFailed';
import { NavTab } from './components/NavTab';
import { SummaryCard } from './components/SummaryCard';
import { createdTenant, TenantCreatedDialog, type CreatedTenant } from './components/TenantCreatedDialog';
import { CONTROL_PANEL, SignOutError, TenantListError, TenantPicker, TopBar, type Chrome } from './components/TopBar';
import { useActiveHost } from './hooks/useActiveHost';
import { useActiveView } from './hooks/useActiveView';
import { useDashboardData } from './hooks/useDashboardData';
import { usePolling } from './hooks/usePolling';
import { ActionFailureContext, useRunAction } from './hooks/useRunAction';
import { useSession } from './hooks/useSession';
import { AgentsPage } from './pages/AgentsPage';
import { AlertsPage } from './pages/AlertsPage';
import { ControlPanelPage } from './pages/ControlPanelPage';
import { GroupsPage } from './pages/GroupsPage';
import { HostPage } from './pages/HostPage';
import { LoginPage } from './pages/LoginPage';
import { MaintenancePage } from './pages/MaintenancePage';
import { MonitoringPage } from './pages/MonitoringPage';
import { RunbooksPage } from './pages/RunbooksPage';
import { SettingsPage } from './pages/SettingsPage';
import { SilencesPage } from './pages/SilencesPage';
import { UsersPage } from './pages/UsersPage';
import { ViewsPage } from './pages/ViewsPage';
import type { SessionInfo } from './models';
import {
  canChangeLogMonitors,
  canDeleteAgents,
  canEditWebhooks,
  canManageEnrollmentToken,
  canManageUsers,
  canOperate,
  canSwitchTenant,
  canUseControlPanel,
  canViewSettings,
  canWriteGenericRunbooks,
  sessionInTenant,
} from './permissions';
import { summaryCounts, toDisplayAlerts } from './status';
import { DEFAULT_RANGE, type TimeRange } from './timeRange';
import { NAV_ITEMS, levelLabel, colorLabel, type DashboardView, type NavItem } from './uiLogic';

/** A new tenant's first admin password, waiting for its dialog, and the user who created the tenant. */
interface CreatedEntry {
  readonly key: number;
  readonly userId: number;
  readonly tenant: CreatedTenant;
}

/** Session gate: the login page until signed in, then the dashboard. */
export function App() {
  const { session, sessionKey, checking, checkError, checkNote, retryCheck, abandonCheck, expired, signingOut, signOutError, signIn, signOut, dismissSignOutError, reloadSession } =
    useSession();
  // A new tenant's first admin password is shown once. The answer arrives here, in what stays mounted whichever
  // page the user is on and while the session is checked again after another tab's change, so leaving Control
  // Panel, switching tenant or a check that finds the same user cannot lose it. Each answer waits in this queue
  // for its own dialog: a second tenant created meanwhile never replaces a password still on screen, whichever
  // answer comes first. Only the user who created the tenant sees it. It waits through a time signed out that the
  // user did not choose (an expiry, a check of the session given up for the login page), so signing in again as
  // that user shows it; a sign-out here, or another user's session, drops it.
  const [created, setCreated] = React.useState<readonly CreatedEntry[]>([]);
  const nextCreatedKey = React.useRef(0);
  const userId = session?.user_id ?? null;
  const [createdFor, setCreatedFor] = React.useState(userId);
  if (createdFor !== userId) {
    setCreatedFor(userId);
    // Another user is signed in now: what the last one created is not for them.
    if (userId !== null) setCreated((queue) => queue.filter((entry) => entry.userId === userId));
  }
  const queueCreated = React.useCallback((createdBy: number, tenant: CreatedTenant) => {
    nextCreatedKey.current += 1;
    const key = nextCreatedKey.current;
    setCreated((queue) => [...queue, { key, userId: createdBy, tenant }]);
  }, []);

  if (checking) {
    // Another tab signed in or out, or the server found the cookie is another user's: nothing of the old session
    // stays on screen, polls or acts with the new cookie.
    return (
      <main className="login-wrap">
        {checkError ? (
          <div className="banner error" role="alert">
            {checkError}
            <button className="text-button banner-action" onClick={retryCheck} type="button">
              Retry
            </button>
            <button className="text-button banner-action" onClick={abandonCheck} type="button">
              Sign in
            </button>
          </div>
        ) : (
          <div className="banner" role="status">
            {checkNote}
          </div>
        )}
      </main>
    );
  }
  if (!session) {
    return <LoginPage onLogin={signIn} notice={expired ? 'Your session expired. Sign in again.' : null} />;
  }
  const shown = created.find((entry) => entry.userId === session.user_id);
  return (
    <>
      {/* Keyed by the session: one changed in another tab starts over in the new user's own tenant. */}
      <Workspace
        key={sessionKey}
        session={session}
        signingOut={signingOut}
        signOutError={signOutError}
        onCreated={(tenant) => queueCreated(session.user_id, tenant)}
        onDismissSignOutError={dismissSignOutError}
        onOwnLevelChanged={reloadSession}
        onSignOut={() => {
          // Only what was queued before the user chose to sign out goes: an answer that comes in later is for
          // whoever is signed in by then, if it is the user who created the tenant.
          const queuedBefore = nextCreatedKey.current;
          void signOut().then((ended) => {
            if (ended) setCreated((queue) => queue.filter((entry) => entry.key > queuedBefore));
          });
        }}
      />
      {shown ? <TenantCreatedDialog key={shown.key} created={shown.tenant} onClose={() => setCreated((queue) => queue.filter((entry) => entry.key !== shown.key))} /> : null}
    </>
  );
}

/** Whether the session's level, in the tenant shown, opens the page of a nav item. */
function navItemAllowed(item: NavItem, session: SessionInfo): boolean {
  if (item.requiresOperator && !canOperate(session.level)) return false;
  if (item.requiresSettings && !canViewSettings(session)) return false;
  if (item.requiresAdmin && !canManageUsers(session.level)) return false;
  return true;
}

/** Where a signed-in user works: Control Panel, or a tenant (null: their own) starting on one of its pages. */
type Place = { kind: 'control' } | { kind: 'tenant'; tenantId: number | null; view: DashboardView };

/** How often the picker's tenant list is read again, so a tenant created or renamed elsewhere shows up (as Control Panel's own list does). */
const TENANT_POLL_MS = 15000;

const HOME: Place = { kind: 'tenant', tenantId: null, view: 'monitoring' };

/** A view filter (#view-N) or an open host (#host-ID) belongs to the tenant it was opened in, so it goes when the tenant does. */
function dropViewHash() {
  if (window.location.hash) window.history.replaceState(null, '', window.location.pathname + window.location.search);
}

/**
 * Everything behind the login. A global user picks the tenant to work in, or Control Panel (ADR-0018); every
 * request then names that tenant. Each choice mounts its page afresh, keyed by the tenant, so nothing from one
 * tenant (its data, polling, filters, open dialogs or a late answer) stays on screen in another.
 */
function Workspace({
  session,
  signingOut,
  signOutError,
  onCreated,
  onDismissSignOutError,
  onOwnLevelChanged,
  onSignOut,
}: {
  session: SessionInfo;
  signingOut: boolean;
  signOutError: string | null;
  onCreated: (tenant: CreatedTenant) => void;
  onDismissSignOutError: () => void;
  onOwnLevelChanged: () => void;
  onSignOut: () => void;
}) {
  const [place, setPlace] = React.useState<Place>(HOME);
  // Starts in the user's own tenant, as `place` does (another tab may have changed the session under an old one).
  React.useEffect(() => setActingTenant(null), []);
  // A session read again in place (the user took themself out of admin) may no longer open Control Panel, which was
  // picked while that read was under way: the user's own tenant takes its place. Control Panel names no tenant, so
  // the API client already acts in the user's own one.
  if (place.kind === 'control' && !canUseControlPanel(session)) setPlace(HOME);
  const shown = place.kind === 'control' && !canUseControlPanel(session) ? HOME : place;
  const switcher = canSwitchTenant(session);
  const { data: tenants, error: tenantsError, refresh: refreshTenants } = usePolling(fetchTenants, { enabled: switcher, intervalMs: TENANT_POLL_MS });

  const go = (next: Place) => {
    // The user's own tenant is named by no header at all.
    const target = next.kind === 'tenant' && next.tenantId !== session.tenant_id ? next.tenantId : null;
    setActingTenant(target);
    dropViewHash();
    setPlace(next.kind === 'tenant' ? { ...next, tenantId: target } : next);
  };
  const pickerValue = shown.kind === 'control' ? CONTROL_PANEL : String(shown.tenantId ?? session.tenant_id);
  const picker = switcher ? (
    <TenantPicker
      controlPanel={canUseControlPanel(session)}
      onChoose={(value) => go(value === CONTROL_PANEL ? { kind: 'control' } : { kind: 'tenant', tenantId: Number(value), view: 'monitoring' })}
      ownTenantId={session.tenant_id}
      tenants={tenants}
      value={pickerValue}
    />
  ) : null;
  const chrome: Chrome = {
    session,
    signingOut,
    signOutError,
    onDismissSignOutError,
    onSignOut,
    picker,
    // Only a list that never loaded is a problem to act on: after that, a failed poll keeps the last good one.
    tenantsError: tenants === null ? tenantsError : null,
    onRefreshTenants: () => {
      if (switcher) void refreshTenants();
    },
  };

  if (shown.kind === 'control') {
    return (
      <ControlPanelPage
        key={CONTROL_PANEL}
        chrome={chrome}
        onCreated={(name, login, answer) => onCreated(createdTenant(name, login, answer))}
        onOpen={(tenantId, view) => go({ kind: 'tenant', tenantId, view })}
        onTenantsChanged={() => void refreshTenants()}
      />
    );
  }
  const workingIn = shown.tenantId === null ? null : (tenants?.find((tenant) => tenant.tenant_id === shown.tenantId)?.name ?? `tenant ${shown.tenantId}`);
  return (
    <Dashboard
      key={`tenant-${shown.tenantId ?? 'own'}`}
      chrome={chrome}
      initialView={shown.view}
      onOwnLevelChanged={onOwnLevelChanged}
      session={sessionInTenant(session, shown.tenantId)}
      workingIn={workingIn}
    />
  );
}

/**
 * One tenant's dashboard: top bar, summary cards and the page router. Unmounting it stops all polling.
 * `session` is as `sessionInTenant` gives it for the tenant shown; `workingIn` names that tenant when it is not
 * the user's own.
 */
function Dashboard({
  chrome,
  initialView,
  onOwnLevelChanged,
  session,
  workingIn,
}: {
  chrome: Chrome;
  initialView: DashboardView;
  onOwnLevelChanged: () => void;
  session: SessionInfo;
  workingIn: string | null;
}) {
  const [chosenView, setView] = React.useState<DashboardView>(initialView);
  // A page the session's level no longer opens (the user took themself out of admin) gives way to Monitoring.
  const view = NAV_ITEMS.some((item) => item.view === chosenView && !navItemAllowed(item, session)) ? 'monitoring' : chosenView;
  const [expanded, setExpanded] = React.useState<Set<string>>(new Set());
  const [configAgentId, setConfigAgentId] = React.useState<string | null>(null);
  const { hostId, openHost, closeHost } = useActiveHost();
  // Kept here, so the next host opens on the same time frame.
  const [range, setRange] = React.useState<TimeRange>(DEFAULT_RANGE);

  const { agents, agentsLoad, pending, groups, alerts, allAlerts, users, maintenanceWindows, silences, customViews, sectionErrors, loadedAt, error, loading, refresh } = useDashboardData();
  const { isBusy, runAction, clearFailure, context: failureState } = useRunAction(refresh);
  // The filter is only trusted once the views list is known: not while it is loading or failed.
  const { activeViewId, setActiveViewId, view: activeView, resolved: viewResolved, missingViewId, dismissMissingView } = useActiveView(customViews, loadedAt !== null && !sectionErrors.views);

  const counts = summaryCounts(agents);
  const displayAlerts = toDisplayAlerts(alerts, agents);
  const operator = canOperate(session.level);
  const configAgent = agents.find((agent) => agent.id === configAgentId) ?? null;
  // Until the first load succeeds there is nothing real to show, so the pages
  // are replaced by "loading" or "load failed". Settings loads for itself.
  const unloaded = loadedAt === null && (hostId !== null || view !== 'settings');
  // An open host covers the page it was opened from.
  const page = hostId === null ? view : null;
  const count = (n: number) => (loadedAt ? n : '—');
  const changeView = (next: DashboardView) => {
    clearFailure();
    closeHost(activeViewId);
    setView(next);
  };
  const retry = () => void refresh();

  return (
    <ActionFailureContext.Provider value={failureState}>
      <TopBar
        chrome={chrome}
        nav={
          <nav className="nav-tabs" aria-label="Dashboard views">
            {NAV_ITEMS.map((item) => {
              if (!navItemAllowed(item, session)) return null;
              const label = item.view === 'views' ? `Views${customViews.length > 0 ? ` (${customViews.length})` : ''}` : item.label;
              return <NavTab key={item.view} view={page ?? 'monitoring'} target={item.view} setView={changeView} label={label} />;
            })}
          </nav>
        }
        onRefresh={() => {
          retry();
          chrome.onRefreshTenants();
        }}
        refreshLabel="Refresh dashboard"
        syncedAt={loadedAt}
      />
      {workingIn ? (
        <div aria-label="Working tenant" className="banner tenant-banner" role="status">
          Working in tenant <strong>{workingIn}</strong> as a global {levelLabel(session.level).toLowerCase()}: what you change here changes in that tenant.
        </div>
      ) : null}

      <section className="summary">
        <SummaryCard label="Healthy" value={count(counts.green)} color="green" />
        <SummaryCard label="Warning" value={count(counts.yellow)} color="yellow" />
        <SummaryCard label="Degraded" value={count(counts.amber)} color="amber" />
        <SummaryCard label="Critical" value={count(counts.red)} color="red" />
        <SummaryCard label="Maintenance" value={count(counts.blue)} color="blue" />
        <SummaryCard label="Offline" value={count(counts.offline)} color="grey" />
      </section>

      {/* A failed refresh with older data on screen is flagged; with no data yet it replaces the page below. */}
      {error && loadedAt ? <LoadFailed what="dashboard data" message={error} stale onRetry={retry} /> : null}
      <ActionErrorBanner onDismiss={() => clearFailure()} />
      <SignOutError chrome={chrome} />
      <TenantListError chrome={chrome} />

      {unloaded && error ? <LoadFailed what="dashboard data" message={error} onRetry={retry} /> : null}
      {unloaded && !error && loading ? <div className="banner">Loading dashboard data...</div> : null}

      {!unloaded && hostId !== null ? (
        <HostPage
          // Not the bare id: the Configure dialog beside it is keyed by that.
          key={`host-${hostId}`}
          agent={agents.find((agent) => agent.id === hostId) ?? null}
          canConfigure={(agent) => operator && canManageAgent(agent)}
          hostId={hostId}
          onBack={() => changeView('monitoring')}
          onConfigure={setConfigAgentId}
          range={range}
          setRange={setRange}
        />
      ) : null}
      {!unloaded && page === 'monitoring' ? (
        <>
          {sectionErrors.alerts ? <LoadFailed what="alerts" message={sectionErrors.alerts} onRetry={retry} /> : null}
          {alerts.length > 0 ? (
            <div className="alert-strip">
              {displayAlerts.slice(0, 4).map((alert) => (
                <div className={`alert-card ${alert.new_status}`} key={alert.alert_id}>
                  <AgentIdentity id={alert.agentId} name={alert.agentName} />
                  <div className="alert-card-detail">
                    <span>{alert.indicator}</span>
                    <strong>{colorLabel(alert.new_status)}</strong>
                  </div>
                  <div className="alert-card-message">{alert.message}</div>
                </div>
              ))}
            </div>
          ) : null}
          {missingViewId != null ? (
            <div className="banner" role="status">
              View {missingViewId} was not found: it may have been deleted or you may not have access to it.
              <button className="text-button banner-action" onClick={dismissMissingView}>Dismiss</button>
            </div>
          ) : null}
          {activeView ? (
            <div className="banner">
              Filtered to view: <strong>{activeView.name}</strong>
              <button className="text-button banner-action" onClick={() => setActiveViewId(null)}>Clear</button>
            </div>
          ) : null}
          {activeViewId != null && !activeView && sectionErrors.views ? (
            <LoadFailed what="views" message={sectionErrors.views} onRetry={retry} />
          ) : null}
          {activeViewId != null && !activeView && sectionErrors.views ? (
            <div className="banner">
              The selected view could not be loaded, so all agents are shown.
              <button className="text-button banner-action" onClick={() => setActiveViewId(null)}>Clear</button>
            </div>
          ) : null}
          {viewResolved || sectionErrors.views ? (
          <MonitoringPage
            agents={activeView ? agents.filter((a) => activeView.agent_ids.includes(a.id)) : agents}
            expanded={expanded}
            onOpenHost={openHost}
            setExpanded={setExpanded}
          />
          ) : <div className="banner">Loading view...</div>}
        </>
      ) : null}
      {!unloaded && page === 'views' ? (
        <>
          {sectionErrors.views ? <LoadFailed what="views" message={sectionErrors.views} onRetry={retry} /> : null}
          <ViewsPage
            agents={agents}
            isBusy={isBusy}
            loadFailed={Boolean(sectionErrors.views)}
            operator={operator}
            runAction={runAction}
            session={session}
            views={customViews}
            onOpenView={(viewId) => { setActiveViewId(viewId); setView('monitoring'); }}
          />
        </>
      ) : null}
      {!unloaded && page === 'agents' ? (
        <>
          {sectionErrors.pending ? <LoadFailed what="pending enrollments" message={sectionErrors.pending} onRetry={retry} /> : null}
          <AgentsPage
            agents={agents}
            agentsLoad={agentsLoad}
            isBusy={isBusy}
            onConfigure={setConfigAgentId}
            canDelete={canDeleteAgents(session.level)}
            operator={operator}
            pending={operator ? pending : []}
            pendingLoadFailed={Boolean(sectionErrors.pending)}
            showEnrollmentToken={canManageEnrollmentToken(session.level)}
            showPending={operator}
            runAction={runAction}
          />
        </>
      ) : null}
      {configAgent ? (
        <AgentConfigModal
          key={configAgent.id}
          agent={configAgent}
          busy={isBusy(`${configAgent.id}:collector_config`)}
          canEditLogs={canChangeLogMonitors(session.level)}
          onClose={() => setConfigAgentId(null)}
          operator={operator && canManageAgent(configAgent)}
          runAction={runAction}
        />
      ) : null}
      {!unloaded && page === 'alerts' ? (
        <>
          {sectionErrors.allAlerts ? <LoadFailed what="alerts" message={sectionErrors.allAlerts} onRetry={retry} /> : null}
          <AlertsPage agents={agents} alerts={toDisplayAlerts(allAlerts, agents)} isBusy={isBusy} operator={operator} runAction={runAction} />
        </>
      ) : null}
      {!unloaded && page === 'maintenance' ? (
        <>
          {sectionErrors.maintenanceWindows ? <LoadFailed what="maintenance windows" message={sectionErrors.maintenanceWindows} onRetry={retry} /> : null}
          <MaintenancePage agents={agents} isBusy={isBusy} loadFailed={Boolean(sectionErrors.maintenanceWindows)} operator={operator} runAction={runAction} windows={maintenanceWindows} />
        </>
      ) : null}
      {!unloaded && page === 'silences' ? (
        <>
          {sectionErrors.silences ? <LoadFailed what="silence rules" message={sectionErrors.silences} onRetry={retry} /> : null}
          <SilencesPage agents={agents} isBusy={isBusy} loadFailed={Boolean(sectionErrors.silences)} operator={operator} runAction={runAction} silences={silences} />
        </>
      ) : null}
      {!unloaded && page === 'runbooks' ? <RunbooksPage agents={agents} canWriteGeneric={canWriteGenericRunbooks(session.level)} isBusy={isBusy} runAction={runAction} /> : null}
      {!unloaded && page === 'users' ? (
        <>
          {sectionErrors.users ? <LoadFailed what="users" message={sectionErrors.users} onRetry={retry} /> : null}
          {sectionErrors.groups ? <LoadFailed what="groups" message={sectionErrors.groups} onRetry={retry} /> : null}
          <UsersPage isBusy={isBusy} groups={groups} runAction={runAction} session={session} users={users} />
        </>
      ) : null}
      {!unloaded && page === 'groups' ? (
        <>
          {sectionErrors.users ? <LoadFailed what="users" message={sectionErrors.users} onRetry={retry} /> : null}
          {sectionErrors.groups ? <LoadFailed what="groups" message={sectionErrors.groups} onRetry={retry} /> : null}
          {sectionErrors.users || sectionErrors.groups ? null : (
            <GroupsPage groups={groups} isBusy={isBusy} onOwnLevelChanged={onOwnLevelChanged} runAction={runAction} session={session} users={users} />
          )}
        </>
      ) : null}
      {page === 'settings' ? <SettingsPage canEditWebhooks={canEditWebhooks(session)} runAction={runAction} tenantName={workingIn} /> : null}
      <AppFooter />
    </ActionFailureContext.Provider>
  );
}
