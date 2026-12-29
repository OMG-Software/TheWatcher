import React from 'react';
import type { ViewRecord } from '../models';
import { parseHostHash, parseViewHash } from '../uiLogic';

/**
 * Tracks the custom view filtering the monitoring page, mirrored into the URL hash so it is bookmarkable.
 *
 * Once the views have loaded, a view id that is not among them (deleted, or never visible to this
 * user, as with an old bookmark) is dropped, together with its hash, and remembered in
 * `missingViewId` so the page can say why it is not filtered. Until then, `view` is null and
 * `resolved` is false so the page can show a loading state, not an empty fleet.
 * `viewsKnown` must be false while the views are loading or failed to load: a failure must not
 * drop a valid view.
 */
export function useActiveView(views: ViewRecord[], viewsKnown: boolean) {
  const [activeViewId, setActiveViewId] = React.useState<number | null>(() => parseViewHash(window.location.hash));
  const [missingViewId, setMissingViewId] = React.useState<number | null>(null);

  const view = activeViewId == null ? null : (views.find((candidate) => candidate.view_id === activeViewId) ?? null);
  // Adjusting state during render is React's pattern for state derived from props.
  if (activeViewId != null && viewsKnown && view === null) {
    setMissingViewId(activeViewId);
    setActiveViewId(null);
  }

  React.useEffect(() => {
    if (activeViewId != null) {
      window.location.hash = `view-${activeViewId}`;
    } else if (window.location.hash.startsWith('#view-')) {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
    }
  }, [activeViewId]);

  // Following a #view-N link while the dashboard is already open changes only the hash.
  React.useEffect(() => {
    const onHashChange = () => {
      // Opening a host from a filtered list keeps the filter, for the way back.
      if (parseHostHash(window.location.hash) === null) setActiveViewId(parseViewHash(window.location.hash));
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  return {
    activeViewId,
    setActiveViewId,
    view,
    resolved: activeViewId == null || view !== null,
    // Only meaningful while no view is active: choosing another view replaces the notice.
    missingViewId: activeViewId == null ? missingViewId : null,
    dismissMissingView: () => setMissingViewId(null),
  };
}
