import React from 'react';
import { hostHash, parseHostHash } from '../uiLogic';

/**
 * The host whose page is open, or null. It is the URL hash (`#host-<id>`), so a host's page can be
 * bookmarked, opened in a new tab, and left with the browser's Back button.
 */
export function useActiveHost() {
  const [hostId, setHostId] = React.useState<string | null>(() => parseHostHash(window.location.hash));

  React.useEffect(() => {
    const onHashChange = () => setHostId(parseHostHash(window.location.hash));
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const openHost = (agentId: string) => {
    window.location.hash = hostHash(agentId);
    setHostId(agentId);
  };

  /** Leaves the host's page; a view that still filters the host list gets its own hash back. */
  const closeHost = (activeViewId: number | null) => {
    if (hostId === null) return;
    const hash = activeViewId === null ? '' : `#view-${activeViewId}`;
    window.history.pushState(null, '', window.location.pathname + window.location.search + hash);
    setHostId(null);
  };

  return { hostId, openHost, closeHost };
}
