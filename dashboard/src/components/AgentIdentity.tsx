import React from 'react';

/** A host's name with its address or id under it. A `prefix` (a row toggle) sits to the left of both, so the two lines start together. */
export function AgentIdentity({ id, name, prefix, secondary }: { id: string; name: string; prefix?: React.ReactNode; secondary?: string }) {
  return (
    <div className="agent-identity">
      {prefix}
      <div className="agent-identity-text">
        <div className="server-name">{name || id}</div>
        <div className="agent-id">{secondary ?? id}</div>
      </div>
    </div>
  );
}
