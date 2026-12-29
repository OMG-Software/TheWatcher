import React from 'react';

/**
 * A host's name with its address or id under it. A `prefix` (a row toggle) sits to the left of both, so the two lines start together.
 * In a table both lines end in an ellipsis rather than widen the column, so each carries its full text as a tooltip.
 * With an `href` the name is a link.
 */
export function AgentIdentity({ href, id, name, prefix, secondary }: { href?: string; id: string; name: string; prefix?: React.ReactNode; secondary?: string }) {
  const shownName = name || id;
  const shownSecondary = secondary ?? id;
  return (
    <div className="agent-identity">
      {prefix}
      <div className="agent-identity-text">
        {href ? (
          <a className="server-name" href={href} title={shownName}>{shownName}</a>
        ) : (
          <div className="server-name" title={shownName}>{shownName}</div>
        )}
        <div className="agent-id" title={shownSecondary}>{shownSecondary}</div>
      </div>
    </div>
  );
}
