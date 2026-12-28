import React from 'react';
import { RANGE_PRESETS, parseCustomRange, rangeWindow, toLocalInput, type TimeRange } from '../timeRange';

/** Picks the time frame of every graph on the page: a preset up to now, or two times of the user's own. */
export function TimeRangePicker({ onChange, range }: { onChange: (range: TimeRange) => void; range: TimeRange }) {
  const [custom, setCustom] = React.useState<{ from: string; to: string } | null>(() =>
    range.kind === 'between' ? { from: toLocalInput(range.since), to: toLocalInput(range.until) } : null,
  );
  const [error, setError] = React.useState<string | null>(null);

  const openCustom = () => {
    // Starts from the time frame on screen.
    const { since, until } = rangeWindow(range, Date.now());
    setCustom({ from: toLocalInput(since), to: toLocalInput(until) });
  };

  return (
    <div className="range-picker">
      <div aria-label="Time frame" className="range-presets" role="group">
        {RANGE_PRESETS.map((preset) => (
          <button
            aria-label={preset.name}
            aria-pressed={custom === null && range.kind === 'last' && range.hours === preset.hours}
            className="text-button"
            key={preset.hours}
            onClick={() => {
              setCustom(null);
              setError(null);
              onChange({ kind: 'last', hours: preset.hours });
            }}
            type="button"
          >
            {preset.label}
          </button>
        ))}
        <button aria-expanded={custom !== null} aria-pressed={custom !== null} className="text-button" onClick={openCustom} type="button">Custom</button>
      </div>
      {custom ? (
        <form
          className="range-custom"
          onSubmit={(event) => {
            event.preventDefault();
            const parsed = parseCustomRange(custom.from, custom.to);
            if ('error' in parsed) {
              setError(parsed.error);
              return;
            }
            setError(null);
            onChange(parsed.range);
          }}
        >
          <label>
            From <input onChange={(event) => setCustom({ ...custom, from: event.target.value })} type="datetime-local" value={custom.from} />
          </label>
          <label>
            To <input onChange={(event) => setCustom({ ...custom, to: event.target.value })} type="datetime-local" value={custom.to} />
          </label>
          <button className="text-button" type="submit">Show</button>
          {error ? <span className="red" role="alert">{error}</span> : null}
        </form>
      ) : null}
    </div>
  );
}
