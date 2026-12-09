import React from 'react';
import { InfoTip } from './InfoTip';

/**
 * One form field: its caption, and help if any, on a line of their own above the control.
 * Put fields in a `.field-grid`, which lines each row up on the controls, so every input in a
 * row stays level even when one caption wraps. The help sits beside the caption rather than in
 * the label: a button inside a <label> could become the control the label names.
 */
export function Field({
  children,
  className,
  help,
  label,
}: {
  /** Renders the control; give it the id so the caption labels it. */
  children: (id: string) => React.ReactNode;
  className?: string;
  help?: string;
  label: string;
}) {
  const id = React.useId();
  return (
    <div className={className ? `field ${className}` : 'field'}>
      <div className="field-label">
        <label htmlFor={id}>{label}</label>
        {help ? <InfoTip label={label} text={help} /> : null}
      </div>
      {children(id)}
    </div>
  );
}

export function NumberField({
  className,
  disabled,
  help,
  label,
  max,
  min,
  onChange,
  step = 1,
  value,
}: {
  className?: string;
  disabled?: boolean;
  help?: string;
  label: string;
  max?: number;
  min: number;
  onChange: (value: number) => void;
  step?: number;
  /** Undefined shows an empty box, for a setting the server does not report. */
  value: number | undefined;
}) {
  return (
    <Field className={className} help={help} label={label}>
      {(id) => (
        <input
          disabled={disabled}
          id={id}
          max={max}
          min={min}
          step={step}
          type="number"
          value={value ?? ''}
          onChange={(event) => onChange(Number(event.target.value))}
        />
      )}
    </Field>
  );
}
