import React from 'react';
import clsx from 'clsx';

interface Row {
  label: string;
  note?: string;
  value: number;
  ours?: boolean;
}

interface BarsProps {
  rows: Row[];
  unit: string;
}

// A horizontal bar chart drawn in HTML: f in red, the others in ink,
// each bar's length its share of the largest value.
export default function Bars({rows, unit}: BarsProps): React.ReactElement {
  const max = Math.max(...rows.map((r) => r.value));
  return (
    <figure className="e-bars">
      {rows.map((r) => (
        <div key={r.label} className={clsx('e-bars__row',
                                           r.ours && 'e-bars__row--ours')}>
          <div className="e-bars__head">
            <span className="e-bars__label">{r.label}</span>
            {r.note && <span className="e-bars__note">{r.note}</span>}
          </div>
          <div className="e-bars__track">
            <div className="e-bars__bar"
                 style={{'--w': r.value / max} as React.CSSProperties} />
            <span className="e-bars__value">
              {r.value.toFixed(2)} {unit}
            </span>
          </div>
        </div>
      ))}
    </figure>
  );
}
