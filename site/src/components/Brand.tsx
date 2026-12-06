import React from 'react';
import Link from '@docusaurus/Link';
import clsx from 'clsx';

// The building blocks of the home and product pages, in the identity:
// section labels, buttons, the ink code and terminal panels, figures.
// Their styles are src/css/pages.css.

// A right arrow drawn, not typed: Plex has no arrow glyph.
export function Arrow(): React.ReactElement {
  return (
    <svg className="e-arrow" viewBox="0 0 16 16" width="16" height="16"
         aria-hidden="true">
      <path d="M2 8h11M9 4l4 4-4 4" fill="none" stroke="currentColor"
            strokeWidth="1.6" strokeLinecap="square" />
    </svg>
  );
}

interface LabelProps {
  index?: string;
  children: React.ReactNode;
}

// A section label in mono capitals: "01 / FIREWALL AND KUBERNETES CNI".
export function Label({index, children}: LabelProps): React.ReactElement {
  return (
    <p className="e-label">
      {index && <span className="e-label__index">{index} /</span>}
      {children}
    </p>
  );
}

interface ButtonProps {
  to: string;
  kind?: 'primary' | 'secondary' | 'ghost';
  children: React.ReactNode;
}

// A link that looks like a button: red, outlined in ink, or bare.
export function Button({
  to,
  kind = 'primary',
  children,
}: ButtonProps): React.ReactElement {
  return (
    <Link to={to} className={clsx('e-button', `e-button--${kind}`)}>
      {children}
      <Arrow />
    </Link>
  );
}

// A link with an arrow, for the end of a card or a paragraph.
export function More({to, children}: {
  to: string;
  children: React.ReactNode;
}): React.ReactElement {
  return (
    <Link to={to} className="e-more">
      {children}
      <Arrow />
    </Link>
  );
}

interface PanelProps {
  title: React.ReactNode;
  tag?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}

// An ink panel with a mono title bar: code or a terminal.
export function Panel({
  title,
  tag,
  children,
  className,
}: PanelProps): React.ReactElement {
  return (
    <figure className={clsx('e-panel', className)}>
      <figcaption className="e-panel__bar">
        <span>{title}</span>
        {tag && <span className="e-panel__tag">{tag}</span>}
      </figcaption>
      {children}
    </figure>
  );
}

// Terminal lines: "$ " starts a command, the rest is its output.
export function Terminal({lines}: {lines: string[]}): React.ReactElement {
  return (
    <pre className="e-panel__body e-term">
      {lines.map((line, i) => (
        <div key={i}>
          {line.startsWith('$ ') ? (
            <>
              <span className="e-tok-prompt">$ </span>
              <span className="e-tok-cmd">{line.slice(2)}</span>
            </>
          ) : (
            <span className={clsx(
              /^(PASS|pass)\b/.test(line.trim()) && 'e-tok-pass',
              /^(FAIL|DROPPED)\b/.test(line.trim()) && 'e-tok-fail',
            )}>{line}</span>
          )}
        </div>
      ))}
    </pre>
  );
}

const FWL_WORDS = new Set([
  'table', 'kind', 'max', 'ttl', 'source', 'endpoints', 'drop', 'allow',
  'default', 'remember', 'if', 'in', 'and', 'or', 'not', 'limited', 'by',
  'redirect', 'to', 'per',
]);

type Token = [string, string];

// FWL tokens: comments, hooks (@xdp), keywords, packet fields, numbers,
// strings.
export function fwlTokens(line: string): Token[] {
  const out: Token[] = [];
  const re = new RegExp([
    '(#.*$)', '(@\\w+)', '("[^"]*")', '(pkt(?:\\.\\w+)+)', '(\\b\\d+\\b)',
    '([A-Za-z_]\\w*)',
  ].join('|'), 'g');
  let last = 0;
  for (const m of line.matchAll(re)) {
    const i = m.index ?? 0;
    if (i > last) {
      out.push(['', line.slice(last, i)]);
    }
    let cls = '';
    if (m[1]) {
      cls = 'e-tok-comment';
    } else if (m[2]) {
      cls = 'e-tok-hook';
    } else if (m[3]) {
      cls = 'e-tok-string';
    } else if (m[4] || m[5]) {
      cls = 'e-tok-value';
    } else if (m[6] && FWL_WORDS.has(m[6])) {
      cls = 'e-tok-keyword';
    }
    out.push([cls, m[0]]);
    last = i + m[0].length;
  }
  if (last < line.length) {
    out.push(['', line.slice(last)]);
  }
  return out;
}

// YAML tokens: a comment, or a key and its value.
export function yamlTokens(line: string): Token[] {
  if (/^\s*#/.test(line)) {
    return [['e-tok-comment', line]];
  }
  const m = line.match(/^(\s*(?:- )?)([\w./-]+)(:)(.*)$/);
  if (!m) {
    return valueTokens(line);
  }
  return [['', m[1]], ['e-tok-key', m[2]], ['', m[3]],
          ...valueTokens(m[4])];
}

function valueTokens(text: string): Token[] {
  const out: Token[] = [];
  const re = /("[^"]*")|(\b(?:true|false|\d+)\b)|([\w.-]+(?=: ))/g;
  let last = 0;
  for (const m of text.matchAll(re)) {
    const i = m.index ?? 0;
    if (i > last) {
      out.push(['', text.slice(last, i)]);
    }
    out.push([m[1] ? 'e-tok-string' : m[2] ? 'e-tok-value' : 'e-tok-key',
              m[0]]);
    last = i + m[0].length;
  }
  if (last < text.length) {
    out.push(['', text.slice(last)]);
  }
  return out;
}

// A Kubernetes manifest whose `policy: |` block is FWL, highlighted as
// YAML around it and FWL inside it.
export function PolicyCode({source}: {source: string}): React.ReactElement {
  let fwlIndent = -1;
  const lines = source.split('\n').map((line) => {
    const indent = line.length - line.trimStart().length;
    if (fwlIndent >= 0 && line.trim() !== '' && indent < fwlIndent) {
      fwlIndent = -1;
    }
    const tokens = fwlIndent >= 0 ? fwlTokens(line) : yamlTokens(line);
    if (/^\s*policy: \|\s*$/.test(line)) {
      fwlIndent = indent + 2;
    }
    return tokens;
  });
  return (
    <pre className="e-panel__body e-code">
      {lines.map((tokens, i) => (
        <div key={i}>
          {tokens.map(([cls, text], j) => (
            cls ? <span key={j} className={cls}>{text}</span>
              : <React.Fragment key={j}>{text}</React.Fragment>
          ))}
          {tokens.length === 0 && '\n'}
        </div>
      ))}
    </pre>
  );
}

// Plain FWL in a panel body.
export function FwlCode({source}: {source: string}): React.ReactElement {
  return (
    <pre className="e-panel__body e-code">
      {source.split('\n').map((line, i) => (
        <div key={i}>
          {fwlTokens(line).map(([cls, text], j) => (
            cls ? <span key={j} className={cls}>{text}</span>
              : <React.Fragment key={j}>{text}</React.Fragment>
          ))}
          {line === '' && '\n'}
        </div>
      ))}
    </pre>
  );
}

interface FigureProps {
  value: React.ReactNode;
  children: React.ReactNode;
  source?: {to: string; label: string};
}

// A measured number with what it is and where it was written up.
export function Figure({
  value,
  children,
  source,
}: FigureProps): React.ReactElement {
  return (
    <div className="e-figure">
      <p className="e-figure__value">{value}</p>
      <p className="e-figure__label">{children}</p>
      {source && (
        <Link className="e-figure__source" to={source.to}>
          {source.label}
        </Link>
      )}
    </div>
  );
}
