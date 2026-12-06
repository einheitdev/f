// Syntax highlighting for the code panels: FWL and YAML split into
// tokens, each a CSS class (e-tok-*, in src/css/pages.css) and its text.
// Plain functions with no imports, so the tests can load them.

/** A token: its class ('' for plain text) and its text. */
export type Token = [string, string];

// Words that shape a policy: declarations, hooks' companions, logic.
const FWL_KEYWORDS = new Set([
  'table', 'zone', 'endpoints', 'default', 'if', 'in', 'and', 'or', 'not',
  'limited', 'by', 'to', 'into', 'per', 'kind', 'max', 'ttl', 'source',
  'const', 'let', 'fn', 'match', 'return', 'from', 'as', 'with',
]);

// What a rule does to a packet, other than allow and drop.
const FWL_ACTIONS = new Set([
  'remember', 'forget', 'redirect', 'masquerade', 'observe', 'snat',
  'dnat', 'log', 'count', 'mark', 'reject',
]);

// Named values: protocols, conntrack states, table kinds.
const FWL_CONSTANTS = new Set([
  'tcp', 'udp', 'icmp', 'icmp6', 'sctp', 'established', 'related', 'new',
  'invalid', 'cidr4', 'cidr6', 'ipv4', 'ipv6', 'true', 'false',
]);

const FWL_RE = new RegExp([
  // 1 comment, 2 hook, 3 string, 4 packet field, 5 number or address,
  // 6 operator, 7 word, 8 the parenthesis after a word (a call).
  '(#.*$)', '(@\\w+)', '("[^"]*")', '(\\bpkt(?:\\.\\w+)*)',
  '(\\b\\d+(?:[.:/]\\d+)*\\b)', '(==|!=|<=|>=|=|<|>)',
  '([A-Za-z_]\\w*)(?=(\\()|)',
].join('|'), 'g');

/** The class of an FWL word, '' for a name the policy made up. */
export function fwlWordClass(word: string, call = false): string {
  if (word === 'drop') {
    return 'e-tok-drop';
  }
  if (word === 'allow') {
    return 'e-tok-allow';
  }
  if (FWL_ACTIONS.has(word)) {
    return 'e-tok-action';
  }
  if (FWL_KEYWORDS.has(word)) {
    return 'e-tok-keyword';
  }
  if (FWL_CONSTANTS.has(word)) {
    return 'e-tok-const';
  }
  return call ? 'e-tok-func' : '';
}

/**
 * FWL tokens: comments, hooks (@xdp), strings, packet fields (pkt.*),
 * numbers and addresses, operators, keywords, actions (allow and drop
 * apart), constants and function calls.
 */
export function fwlTokens(line: string): Token[] {
  const out: Token[] = [];
  let last = 0;
  for (const m of line.matchAll(FWL_RE)) {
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
    } else if (m[4]) {
      cls = 'e-tok-field';
    } else if (m[5]) {
      cls = 'e-tok-number';
    } else if (m[6]) {
      cls = 'e-tok-op';
    } else if (m[7]) {
      cls = fwlWordClass(m[7], Boolean(m[8]));
    }
    out.push([cls, m[0]]);
    last = i + m[0].length;
  }
  if (last < line.length) {
    out.push(['', line.slice(last)]);
  }
  return out;
}

/** YAML tokens: a comment, or a key and its value. */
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
