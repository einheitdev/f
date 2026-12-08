// fwl.js: FWL in the browser. The same tokens and classes as the
// server's highlighter (adapters/ui/src/fwl_highlight.cc) and the
// website's (site/src/components/tokens.ts), so a rule reads the same
// in the docs, in a server-rendered snippet and in the editor.
//
//   Fwl.tokens(line)      [[class, text], ...]
//   Fwl.html(line)        the line as escaped, classed HTML
//   Fwl.paint(root)       highlight every [data-fwl] under root
(function () {
  'use strict';

  var KEYWORDS = ['table', 'zone', 'endpoints', 'default', 'if', 'in',
    'and', 'or', 'not', 'limited', 'by', 'to', 'into', 'per', 'kind',
    'max', 'ttl', 'source', 'const', 'let', 'fn', 'match', 'return',
    'from', 'as', 'with'];
  var ACTIONS = ['remember', 'forget', 'redirect', 'masquerade', 'observe',
    'snat', 'dnat', 'log', 'count', 'mark', 'reject'];
  var CONSTANTS = ['tcp', 'udp', 'icmp', 'icmp6', 'sctp', 'established',
    'related', 'new', 'invalid', 'cidr4', 'cidr6', 'ipv4', 'ipv6', 'true',
    'false'];

  function wordClass(word, call) {
    if (word === 'drop') return 'e-tok-drop';
    if (word === 'reject') return 'e-tok-reject';
    if (word === 'allow') return 'e-tok-allow';
    if (ACTIONS.indexOf(word) >= 0) return 'e-tok-action';
    if (KEYWORDS.indexOf(word) >= 0) return 'e-tok-keyword';
    if (CONSTANTS.indexOf(word) >= 0) return 'e-tok-const';
    return call ? 'e-tok-func' : '';
  }

  // 1 comment, 2 hook, 3 string, 4 packet field, 5 number or address,
  // 6 operator, 7 word, 8 the parenthesis after a word (a call).
  var RE = new RegExp([
    '(#.*$)', '(@\\w+)', '("[^"]*")', '(\\bpkt(?:\\.\\w+)*)',
    '(\\b\\d+(?:[.:/]\\d+)*\\b)', '(==|!=|<=|>=|=|<|>)',
    '([A-Za-z_]\\w*)(?=(\\()|)',
  ].join('|'), 'g');

  function tokens(line) {
    var out = [];
    var last = 0;
    var m;
    RE.lastIndex = 0;
    while ((m = RE.exec(line)) !== null) {
      if (m[0] === '') { RE.lastIndex += 1; continue; }
      if (m.index > last) out.push(['', line.slice(last, m.index)]);
      var cls = '';
      if (m[1]) cls = 'e-tok-comment';
      else if (m[2]) cls = 'e-tok-hook';
      else if (m[3]) cls = 'e-tok-string';
      else if (m[4]) cls = 'e-tok-field';
      else if (m[5]) cls = 'e-tok-number';
      else if (m[6]) cls = 'e-tok-op';
      else if (m[7]) cls = wordClass(m[7], Boolean(m[8]));
      out.push([cls, m[0]]);
      last = m.index + m[0].length;
    }
    if (last < line.length) out.push(['', line.slice(last)]);
    return out;
  }

  function esc(s) {
    return s.replace(/&/g, '&amp;').replace(/</g, '&lt;')
            .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function html(line) {
    return tokens(line).map(function (t) {
      return t[0] ? '<span class="' + t[0] + '">' + esc(t[1]) + '</span>'
                  : esc(t[1]);
    }).join('');
  }

  function paint(root) {
    var els = (root || document).querySelectorAll('[data-fwl]');
    Array.prototype.forEach.call(els, function (el) {
      if (el.dataset.fwlDone === el.textContent) return;
      var text = el.textContent;
      el.innerHTML = html(text);
      el.dataset.fwlDone = text;
    });
  }

  window.Fwl = { tokens: tokens, html: html, paint: paint,
                 wordClass: wordClass };
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () { paint(); });
  } else {
    paint();
  }
})();
