// diagnostics.js: Network, Diagnostics. Each tool has a form; a run is
// started over the page's stream (toolstream.js), and what the box
// sends is drawn twice: each tool's live view from the events its
// parser made (tool_parsers.h), and the program's own lines under Raw,
// a click away and copyable, read like a terminal: the newest line at
// the bottom, where Raw stays while the reader is there (tail.js).
// Nothing the box sends is put on the page as markup: every value goes
// in as text.
(function () {
  'use strict';
  var doc = document;
  function $(sel, el) { return (el || doc).querySelector(sel); }
  function $$(sel, el) {
    return Array.prototype.slice.call((el || doc).querySelectorAll(sel));
  }
  // Lines kept on the page; the box keeps its own scrollback.
  var MOST_LINES = 3000;
  var SVG = 'http://www.w3.org/2000/svg';
  var run = null;
  var stream = null;
  var mode = 'view';
  var tail = null;

  function el(tag, cls, text) {
    var e = doc.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }
  function svg(tag, attrs) {
    var e = doc.createElementNS(SVG, tag);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    return e;
  }
  function word(text, state) {
    var w = el('span', 'c-word', text);
    if (state) w.dataset.state = state;
    return w;
  }
  function ms(v) {
    if (v === undefined || v === null || v === '') return '';
    var n = Number(v);
    return n < 10 ? n.toFixed(3) : n < 100 ? n.toFixed(1) : n.toFixed(0);
  }
  function table(cls, heads) {
    var t = el('table', 'c-table ' + (cls || ''));
    var tr = el('tr');
    heads.forEach(function (h) {
      var th = el('th', h.right ? 'c-right' : '', h.label);
      if (h.title) th.title = h.title;
      tr.appendChild(th);
    });
    var thead = el('thead');
    thead.appendChild(tr);
    t.appendChild(thead);
    t.appendChild(el('tbody'));
    return t;
  }
  function cells(names) {
    var box = el('div', 'c-cells t-cells');
    var out = {};
    names.forEach(function (n) {
      var cell = el('div', 'c-cell');
      cell.appendChild(el('div', 'c-cell-label', n[1]));
      var v = el('div', 'c-cell-value');
      var span = el('span', '', '');
      v.appendChild(span);
      cell.appendChild(v);
      cell.dataset.cell = n[0];
      box.appendChild(cell);
      out[n[0]] = {cell: cell, value: span};
    });
    return {box: box, set: function (k, text, state) {
      if (!out[k]) return;
      out[k].value.textContent = text;
      if (state) out[k].cell.dataset.state = state;
      else delete out[k].cell.dataset.state;
    }};
  }

  // ---- ping: the figures and the round trips -------------------------

  function PingView(root) {
    var c = cells([['sent', 'Sent'], ['received', 'Received'],
                   ['loss', 'Loss'], ['min', 'Min ms'], ['avg', 'Avg ms'],
                   ['max', 'Max ms'], ['mdev', 'Mdev ms']]);
    root.appendChild(c.box);
    var chart = el('div', 't-chart');
    chart.setAttribute('role', 'img');
    chart.setAttribute('aria-label', 'Round trip of each reply');
    root.appendChild(chart);
    var errs = el('ul', 't-errors');
    root.appendChild(errs);
    var points = [];
    var lost = {};
    function draw() {
      chart.textContent = '';
      var w = Math.max(chart.clientWidth || 600, 200);
      var h = 140;
      var pad = {l: 44, r: 8, t: 8, b: 20};
      var s = svg('svg', {viewBox: '0 0 ' + w + ' ' + h, width: '100%',
                          height: h, 'class': 't-chart-svg'});
      var seqs = points.map(function (p) { return p.seq; })
          .concat(Object.keys(lost).map(Number));
      var maxSeq = Math.max.apply(null, seqs.concat([1]));
      var top = Math.max.apply(null, points.map(function (p) {
        return p.rtt;
      }).concat([0.001]));
      top *= 1.15;
      function x(seq) {
        return pad.l + (w - pad.l - pad.r) * (maxSeq <= 1 ? 0.5
                                                         : (seq - 1) / (maxSeq - 1));
      }
      function y(v) { return pad.t + (h - pad.t - pad.b) * (1 - v / top); }
      [0, 0.5, 1].forEach(function (f) {
        var yy = y(top * f);
        s.appendChild(svg('line', {x1: pad.l, x2: w - pad.r, y1: yy, y2: yy,
                                   'class': 't-grid'}));
        var label = svg('text', {x: pad.l - 6, y: yy + 4, 'class': 't-axis',
                                 'text-anchor': 'end'});
        label.textContent = ms(top * f);
        s.appendChild(label);
      });
      var xl = svg('text', {x: w - pad.r, y: h - 4, 'class': 't-axis',
                            'text-anchor': 'end'});
      xl.textContent = 'probe ' + maxSeq;
      s.appendChild(xl);
      var sorted = points.slice().sort(function (a, b) { return a.seq - b.seq; });
      if (sorted.length > 1) {
        s.appendChild(svg('polyline', {
          points: sorted.map(function (p) {
            return x(p.seq).toFixed(1) + ',' + y(p.rtt).toFixed(1);
          }).join(' '),
          'class': 't-line'}));
      }
      sorted.forEach(function (p) {
        s.appendChild(svg('circle', {cx: x(p.seq), cy: y(p.rtt), r: 2.5,
                                     'class': 't-dot'}));
      });
      Object.keys(lost).forEach(function (k) {
        var xx = x(Number(k));
        s.appendChild(svg('line', {x1: xx, x2: xx, y1: pad.t,
                                   y2: h - pad.b, 'class': 't-lost'}));
      });
      chart.appendChild(s);
      chart.dataset.points = String(points.length);
      chart.dataset.lost = String(Object.keys(lost).length);
    }
    return {
      event: function (e) {
        if (e.type === 'reply') {
          points.push({seq: e.seq, rtt: e.rtt});
          delete lost[e.seq];
          draw();
        } else if (e.type === 'lost') {
          lost[e.seq] = true;
          draw();
        } else if (e.type === 'error') {
          var li = el('li', '', (e.from ? e.from + ': ' : '') + e.text +
                               (e.mtu ? ' (MTU ' + e.mtu + ')' : ''));
          errs.appendChild(li);
          while (errs.children.length > 20) errs.removeChild(errs.firstChild);
        } else if (e.type === 'stats') {
          c.set('sent', e.sent);
          c.set('received', e.received,
                e.received > 0 ? 'good' : (e.sent > 0 ? 'bad' : ''));
          c.set('loss', (e.loss || 0) + '%',
                e.loss >= 100 ? 'bad' : e.loss > 0 ? 'warn' : 'good');
          ['min', 'avg', 'max', 'mdev'].forEach(function (k) {
            c.set(k, e[k] !== undefined ? ms(e[k]) : '');
          });
        }
      },
      resize: draw
    };
  }

  // ---- trace: a hop table, updated each round ---------------------------

  function TraceView(root) {
    var t = table('t-hops', [
      {label: 'Hop'}, {label: 'Address'}, {label: 'Name'},
      {label: 'Loss', right: true}, {label: 'Sent', right: true},
      {label: 'Last', right: true}, {label: 'Avg', right: true},
      {label: 'Best', right: true}, {label: 'Worst', right: true},
      {label: 'Jitter', right: true, title: 'The mean change between two replies in a row, ms'}]);
    var wrap = el('div', 't-scroll');
    wrap.appendChild(t);
    root.appendChild(wrap);
    var body = $('tbody', t);
    var rows = {};
    return {
      event: function (e) {
        if (e.type === 'path') {
          var p = el('p', 'c-hint', e.text);
          root.appendChild(p);
          return;
        }
        if (e.type !== 'hop') return;
        var r = rows[e.hop];
        if (!r) {
          r = el('tr');
          r.dataset.hop = String(e.hop);
          for (var i = 0; i < 10; i++) r.appendChild(el('td', i >= 3 ? 'c-right' : ''));
          rows[e.hop] = r;
          var after = null;
          Object.keys(rows).map(Number).sort(function (a, b) { return a - b; })
              .forEach(function (n) { if (n > e.hop && !after) after = rows[n]; });
          body.insertBefore(r, after);
        }
        var td = r.children;
        td[0].textContent = e.hop;
        td[1].textContent = e.addr || '???';
        td[2].textContent = e.name || '';
        td[3].textContent = '';
        td[3].appendChild(word(e.loss + '%', e.loss >= 100 ? 'bad'
                                            : e.loss > 0 ? 'warn' : 'good'));
        if (e.error) td[3].appendChild(word(e.error, 'bad'));
        td[4].textContent = e.sent;
        td[5].textContent = ms(e.last);
        td[6].textContent = ms(e.avg);
        td[7].textContent = ms(e.best);
        td[8].textContent = ms(e.worst);
        td[9].textContent = ms(e.jitter);
        r.dataset.addr = e.addr || '';
        r.dataset.loss = String(e.loss);
      }
    };
  }

  // ---- dns: one card per server, compared --------------------------------

  function DnsView(root, params) {
    var grid = el('div', 't-dns');
    root.appendChild(grid);
    var cards = [];
    function signature(e) {
      return (e.answer || []).map(function (r) {
        return r.type + ' ' + r.data;
      }).sort().join('|') + '/' + e.rcode;
    }
    function compare() {
      if (cards.length < 2) return;
      var first = cards[0];
      cards.forEach(function (c, i) {
        var mark = $('[data-same]', c.card);
        if (!mark) return;
        mark.textContent = '';
        if (i === 0) {
          mark.appendChild(word('the reference', 'info'));
        } else {
          var same = c.sig === first.sig;
          mark.appendChild(word(same ? 'same answer' : 'different answer',
                                same ? 'good' : 'warn'));
          c.card.dataset.same = same ? 'true' : 'false';
        }
      });
    }
    function records(title, rows) {
      var box = el('div', 't-records');
      if (!rows || !rows.length) return box;
      box.appendChild(el('div', 'c-cell-label', title));
      var t = table('', [{label: 'Name'}, {label: 'TTL', right: true},
                         {label: 'Type'}, {label: 'Data'}]);
      rows.forEach(function (r) {
        var tr = el('tr');
        tr.appendChild(el('td', 'c-mono', r.name));
        tr.appendChild(el('td', 'c-right', r.ttl));
        tr.appendChild(el('td', '', r.type));
        tr.appendChild(el('td', 'c-mono t-data', r.data));
        $('tbody', t).appendChild(tr);
      });
      box.appendChild(t);
      return box;
    }
    return {
      event: function (e) {
        if (e.type !== 'dns') return;
        var card = el('section', 'c-panel t-dns-card');
        card.dataset.server = e.label || '';
        card.dataset.rcode = e.rcode || '';
        var head = el('div', 'c-panel-head');
        head.appendChild(el('span', '', e.label || 'server'));
        var ok = !e.error;
        head.appendChild(word(ok ? e.rcode : 'no answer',
                              !ok ? 'bad' : e.rcode === 'NOERROR' ? 'good' : 'warn'));
        if (e.query_ms !== null && e.query_ms !== undefined) {
          head.appendChild(el('span', 'c-note', e.query_ms + ' ms'));
        }
        var same = el('span', 't-same');
        same.dataset.same = '';
        head.appendChild(same);
        card.appendChild(head);
        var body = el('div', 'c-panel-body c-pad');
        if (!ok) {
          body.appendChild(el('p', 'c-hint', e.error));
        } else {
          var flags = el('div', 'c-chips t-flags');
          (e.flags || []).forEach(function (f) {
            var chip = el('span', 'c-chip', f);
            chip.title = {qr: 'a response', aa: 'authoritative answer',
                          rd: 'recursion desired', ra: 'recursion available',
                          ad: 'authenticated data: the resolver validated it',
                          tc: 'truncated', cd: 'checking disabled'}[f] || f;
            flags.appendChild(chip);
          });
          if (params.dnssec || e.ad) {
            flags.appendChild(word(e.ad ? 'DNSSEC validated' : 'not validated',
                                   e.ad ? 'good' : 'warn'));
          }
          body.appendChild(flags);
          if (!(e.answer || []).length) {
            body.appendChild(el('p', 'c-hint', e.rcode === 'NXDOMAIN'
                ? 'The name does not exist.' : 'No record of this type.'));
          }
          body.appendChild(records('Answer', e.answer));
          body.appendChild(records('Authority', e.authority));
          body.appendChild(records('Additional', e.additional));
        }
        card.appendChild(body);
        grid.appendChild(card);
        cards.push({card: card, sig: ok ? signature(e) : 'error'});
        compare();
      }
    };
  }

  // ---- scan: progress and a host and port table --------------------------

  function ScanView(root) {
    var bar = el('div', 'c-bar t-progress');
    var label = el('span', 'c-bar-label', 'starting');
    var track = el('span', 'c-bar-track');
    var fill = el('span', 'c-bar-fill');
    track.appendChild(fill);
    bar.appendChild(label);
    bar.appendChild(track);
    root.appendChild(bar);
    var t = table('t-hosts', [{label: 'Host'}, {label: 'State'},
                              {label: 'Open ports'},
                              {label: 'Closed', right: true}]);
    var wrap = el('div', 't-scroll');
    wrap.appendChild(t);
    root.appendChild(wrap);
    var done = el('p', 'c-hint');
    root.appendChild(done);
    var found = [];
    label.textContent = 'finding the hosts that are up';
    return {
      event: function (e) {
        if (e.type === 'progress') {
          var pct = Number(e.percent || 0);
          fill.style.width = Math.min(100, pct) + '%';
          label.textContent = e.task + ' ' + pct.toFixed(0) + '%' +
              (e.remaining ? ', about ' + e.remaining + ' s left' : '');
          bar.dataset.percent = String(pct);
        } else if (e.type === 'hint') {
          found.push(e.addr);
          if (!bar.dataset.percent) {
            label.textContent = found.length + ' up: ' + found.join(', ') +
                                '; scanning their ports';
          }
        } else if (e.type === 'host') {
          var tr = el('tr');
          tr.dataset.host = e.addr;
          var host = el('td', 'c-mono', e.addr);
          (e.names || []).forEach(function (n) {
            host.appendChild(el('div', 'c-muted', n));
          });
          tr.appendChild(host);
          var st = el('td');
          st.appendChild(word(e.state, e.state === 'up' ? 'good' : ''));
          tr.appendChild(st);
          var open = el('td', 't-ports');
          (e.ports || []).forEach(function (p) {
            if (p.state !== 'open' && p.state !== 'filtered' &&
                p.state !== 'open|filtered') return;
            var chip = el('span', 'c-chip t-port',
                          p.port + '/' + p.proto + ' ' + (p.service || ''));
            chip.dataset.port = String(p.port);
            chip.dataset.state = p.state;
            var v = [p.product, p.version].filter(Boolean).join(' ');
            if (v) chip.appendChild(el('span', 'c-muted', ' ' + v));
            if (p.state !== 'open') chip.title = p.state;
            open.appendChild(chip);
          });
          if (!open.children.length) open.appendChild(el('span', 'c-muted', 'none'));
          tr.appendChild(open);
          tr.appendChild(el('td', 'c-right', e.closed));
          $('tbody', t).appendChild(tr);
        } else if (e.type === 'done') {
          fill.style.width = '100%';
          label.textContent = 'done in ' + e.elapsed + ' s';
          bar.dataset.percent = '100';
          done.textContent = e.summary;
        } else if (e.type === 'hosts') {
          bar.dataset.hosts = e.up + '/' + e.total;
        }
      }
    };
  }

  // ---- http: the answer, a waterfall and the chain ----------------------

  function HttpView(root) {
    var box = el('div', 't-http');
    root.appendChild(box);
    return {
      event: function (e) {
        if (e.type !== 'http') return;
        box.textContent = '';
        var head = el('div', 't-http-head');
        if (e.exit) {
          head.appendChild(word('failed', 'bad'));
          head.appendChild(el('span', '', e.error));
        } else {
          head.appendChild(word('HTTP ' + e.code,
                                e.code >= 200 && e.code < 400 ? 'good'
                                : e.code >= 500 || !e.code ? 'bad' : 'warn'));
          head.appendChild(el('span', 'c-mono', e.remote + ':' + e.port +
                                                ' HTTP/' + e.version));
          if (e.redirect) head.appendChild(el('span', 'c-muted', '-> ' + e.redirect));
        }
        box.appendChild(head);
        var wf = el('div', 't-wf');
        var parts = [['dns', 'DNS'], ['connect', 'Connect'], ['tls', 'TLS'],
                     ['wait', 'Wait'], ['transfer', 'Transfer']];
        var total = (e.timing && e.timing.total) || 0;
        var at = 0;
        parts.forEach(function (p) {
          var v = (e.timing && e.timing[p[0]]) || 0;
          var row = el('div', 't-wf-row');
          row.dataset.part = p[0];
          row.appendChild(el('span', 't-wf-label', p[1]));
          var track = el('span', 't-wf-track');
          var seg = el('span', 't-wf-seg');
          seg.style.marginLeft = (total ? 100 * at / total : 0) + '%';
          seg.style.width = (total ? Math.max(0.5, 100 * v / total) : 0) + '%';
          track.appendChild(seg);
          row.appendChild(track);
          row.appendChild(el('span', 't-wf-ms', ms(v) + ' ms'));
          wf.appendChild(row);
          at += v;
        });
        var tot = el('div', 't-wf-row t-wf-total');
        tot.appendChild(el('span', 't-wf-label', 'Total'));
        tot.appendChild(el('span', 't-wf-track'));
        tot.appendChild(el('span', 't-wf-ms', ms(total) + ' ms'));
        wf.appendChild(tot);
        box.appendChild(wf);
        if (e.verify) {
          var v = el('p', 't-verify');
          v.appendChild(el('span', '', 'Certificate: '));
          v.appendChild(word(e.verify.text, e.verify.ok ? 'good' : 'warn'));
          box.appendChild(v);
        }
        (e.certs || []).forEach(function (c, i) {
          var card = el('div', 't-cert');
          card.dataset.days = String(c.days_left);
          [['Certificate', i === 0 ? 'the server\'s' : 'issuer ' + i],
           ['Subject', c.subject], ['Issuer', c.issuer],
           ['Names', c.names], ['Valid from', c.start],
           ['Expires', c.expire]].forEach(function (kv) {
            if (!kv[1]) return;
            card.appendChild(el('span', 'c-muted', kv[0]));
            card.appendChild(el('span', 'c-mono', kv[1]));
          });
          if (c.days_left !== undefined) {
            card.appendChild(el('span', 'c-muted', 'Days left'));
            var d = el('span');
            d.appendChild(word(String(c.days_left),
                               c.days_left < 0 ? 'bad' : c.days_left < 30 ? 'warn' : 'good'));
            card.appendChild(d);
          }
          box.appendChild(card);
        });
      }
    };
  }

  var VIEWS = {ping: PingView, trace: TraceView, dns: DnsView,
               scan: ScanView, http: HttpView};
  var TITLES = {ping: 'Ping', trace: 'Trace', dns: 'DNS', scan: 'Scan',
                http: 'HTTP'};

  // ---- the run -----------------------------------------------------------

  function state(text) { $('#diag-state').textContent = text; }

  function refuse(form, why) {
    var box = (form && $('[data-error]', form)) || $('#diag-error');
    box.textContent = why;
    box.hidden = false;
  }

  function busy(on) {
    $$('[data-tool-run]').forEach(function (b) {
      if (!b.closest('form').querySelector('[data-missing]')) b.disabled = on;
    });
    $('#diag-stop').hidden = !on;
  }

  function setMode(m) {
    mode = m;
    $$('#diag-result [data-view]').forEach(function (b) {
      b.setAttribute('aria-pressed', b.dataset.view === m ? 'true' : 'false');
    });
    $('#diag-view').hidden = m !== 'view';
    $('#diag-output').hidden = m !== 'raw';
    // Raw opens at its newest line; the view has nothing to jump to.
    if (tail) tail.latest();
  }

  function line(text, kind) {
    var out = $('#diag-output');
    var e = el('span', 'c-line' + (kind ? ' c-line-' + kind : ''), text + '\n');
    out.appendChild(e);
    while (out.childNodes.length > MOST_LINES) out.removeChild(out.firstChild);
    if (tail) {
      tail.changed(1);
    } else if (mode === 'raw') {
      out.scrollTop = out.scrollHeight;
    }
  }

  function show(r) {
    run = r;
    var panel = $('#diag-result');
    panel.hidden = false;
    $('#diag-title').textContent = TITLES[r.tool] || 'Result';
    $('#diag-words').textContent = r.words ? '$ ' + r.words : '';
    $('#diag-summary').textContent = '';
    var view = $('#diag-view');
    view.textContent = '';
    view.dataset.tool = r.tool;
    var out = $('#diag-output');
    out.textContent = '';
    out.dataset.run = r.id;
    if (tail) tail.latest();
    delete out.dataset.state;
    r.view = VIEWS[r.tool] ? VIEWS[r.tool](view, r.params || {}) : null;
    stream.follow(r.id);
  }

  function onMessage(m) {
    if (!run || m.id !== run.id) return;
    if (m.type === 'line') {
      line(m.t, m.s === 'err' ? 'err' : '');
    } else if (m.type === 'note') {
      if (m.t.indexOf('$ ') !== 0) line(m.t, 'note');
    } else if (m.type === 'gap') {
      line('[lines ' + m.from + ' to ' + (m.to - 1) +
           ' are no longer kept]', 'note');
    } else if (m.type === 'event') {
      if (m.e.type === 'summary') {
        $('#diag-summary').textContent = m.e.text;
      } else if (run.view) {
        run.view.event(m.e);
      }
    } else if (m.type === 'state') {
      var out = $('#diag-output');
      out.dataset.seq = String(m.seq);
      if (m.summary) $('#diag-summary').textContent = m.summary;
      if (m.run && !run.words) {
        run.words = m.run.words;
        $('#diag-words').textContent = '$ ' + m.run.words;
      }
      if (m.done) {
        state(m.state + (m.note ? ': ' + m.note : ''));
        out.dataset.state = m.state;
        busy(false);
        history();
      } else {
        state('running');
        busy(true);
      }
    }
  }

  function fields(form) {
    var body = {};
    $$('input, select', form).forEach(function (i) {
      if (!i.name) return;
      if (i.type === 'checkbox') body[i.name] = i.checked ? 'on' : '';
      else body[i.name] = i.value;
    });
    if (body.tool === 'dns' && body.server === 'other') body.server = body.at;
    delete body.at;
    return body;
  }

  function start(form) {
    $$('[data-error]').forEach(function (e) { e.hidden = true; });
    var body = fields(form);
    busy(true);
    stream.start(body).then(function (j) {
      state('running');
      show({id: j.id, tool: j.tool || body.tool, params: j.params || body,
            words: j.words});
    }, function (why) {
      busy(false);
      // A scan of what is not the box's own is asked about, and the
      // answer is the box's to log.
      if (body.tool === 'scan' && /outside this box's own networks/.test(why) &&
          window.Console && window.Console.ask) {
        window.Console.ask({
          title: 'Scan outside this box\'s networks?',
          text: why.replace(/: confirm.*$/, '.'),
          effect: 'The scan connects to TCP ports of an address this box ' +
                  'does not own and is not on. It is logged as outside ' +
                  'your networks, with your name. Scan only what you are ' +
                  'allowed to.',
          ok: 'Scan it', kind: 'immediate'
        }).then(function (yes) {
          if (!yes) return;
          form.elements.outside.value = 'yes';
          start(form);
          form.elements.outside.value = '';
        });
        return;
      }
      refuse(form, why || 'The box did not say why.');
    });
  }

  // ---- the caller's runs --------------------------------------------------

  function describe(r) {
    var p = r.params || {};
    return p.target || p.name || p.url || r.target || '';
  }

  function history() {
    fetch('/network/diagnostics/runs', {credentials: 'same-origin'})
        .then(function (res) { return res.json(); })
        .then(function (j) {
          var box = $('#diag-history');
          if (!box || !j.ok) return;
          box.textContent = '';
          if (!j.runs.length) {
            box.appendChild(el('p', 'c-empty', 'No runs yet.'));
            return;
          }
          var t = table('t-runs', [{label: 'When'}, {label: 'Tool'},
                                   {label: 'Target'}, {label: 'Result'},
                                   {label: ''}]);
          j.runs.forEach(function (r) {
            var tr = el('tr');
            tr.dataset.run = r.id;
            var when = el('td');
            var time = el('time');
            time.dataset.ts = String(r.started);
            time.dataset.tsForm = 'datetime';
            time.textContent = new Date(r.started * 1000).toLocaleString();
            when.appendChild(time);
            tr.appendChild(when);
            tr.appendChild(el('td', '', TITLES[r.tool] || r.tool));
            var target = el('td', 'c-mono', describe(r) + ' ');
            if (r.outside) target.appendChild(word('outside', 'warn'));
            tr.appendChild(target);
            var result = el('td');
            result.appendChild(word(r.state, r.state === 'finished' ? 'good'
                : r.state === 'running' ? 'info' : 'warn'));
            if (r.summary) result.appendChild(el('span', 'c-note', ' ' + r.summary));
            tr.appendChild(result);
            var act = el('td', 'c-act');
            var open = el('button', 'c-ibtn');
            open.type = 'button';
            open.dataset.tip = '';
            open.setAttribute('aria-label', 'Show this run');
            open.dataset.open = r.id;
            open.appendChild(icon('open'));
            var again = el('button', 'c-ibtn');
            again.type = 'button';
            again.dataset.tip = '';
            again.setAttribute('aria-label', 'Fill the form with this run');
            again.dataset.again = r.id;
            again.appendChild(icon('redo'));
            act.appendChild(open);
            if ($('[data-tool-form="' + r.tool + '"]')) act.appendChild(again);
            tr.appendChild(act);
            $('tbody', t).appendChild(tr);
            tr._run = r;
          });
          box.appendChild(t);
          if (window.Console && window.Console.renderTimes) {
            window.Console.renderTimes(box);
          }
        }).catch(function () {});
  }

  function icon(name) {
    var s = svg('svg', {'class': 'c-ic', 'aria-hidden': 'true'});
    var use = svg('use', {});
    use.setAttribute('href', '/assets/console/icons.svg#' + name);
    s.appendChild(use);
    return s;
  }

  function fill(r) {
    var form = $('[data-tool-form="' + r.tool + '"]');
    if (!form) return;
    select(r.tool);
    var p = r.params || {};
    Object.keys(p).forEach(function (k) {
      var i = form.elements[k];
      if (!i || k === 'tool' || k === 'outside') return;
      if (i.type === 'checkbox') i.checked = p[k] === true || p[k] === 'on';
      else if (typeof p[k] !== 'object') i.value = String(p[k]);
    });
    if (r.tool === 'scan' && p.target) form.elements.target.value = p.target;
    form.scrollIntoView({block: 'nearest'});
  }

  // ---- tabs and the address bar ------------------------------------------

  function select(tool) {
    $$('[data-tool-tab]').forEach(function (b) {
      b.setAttribute('aria-pressed', b.dataset.toolTab === tool ? 'true' : 'false');
    });
    $$('[data-tool-form]').forEach(function (f) {
      f.hidden = f.dataset.toolForm !== tool;
    });
    var q = new URLSearchParams(location.search);
    q.set('tool', tool);
    history_replace(q);
  }
  function history_replace(q) {
    window.history.replaceState(null, '', location.pathname + '?' + q.toString());
  }

  function init() {
    var page = $('#diagnostics-page');
    if (page && page.dataset.mayRun === 'true') {
      stream = window.ToolStream.open({
        onMessage: onMessage,
        onLink: function (up) {
          doc.documentElement.dataset.diagnosticsLink = up ? 'up' : 'down';
        }
      });
      window.DiagStream = stream;
      if (window.Tail) {
        tail = window.Tail.attach($('#diag-output'), {
          rows: '.c-line',
          jump: $('#diag-jump'),
          keys: $('#diag-result')
        });
      }
      $$('[data-tool-tab]').forEach(function (b) {
        b.addEventListener('click', function () { select(b.dataset.toolTab); });
      });
      $$('[data-tool-form]').forEach(function (form) {
        form.addEventListener('submit', function (e) {
          e.preventDefault();
          // A typed field that refuses its value says so where it
          // stands (widgets.js), and nothing is run.
          if (window.ConsoleWidgets && !window.ConsoleWidgets.check(form)) {
            return;
          }
          if (!$('#diag-stop').hidden) return;
          start(form);
        });
      });
      var server = $('[data-tool-form="dns"] [name="server"]');
      if (server) {
        server.addEventListener('change', function () {
          $('[data-dns-other]').hidden = server.value !== 'other';
        });
      }
      var profile = $('[data-tool-form="scan"] [name="profile"]');
      if (profile) {
        var ports = function () {
          $('[data-scan-ports]').hidden = profile.value === 'quick';
        };
        profile.addEventListener('change', ports);
        ports();
      }
      $('#diag-stop').addEventListener('click', function () {
        if (run) stream.stop(run.id);
      });
      $$('#diag-result [data-view]').forEach(function (b) {
        b.addEventListener('click', function () { setMode(b.dataset.view); });
      });
      $('#diag-copy').addEventListener('click', function () {
        var text = $$('#diag-output .c-line').map(function (l) {
          return l.textContent;
        }).join('');
        var done = function () { state('copied'); };
        if (navigator.clipboard && window.isSecureContext) {
          navigator.clipboard.writeText(text).then(done, function () {});
        } else {
          var ta = el('textarea');
          ta.value = text;
          doc.body.appendChild(ta);
          ta.select();
          try { doc.execCommand('copy'); done(); } catch (e) { /* none */ }
          ta.remove();
        }
        window.DiagCopied = text;
      });
      $('#diag-history').addEventListener('click', function (e) {
        var b = e.target.closest('button');
        if (!b) return;
        var tr = b.closest('tr');
        if (!tr || !tr._run) return;
        if (b.dataset.open) {
          show({id: tr._run.id, tool: tr._run.tool, params: tr._run.params,
                words: tr._run.words});
          $('#diag-result').scrollIntoView({block: 'nearest'});
        } else if (b.dataset.again) {
          fill(tr._run);
        }
      });
      // A row action on this page fills the form in place.
      doc.addEventListener('click', function (e) {
        var a = e.target.closest('a[data-tool-link]');
        if (!a) return;
        var u = new URL(a.href, location.href);
        var tool = u.searchParams.get('tool');
        var form = $('[data-tool-form="' + tool + '"]');
        if (!form) return;
        e.preventDefault();
        select(tool);
        var t = form.elements.target || form.elements.name;
        if (t) t.value = u.searchParams.get('target') || '';
        if (t) t.focus();
      });
      window.addEventListener('resize', function () {
        if (run && run.view && run.view.resize) run.view.resize();
      });
      setMode('view');
      history();
    }
    doc.documentElement.dataset.diagnosticsReady = 'true';
  }

  function begin() {
    if (window.Console && window.ToolStream) { init(); return; }
    setTimeout(begin, 20);
  }
  if (doc.readyState === 'loading') {
    doc.addEventListener('DOMContentLoaded', begin);
  } else {
    begin();
  }
})();
