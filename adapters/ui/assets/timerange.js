// timerange.js: the console's time range picker, one for every page
// that shows a period (Settings, Logs; Traffic, Drops; Overview).
// Loaded on every page (ShellMeta in console.cc); does nothing where
// there is no marker.
//
// What it applies to:
//
//   [data-timerange]         the page's period, as the server read it
//                            from the address: data-from and data-to
//                            in the grammar of adapters/fw/
//                            time_range.h (now, now-1h, an ISO time),
//                            data-since and data-until in seconds,
//                            data-default (the period when the address
//                            names none), data-oldest (seconds; the
//                            days before hold no data and are greyed
//                            out), data-oldest-note (what keeps it, in
//                            words), data-longest (seconds; 0 is no
//                            limit), data-error (why the address's
//                            period was not taken) and data-label.
//
// The marker becomes a trigger that says the period in words ("Last 1
// hour", "Today", "9 Dec 10:00 to 14:30") and in which zone, the
// buttons that step it back and forward by its own length, and Now
// while it is not live. The trigger opens a modal dialog (a sheet on a
// phone): recently used ranges, quick ranges, a relative field ("last
// 3h", "2d"), and a month calendar with From and To. A choice goes into
// the address as `from` and `to` (an old `range=` is dropped) and the
// page is loaded again, so a link or a reload keeps it.
//
// Times are written and read in the zone every other time of the
// console is: the browser's, with its own rules, named as the status
// bar names it ("GMT+1"), or UTC where the user chose UTC for every
// time of the console (console.js, `Console.prefs.time.zone`). The
// address holds only what needs no zone: now-1h, or ISO times in UTC.
// Recently used ranges are kept in this browser, per user.
//
// No framework, no dependency.
(function () {
  'use strict';
  var doc = document;
  if (window.FTimeRange) return;

  var MINUTE = 60;
  var HOUR = 3600;
  var DAY = 86400;
  var RECENT_MOST = 5;
  var MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug',
                'Sep', 'Oct', 'Nov', 'Dec'];
  var MONTHS_LONG = ['January', 'February', 'March', 'April', 'May', 'June',
                     'July', 'August', 'September', 'October', 'November',
                     'December'];
  var WEEKDAYS = ['Mo', 'Tu', 'We', 'Th', 'Fr', 'Sa', 'Su'];
  var WEEKDAYS_LONG = ['Monday', 'Tuesday', 'Wednesday', 'Thursday',
                       'Friday', 'Saturday', 'Sunday'];
  var PRESETS = [['now-5m', '5m'], ['now-15m', '15m'], ['now-1h', '1h'],
                 ['now-6h', '6h'], ['now-24h', '24h'], ['now-7d', '7d'],
                 ['now-30d', '30d']];

  // Every spelling of a unit, as time_range.cc reads them.
  var UNITS = {
    s: 1, sec: 1, secs: 1, second: 1, seconds: 1,
    m: MINUTE, min: MINUTE, mins: MINUTE, minute: MINUTE, minutes: MINUTE,
    h: HOUR, hr: HOUR, hrs: HOUR, hour: HOUR, hours: HOUR,
    d: DAY, day: DAY, days: DAY,
    w: 7 * DAY, wk: 7 * DAY, week: 7 * DAY, weeks: 7 * DAY,
    mo: 30 * DAY, month: 30 * DAY, months: 30 * DAY,
    y: 365 * DAY, yr: 365 * DAY, yrs: 365 * DAY, year: 365 * DAY,
    years: 365 * DAY,
  };
  var LONGEST = 10 * 365 * DAY;

  function el(tag, cls, text) {
    var e = doc.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  function icon(name, cls) {
    var svg = doc.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('class', 'c-ic ' + (cls || 'c-ic-13'));
    svg.setAttribute('aria-hidden', 'true');
    var use = doc.createElementNS('http://www.w3.org/2000/svg', 'use');
    use.setAttribute('href', '/assets/console/icons.svg#' + name);
    svg.appendChild(use);
    return svg;
  }

  function two(n) { return (n < 10 ? '0' : '') + n; }

  // ---- the zone ----------------------------------------------------------

  // The zone every time of the console is written in: the browser's,
  // with its own rules (a period across a change of summer time is
  // right on both sides), or UTC where the user chose it.
  function utc() {
    var p = window.Console && window.Console.prefs;
    return !!(p && p.time && p.time.zone === 'utc');
  }

  // The zone's name at a moment, as the status bar's clock writes it
  // (console.js, initClock): "GMT+1", "CET", or UTC.
  var zoneFormat = null;
  function zoneName(s) {
    if (utc()) return 'UTC';
    try {
      zoneFormat = zoneFormat || new Intl.DateTimeFormat(undefined, {
        hour: '2-digit', minute: '2-digit', second: '2-digit',
        hour12: false, timeZoneName: 'short',
      });
      var parts = zoneFormat.formatToParts(new Date((s || nowS()) * 1000));
      for (var i = 0; i < parts.length; i += 1) {
        if (parts[i].type === 'timeZoneName') return parts[i].value;
      }
    } catch (e) { /* no Intl: the offset below */ }
    var o = -new Date((s || nowS()) * 1000).getTimezoneOffset();
    return 'UTC' + (o < 0 ? '-' : '+') + two(Math.floor(Math.abs(o) / 60)) +
           ':' + two(Math.abs(o) % 60);
  }

  // The parts of a moment (seconds) in the zone; wd 0 is Monday.
  function partsOf(s) {
    var d = new Date(s * 1000);
    if (utc()) {
      return { y: d.getUTCFullYear(), mo: d.getUTCMonth() + 1,
               d: d.getUTCDate(), h: d.getUTCHours(), mi: d.getUTCMinutes(),
               s: d.getUTCSeconds(), wd: (d.getUTCDay() + 6) % 7 };
    }
    return { y: d.getFullYear(), mo: d.getMonth() + 1, d: d.getDate(),
             h: d.getHours(), mi: d.getMinutes(), s: d.getSeconds(),
             wd: (d.getDay() + 6) % 7 };
  }

  // A moment from its parts in the zone; the month and the day may
  // overflow, as Date's do.
  function momentOf(y, mo, d, h, mi, s) {
    var ms = utc() ? Date.UTC(y, mo - 1, d, h || 0, mi || 0, s || 0)
                   : new Date(y, mo - 1, d, h || 0, mi || 0, s || 0)
                       .getTime();
    return Math.floor(ms / 1000);
  }

  function dayStart(s) {
    var p = partsOf(s);
    return momentOf(p.y, p.mo, p.d);
  }

  function addDays(s, n) {
    var p = partsOf(s);
    return momentOf(p.y, p.mo, p.d + n, p.h, p.mi, p.s);
  }

  function nowS() { return Math.floor(Date.now() / 1000); }

  // ---- the grammar (adapters/fw/time_range.h) ----------------------------

  function parseDuration(text) {
    var s = String(text || '').trim().toLowerCase();
    var re = /\s*(\d{1,9})\s*([a-z]+)/y;
    var total = 0;
    var any = false;
    var at = 0;
    while (at < s.length) {
      re.lastIndex = at;
      var m = re.exec(s);
      if (!m) return null;
      var unit = UNITS[m[2]];
      if (!unit) return null;
      total += parseInt(m[1], 10) * unit;
      at = re.lastIndex;
      while (at < s.length && s[at] === ' ') at += 1;
      any = true;
    }
    if (!any || total <= 0 || total > LONGEST) return null;
    return total;
  }

  function durationToken(s) {
    if (s <= 0) return '0s';
    if (s % (365 * DAY) === 0) return s / (365 * DAY) + 'y';
    var out = '';
    if (s >= 2 * DAY) { out += Math.floor(s / DAY) + 'd'; s %= DAY; }
    if (s >= HOUR) { out += Math.floor(s / HOUR) + 'h'; s %= HOUR; }
    if (s >= MINUTE) { out += Math.floor(s / MINUTE) + 'm'; s %= MINUTE; }
    if (s > 0) out += s + 's';
    return out;
  }

  // The text a person typed in the relative field: "last 3h", "3h",
  // "now-3h", "90 min". Seconds back from now, or null.
  function parseRelative(text) {
    var s = String(text || '').trim().toLowerCase();
    if (s.indexOf('now') === 0) {
      s = s.slice(3).trim();
      if (s[0] !== '-') return null;
      s = s.slice(1);
    } else if (s.indexOf('last ') === 0) {
      s = s.slice(5);
    } else if (s[0] === '-') {
      s = s.slice(1);
    }
    return parseDuration(s);
  }

  var ISO = new RegExp('^(\\d{4})-(\\d{2})-(\\d{2})(?:[Tt ](\\d{2}):' +
                       '(\\d{2})(?::(\\d{2})(?:[.,]\\d+)?)?)?' +
                       '(?:([Zz])|([+-])(\\d{2}):?(\\d{2}))$');

  // One end, as seconds, or null.
  function parsePoint(text, now) {
    var s = String(text || '').trim();
    if (!s) return null;
    if (s.toLowerCase() === 'now') return now;
    if (s[0] === '@') return /^@\d{1,11}$/.test(s) ? parseInt(s.slice(1), 10)
                                                   : null;
    var m = ISO.exec(s);
    if (m) {
      var off = m[7] ? 0 : (m[8] === '-' ? -1 : 1) *
                (parseInt(m[9], 10) * HOUR + parseInt(m[10], 10) * MINUTE);
      return Math.floor(Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] || 0),
                                 +(m[5] || 0), +(m[6] || 0)) / 1000) - off;
    }
    var back = parseRelative(s);
    return back === null ? null : now - back;
  }

  function isoUtc(s) {
    return new Date(s * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
  }

  // A range from its two ends, the end pulled back to now; null when it
  // is not one.
  function resolve(from, to, now) {
    var since = parsePoint(from, now);
    var until = parsePoint(to || 'now', now);
    if (since === null || until === null) return null;
    if (until >= now) { until = now; to = 'now'; }
    if (since >= until) return null;
    return { from: from, to: to || 'now', since: since, until: until,
             live: (to || 'now') === 'now' };
  }

  function longDuration(s) {
    var parts = [[365 * DAY, 'year', 'years'], [DAY, 'day', 'days'],
                 [HOUR, 'hour', 'hours'], [MINUTE, 'minute', 'minutes'],
                 [1, 'second', 'seconds']];
    var out = [];
    parts.forEach(function (p) {
      // 24 hours reads as such; 48 as 2 days.
      if (p[0] === DAY && s < 2 * DAY) return;
      if (p[0] === 365 * DAY && s % p[0] !== 0) return;
      var n = Math.floor(s / p[0]);
      if (!n) return;
      s -= n * p[0];
      out.push(n + ' ' + (n === 1 ? p[1] : p[2]));
    });
    return out.join(' ');
  }

  function clock(p) {
    return two(p.h) + ':' + two(p.mi) + (p.s ? ':' + two(p.s) : '');
  }

  function dayWords(p, year) {
    return p.d + ' ' + MONTHS[p.mo - 1] + (p.y !== year ? ' ' + p.y : '');
  }

  // A range in words, as TimeRangeWords (time_range.cc) says it.
  function words(r, now) {
    if (r.live && /^now-/.test(r.from)) {
      return 'Last ' + longDuration(r.until - r.since);
    }
    var today = dayStart(now);
    var n = partsOf(now);
    if (r.live && r.since === today) return 'Today';
    if (r.live && r.since === addDays(today, -n.wd)) return 'This week';
    if (!r.live && r.since === addDays(today, -1) && r.until === today) {
      return 'Yesterday';
    }
    var a = partsOf(r.since);
    var b = partsOf(r.until);
    var start = dayWords(a, n.y) + ' ' + clock(a);
    if (r.live) return start + ' to now';
    if (a.y === b.y && a.mo === b.mo && a.d === b.d) {
      return start + ' to ' + clock(b);
    }
    return start + ' to ' + dayWords(b, n.y) + ' ' + clock(b);
  }

  // The two ends written out, for the trigger's tip.
  function exact(r) {
    var a = partsOf(r.since);
    var b = partsOf(r.until);
    var f = function (p) {
      return p.y + '-' + two(p.mo) + '-' + two(p.d) + ' ' + two(p.h) + ':' +
             two(p.mi) + ':' + two(p.s);
    };
    return f(a) + ' to ' + (r.live ? 'now' : f(b)) + ' (' +
           zoneName(r.since) + ')';
  }

  // ---- recently used -------------------------------------------------------

  function recentKey() {
    var who = doc.querySelector('#c-user-menu .c-menu-head span');
    return 'f:timerange:recent:' + (who ? who.textContent.trim() : '');
  }

  function recent() {
    try {
      var list = JSON.parse(localStorage.getItem(recentKey()) || '[]');
      return Array.isArray(list) ? list.filter(function (x) {
        return x && typeof x.from === 'string' && typeof x.to === 'string';
      }).slice(0, RECENT_MOST) : [];
    } catch (e) {
      return [];
    }
  }

  function remember(from, to) {
    var list = recent().filter(function (x) {
      return x.from !== from || x.to !== to;
    });
    list.unshift({ from: from, to: to });
    try {
      localStorage.setItem(recentKey(),
                           JSON.stringify(list.slice(0, RECENT_MOST)));
    } catch (e) { /* storage is off: nothing is remembered */ }
  }

  // ---- the address --------------------------------------------------------

  function go(from, to) {
    remember(from, to);
    var q = new URLSearchParams(location.search);
    q.delete('range');
    q.delete('after');
    q.set('from', from);
    q.set('to', to);
    var target = location.pathname + '?' + q.toString();
    window.FTimeRange.went = target;
    location.assign(target);
  }

  // ---- one picker -----------------------------------------------------------

  var count = 0;

  function Picker(box) {
    count += 1;
    this.n = count;
    this.box = box;
    this.label = box.dataset.label || 'Time range';
    this.oldest = parseInt(box.dataset.oldest || '0', 10) || 0;
    this.longest = parseInt(box.dataset.longest || '0', 10) || 0;
    this.note = box.dataset.oldestNote || '';
    var now = nowS();
    this.range = resolve(box.dataset.from, box.dataset.to, now) ||
                 resolve(box.dataset.default || 'now-1h', 'now', now);
    // The server's own reading wins where both read the address.
    var since = parseInt(box.dataset.since || '', 10);
    var until = parseInt(box.dataset.until || '', 10);
    if (since > 0 && until > since && !this.range.live) {
      this.range.since = since;
      this.range.until = until;
    }
    this.build();
  }

  Picker.prototype.span = function () {
    return this.range.until - this.range.since;
  };

  Picker.prototype.build = function () {
    var self = this;
    var box = this.box;
    box.textContent = '';
    box.classList.add('f-tr');
    box.setAttribute('role', 'group');
    box.setAttribute('aria-label', this.label);
    this.back = this.stepButton('chevron-left', -1);
    this.trigger = el('button', 'c-btn c-btn-sm f-tr-trigger');
    this.trigger.type = 'button';
    this.trigger.setAttribute('aria-haspopup', 'dialog');
    this.trigger.setAttribute('aria-expanded', 'false');
    this.trigger.appendChild(icon('clock'));
    this.words = el('span', 'f-tr-words');
    this.zone = el('span', 'f-tr-zone');
    this.trigger.appendChild(this.words);
    this.trigger.appendChild(this.zone);
    this.trigger.addEventListener('click', function () { self.open(); });
    this.fwd = this.stepButton('chevron-right', 1);
    this.now = el('button', 'c-btn c-btn-sm f-tr-now', 'Now');
    this.now.type = 'button';
    this.now.addEventListener('click', function () {
      go('now-' + durationToken(self.span()), 'now');
    });
    box.appendChild(this.back);
    box.appendChild(this.trigger);
    box.appendChild(this.fwd);
    box.appendChild(this.now);
    if (box.dataset.error) {
      this.trigger.dataset.state = 'warn';
    }
    this.show();
  };

  Picker.prototype.stepButton = function (name, dir) {
    var self = this;
    var b = el('button', 'c-btn c-btn-sm c-btn-icon f-tr-step');
    b.type = 'button';
    b.dataset.step = dir < 0 ? 'back' : 'forward';
    b.setAttribute('data-tip', '');
    b.appendChild(icon(name));
    b.addEventListener('click', function () { self.step(dir); });
    return b;
  };

  // The trigger and the buttons beside it, for the period as it is.
  Picker.prototype.show = function () {
    var r = this.range;
    var now = nowS();
    var w = words(r, now);
    this.words.textContent = w;
    this.zone.textContent = zoneName(r.since);
    var tip = exact(r);
    if (this.box.dataset.error) {
      tip = 'The time range in the address was not used (' +
            this.box.dataset.error + '): ' + tip;
    }
    this.trigger.title = tip;
    this.trigger.setAttribute('aria-label', this.label + ': ' + w +
                              ', times in ' + zoneName(r.since) +
                              '. Change it');
    var len = longDuration(this.span());
    this.back.setAttribute('aria-label', 'Earlier: ' + len + ' back');
    this.fwd.setAttribute('aria-label', 'Later: ' + len + ' on');
    this.fwd.disabled = r.live;
    this.back.disabled = this.oldest > 0 && r.since <= this.oldest;
    this.now.hidden = r.live;
    this.now.setAttribute('aria-label', 'Now: the last ' + len);
    this.box.dataset.words = w;
  };

  // Shift the period by its own length.
  Picker.prototype.step = function (dir) {
    var r = this.range;
    var span = this.span();
    var now = nowS();
    if (dir < 0) {
      go(isoUtc(r.since - span), isoUtc(r.since));
      return;
    }
    // Forward to within a minute (or a twentieth of the period) of now
    // is now: the period that ended while it was looked at.
    if (r.until + span >= now - Math.max(60, Math.floor(span / 20))) {
      go('now-' + durationToken(span), 'now');
      return;
    }
    go(isoUtc(r.since + span), isoUtc(r.until + span));
  };

  // ---- the dialog ---------------------------------------------------------

  Picker.prototype.makeDialog = function () {
    var self = this;
    var id = 'f-tr-' + this.n;
    var dlg = el('dialog', 'f-tr-pop');
    dlg.id = id + '-dialog';
    dlg.setAttribute('aria-labelledby', id + '-title');
    this.trigger.setAttribute('aria-controls', dlg.id);
    var head = el('div', 'f-tr-head');
    var title = el('h2', 'f-tr-title', this.label);
    title.id = id + '-title';
    head.appendChild(title);
    this.zoneNote = el('span', 'f-tr-zone-note');
    head.appendChild(this.zoneNote);
    var close = el('button', 'f-tr-close');
    close.type = 'button';
    close.setAttribute('aria-label', 'Close');
    close.appendChild(icon('close', 'c-ic-14'));
    close.addEventListener('click', function () { self.close(); });
    head.appendChild(close);
    dlg.appendChild(head);

    var body = el('div', 'f-tr-body');
    var quick = el('div', 'f-tr-quick');
    this.recentBox = el('section', 'f-tr-sec f-tr-recent');
    this.recentBox.setAttribute('aria-labelledby', id + '-recent');
    var rh = el('h3', 'f-tr-h', 'Recently used');
    rh.id = id + '-recent';
    this.recentBox.appendChild(rh);
    this.recentList = el('div', 'f-tr-list');
    this.recentBox.appendChild(this.recentList);
    quick.appendChild(this.recentBox);

    var presets = el('section', 'f-tr-sec');
    presets.setAttribute('aria-labelledby', id + '-quick');
    var ph = el('h3', 'f-tr-h', 'Quick ranges');
    ph.id = id + '-quick';
    presets.appendChild(ph);
    var grid = el('div', 'f-tr-presets');
    PRESETS.forEach(function (p) {
      grid.appendChild(self.choice(p[0], 'now', p[1],
                                   'Last ' + longDuration(parseRelative(
                                       p[0]))));
    });
    this.dayPresets = el('div', 'f-tr-presets f-tr-days');
    presets.appendChild(grid);
    presets.appendChild(this.dayPresets);
    quick.appendChild(presets);

    var rel = el('form', 'f-tr-sec f-tr-rel');
    rel.setAttribute('novalidate', '');
    var rl = el('label', 'f-tr-h', 'Relative');
    rl.htmlFor = id + '-rel';
    rel.appendChild(rl);
    var row = el('div', 'f-tr-relrow');
    this.relInput = el('input', 'c-input f-tr-relin');
    this.relInput.id = id + '-rel';
    this.relInput.type = 'text';
    this.relInput.autocomplete = 'off';
    this.relInput.spellcheck = false;
    this.relInput.placeholder = 'last 3h, 2d, today, 14:30';
    this.relInput.setAttribute('aria-describedby', id + '-relmsg');
    row.appendChild(this.relInput);
    var relGo = el('button', 'c-btn f-tr-relgo', 'Show');
    relGo.type = 'submit';
    row.appendChild(relGo);
    rel.appendChild(row);
    this.relMsg = el('p', 'f-tr-msg');
    this.relMsg.id = id + '-relmsg';
    this.relMsg.setAttribute('aria-live', 'polite');
    rel.appendChild(this.relMsg);
    rel.addEventListener('submit', function (e) {
      e.preventDefault();
      self.applyRelative();
    });
    quick.appendChild(rel);
    body.appendChild(quick);

    var abs = el('form', 'f-tr-abs');
    abs.setAttribute('novalidate', '');
    abs.setAttribute('aria-labelledby', id + '-abs');
    var ah = el('h3', 'f-tr-h', 'From and to');
    ah.id = id + '-abs';
    abs.appendChild(ah);
    abs.appendChild(this.makeCalendar(id));
    var times = el('div', 'f-tr-times');
    this.fromDate = this.field(times, id + '-from-date', 'From', 'date');
    this.fromTime = this.field(times, id + '-from-time', 'time', 'time');
    this.toDate = this.field(times, id + '-to-date', 'To', 'date');
    this.toTime = this.field(times, id + '-to-time', 'time', 'time');
    abs.appendChild(times);
    this.absMsg = el('p', 'f-tr-msg');
    this.absMsg.id = id + '-absmsg';
    this.absMsg.setAttribute('aria-live', 'polite');
    abs.appendChild(this.absMsg);
    this.oldNote = el('p', 'f-tr-note');
    abs.appendChild(this.oldNote);
    var foot = el('div', 'f-tr-foot');
    var apply = el('button', 'c-btn c-btn-solid f-tr-apply', 'Apply');
    apply.type = 'submit';
    var cancel = el('button', 'c-btn f-tr-cancel', 'Cancel');
    cancel.type = 'button';
    cancel.addEventListener('click', function () { self.close(); });
    foot.appendChild(apply);
    foot.appendChild(cancel);
    abs.appendChild(foot);
    abs.addEventListener('submit', function (e) {
      e.preventDefault();
      self.applyAbsolute();
    });
    [this.fromDate, this.fromTime, this.toDate, this.toTime].forEach(
        function (i) {
          i.addEventListener('input', function () {
            // To typed by hand is the time it says, not now.
            if (i === self.toDate || i === self.toTime) self.toIsNow = null;
            self.typed();
          });
        });
    body.appendChild(abs);
    dlg.appendChild(body);

    dlg.addEventListener('close', function () { self.closed(); });
    // A click in the dialog is the dialog's: console.js would take it
    // for one outside its menus, and say the trigger's is closed.
    dlg.addEventListener('click', function (e) { e.stopPropagation(); });
    // A click on the backdrop closes it.
    dlg.addEventListener('mousedown', function (e) {
      if (e.target === dlg) self.close();
    });
    // Tab stays in the dialog: showModal keeps the page inert, and
    // this keeps the browser's own chrome out of the cycle.
    dlg.addEventListener('keydown', function (e) {
      if (e.key !== 'Tab') return;
      var all = Array.prototype.filter.call(
          dlg.querySelectorAll('button, input, [tabindex="0"]'),
          function (x) { return !x.disabled && x.offsetParent !== null; });
      if (!all.length) return;
      var first = all[0];
      var last = all[all.length - 1];
      if (e.shiftKey && doc.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && doc.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    });
    doc.body.appendChild(dlg);
    this.dlg = dlg;
  };

  Picker.prototype.field = function (box, id, label, kind) {
    var wrap = el('label', 'f-tr-fld f-tr-fld-' + kind);
    wrap.htmlFor = id;
    var span = el('span', kind === 'time' ? 'c-visually-hidden' : '', label);
    wrap.appendChild(span);
    var i = el('input', 'c-input');
    i.id = id;
    i.type = 'text';
    i.autocomplete = 'off';
    i.spellcheck = false;
    i.inputMode = 'numeric';
    i.dataset.kind = kind;
    if (kind === 'date') {
      i.placeholder = 'YYYY-MM-DD';
      i.maxLength = 10;
    } else {
      i.placeholder = 'HH:MM';
      i.maxLength = 8;
      i.setAttribute('aria-label', (id.indexOf('-from-') > 0 ? 'From'
                                                             : 'To') +
                     ' time, 24 hours');
    }
    wrap.appendChild(i);
    box.appendChild(wrap);
    return i;
  };

  Picker.prototype.choice = function (from, to, text, aria) {
    var self = this;
    var b = el('button', 'c-btn c-btn-sm f-tr-choice', text);
    b.type = 'button';
    b.dataset.from = from;
    b.dataset.to = to;
    if (aria) b.setAttribute('aria-label', aria);
    if (this.range.from === from && this.range.to === to) {
      b.setAttribute('aria-pressed', 'true');
    }
    b.addEventListener('click', function () {
      self.dlg.close();
      go(from, to);
    });
    return b;
  };

  // Today, Yesterday and This week: their midnights, in the zone.
  Picker.prototype.fillDays = function () {
    var self = this;
    var now = nowS();
    var today = dayStart(now);
    var week = addDays(today, -partsOf(now).wd);
    this.dayPresets.textContent = '';
    [[isoUtc(today), 'now', 'Today'],
     [isoUtc(addDays(today, -1)), isoUtc(today), 'Yesterday'],
     [isoUtc(week), 'now', 'This week']].forEach(function (p) {
      if (self.oldest > 0 && parsePoint(p[1], now) <= self.oldest) return;
      self.dayPresets.appendChild(self.choice(p[0], p[1], p[2]));
    });
  };

  Picker.prototype.fillRecent = function () {
    var self = this;
    var now = nowS();
    this.recentList.textContent = '';
    var list = recent();
    list.forEach(function (x) {
      var r = resolve(x.from, x.to, now);
      if (!r) return;
      self.recentList.appendChild(self.choice(x.from, x.to, words(r, now)));
    });
    this.recentBox.hidden = !this.recentList.childNodes.length;
  };

  // ---- the calendar -------------------------------------------------------

  Picker.prototype.makeCalendar = function (id) {
    var self = this;
    var cal = el('div', 'f-tr-cal');
    var head = el('div', 'f-tr-cal-head');
    this.prevMonth = el('button', 'c-btn c-btn-sm c-btn-icon f-tr-month-btn');
    this.prevMonth.type = 'button';
    this.prevMonth.setAttribute('aria-label', 'Previous month');
    this.prevMonth.appendChild(icon('chevron-left'));
    this.prevMonth.addEventListener('click', function () {
      self.moveMonth(-1, false);
    });
    this.monthName = el('span', 'f-tr-month');
    this.monthName.id = id + '-month';
    this.monthName.setAttribute('aria-live', 'polite');
    this.nextMonth = el('button', 'c-btn c-btn-sm c-btn-icon f-tr-month-btn');
    this.nextMonth.type = 'button';
    this.nextMonth.setAttribute('aria-label', 'Next month');
    this.nextMonth.appendChild(icon('chevron-right'));
    this.nextMonth.addEventListener('click', function () {
      self.moveMonth(1, false);
    });
    head.appendChild(this.prevMonth);
    head.appendChild(this.monthName);
    head.appendChild(this.nextMonth);
    cal.appendChild(head);
    var table = el('table', 'f-tr-grid');
    table.setAttribute('role', 'grid');
    table.setAttribute('aria-labelledby', id + '-month');
    var thead = el('thead');
    var tr = el('tr');
    WEEKDAYS.forEach(function (w, i) {
      var th = el('th', '', w);
      th.scope = 'col';
      th.setAttribute('abbr', WEEKDAYS_LONG[i]);
      tr.appendChild(th);
    });
    thead.appendChild(tr);
    table.appendChild(thead);
    this.days = el('tbody');
    table.appendChild(this.days);
    table.addEventListener('keydown', function (e) { self.gridKey(e); });
    table.addEventListener('mouseover', function (e) {
      var b = e.target.closest && e.target.closest('button[data-day]');
      if (b) self.preview(parseInt(b.dataset.day, 10));
    });
    table.addEventListener('mouseleave', function () { self.preview(null); });
    table.addEventListener('click', function (e) {
      var b = e.target.closest && e.target.closest('button[data-day]');
      if (b && b.getAttribute('aria-disabled') !== 'true') {
        self.pick(parseInt(b.dataset.day, 10));
      }
    });
    cal.appendChild(table);
    var help = el('p', 'f-tr-help',
                  'Pick a first and a last day. Arrows move, Page Up and ' +
                  'Page Down change the month, Enter picks.');
    help.id = id + '-help';
    table.setAttribute('aria-describedby', help.id);
    cal.appendChild(help);
    return cal;
  };

  // Whether a day (its midnight) may be picked.
  Picker.prototype.dayOk = function (day) {
    var now = nowS();
    if (day > now) return false;
    if (this.oldest > 0 && addDays(day, 1) <= this.oldest) return false;
    return true;
  };

  Picker.prototype.render = function () {
    var self = this;
    var p = partsOf(this.month);
    this.monthName.textContent = MONTHS_LONG[p.mo - 1] + ' ' + p.y;
    var now = nowS();
    var today = dayStart(now);
    var first = momentOf(p.y, p.mo, 1);
    var lead = partsOf(first).wd;
    this.days.textContent = '';
    var start = this.selStart;
    var end = this.selEnd !== null ? this.selEnd : this.hover;
    var lo = start;
    var hi = end;
    if (lo !== null && hi !== null && hi < lo) { var t = lo; lo = hi; hi = t; }
    if (hi === null) hi = lo;
    var nextMonth = momentOf(p.y, p.mo + 1, 1);
    this.prevMonth.disabled = this.oldest > 0 && first <= this.oldest;
    this.nextMonth.disabled = nextMonth > now;
    for (var w = 0; w < 6; w += 1) {
      var row = el('tr');
      for (var d = 0; d < 7; d += 1) {
        var day = momentOf(p.y, p.mo, 1 - lead + w * 7 + d);
        var td = el('td');
        td.setAttribute('role', 'gridcell');
        var q = partsOf(day);
        if (q.mo !== p.mo) {
          td.className = 'f-tr-out';
          row.appendChild(td);
          continue;
        }
        var b = el('button', 'f-tr-day', String(q.d));
        b.type = 'button';
        b.dataset.day = String(day);
        b.tabIndex = day === this.focusDay ? 0 : -1;
        b.setAttribute('aria-label', q.d + ' ' + MONTHS_LONG[q.mo - 1] + ' ' +
                       q.y + ', ' + WEEKDAYS_LONG[q.wd]);
        if (day === today) b.setAttribute('aria-current', 'date');
        if (!this.dayOk(day)) {
          b.setAttribute('aria-disabled', 'true');
          b.title = day > now ? 'In the future'
                              : (this.note || 'No data this far back');
        }
        // The selection: two caps and one band between; a single day
        // is a cap on both sides. While the last day is still to be
        // picked, the days to the pointer are a preview, drawn apart.
        var pending = this.selEnd === null && this.selStart !== null;
        var sLo = pending ? this.selStart : lo;
        var sHi = pending ? this.selStart : hi;
        if (sLo !== null && day >= sLo && day <= sHi) {
          td.setAttribute('aria-selected', 'true');
          b.dataset.sel = sLo === sHi ? 'only'
              : day === sLo ? 'start' : day === sHi ? 'end' : 'in';
          td.dataset.band = b.dataset.sel;
        } else if (pending && lo !== null && day >= lo && day <= hi) {
          b.dataset.preview = day === lo || day === hi ? 'end' : 'in';
        }
        td.appendChild(b);
        row.appendChild(td);
      }
      this.days.appendChild(row);
    }
    // No day of the month to focus: the first one that may be.
    if (!this.days.querySelector('button[tabindex="0"]')) {
      var any = this.days.querySelector('button[data-day]');
      if (any) any.tabIndex = 0;
    }
  };

  Picker.prototype.moveMonth = function (n, keepFocus) {
    var p = partsOf(this.month);
    this.month = momentOf(p.y, p.mo + n, 1);
    var f = partsOf(this.focusDay);
    var last = partsOf(momentOf(p.y, p.mo + n + 1, 0)).d;
    this.focusDay = momentOf(p.y, p.mo + n, Math.min(f.d, last));
    this.render();
    if (keepFocus) this.focusGrid();
  };

  Picker.prototype.focusGrid = function () {
    var b = this.days.querySelector('button[tabindex="0"]');
    if (b) b.focus();
  };

  Picker.prototype.gridKey = function (e) {
    var b = e.target.closest && e.target.closest('button[data-day]');
    if (!b) return;
    var day = parseInt(b.dataset.day, 10);
    var to = null;
    var p = partsOf(day);
    switch (e.key) {
      case 'ArrowLeft': to = addDays(day, -1); break;
      case 'ArrowRight': to = addDays(day, 1); break;
      case 'ArrowUp': to = addDays(day, -7); break;
      case 'ArrowDown': to = addDays(day, 7); break;
      case 'Home': to = addDays(day, -p.wd); break;
      case 'End': to = addDays(day, 6 - p.wd); break;
      case 'PageUp': to = momentOf(p.y, p.mo - 1, Math.min(
          p.d, partsOf(momentOf(p.y, p.mo, 0)).d)); break;
      case 'PageDown': to = momentOf(p.y, p.mo + 1, Math.min(
          p.d, partsOf(momentOf(p.y, p.mo + 2, 0)).d)); break;
      case 'Enter':
      case ' ':
        e.preventDefault();
        if (b.getAttribute('aria-disabled') !== 'true') this.pick(day);
        return;
      default: return;
    }
    e.preventDefault();
    this.focusDay = to;
    var q = partsOf(to);
    this.month = momentOf(q.y, q.mo, 1);
    if (this.selStart !== null && this.selEnd === null) this.hover = to;
    this.render();
    this.focusGrid();
  };

  Picker.prototype.preview = function (day) {
    if (this.selStart === null || this.selEnd !== null) return;
    if (day === this.hover) return;
    this.hover = day;
    this.render();
  };

  // A click (or Enter) on a day: the first day of a new range, or its
  // last.
  Picker.prototype.pick = function (day) {
    this.focusDay = day;
    if (this.selStart === null || this.selEnd !== null) {
      this.selStart = day;
      this.selEnd = null;
      this.hover = null;
      this.writeTimes(day, addDays(day, 1));
    } else {
      var a = Math.min(this.selStart, day);
      var b = Math.max(this.selStart, day);
      this.selStart = a;
      this.selEnd = b;
      this.hover = null;
      this.writeTimes(a, addDays(b, 1));
    }
    this.render();
    this.focusGrid();
    this.check();
  };

  // From and To for a range of whole days, to now when it ends later.
  Picker.prototype.writeTimes = function (since, until) {
    var now = nowS();
    var a = partsOf(since);
    var b;
    this.fromDate.value = a.y + '-' + two(a.mo) + '-' + two(a.d);
    this.fromTime.value = two(a.h) + ':' + two(a.mi);
    if (until >= now) {
      b = partsOf(now);
      this.toDate.value = b.y + '-' + two(b.mo) + '-' + two(b.d);
      this.toTime.value = two(b.h) + ':' + two(b.mi);
      this.toIsNow = true;
      return;
    }
    // Midnight that ends a day is that day's 24:00.
    b = partsOf(until - 1);
    this.toDate.value = b.y + '-' + two(b.mo) + '-' + two(b.d);
    var c = partsOf(until);
    this.toTime.value = c.h === 0 && c.mi === 0 && c.s === 0
        ? '24:00' : two(c.h) + ':' + two(c.mi);
    this.toIsNow = false;
  };

  // A date and a time from the fields, in the zone; null and why.
  function readMoment(date, time, what) {
    var d = /^(\d{4})-(\d{1,2})-(\d{1,2})$/.exec(date.trim());
    if (!d) return { why: what + ': the date is YYYY-MM-DD, like 2026-12-09' };
    var t = /^(\d{1,2}):(\d{2})(?::(\d{2}))?$/.exec(time.trim());
    if (!t) return { why: what + ': the time is HH:MM, 24 hours, like 14:30' };
    var y = +d[1], mo = +d[2], dd = +d[3], h = +t[1], mi = +t[2],
        s = +(t[3] || 0);
    var dim = new Date(Date.UTC(y, mo, 0)).getUTCDate();
    if (mo < 1 || mo > 12 || dd < 1 || dd > dim || y < 1970) {
      return { why: what + ': ' + date.trim() + ' is not a day there is' };
    }
    if (h > 24 || mi > 59 || s > 59 || (h === 24 && (mi || s))) {
      return { why: what + ': ' + time.trim() + ' is not a time of day, ' +
                    '00:00 to 24:00' };
    }
    return { at: momentOf(y, mo, dd, h, mi, s) };
  }

  // The From and To fields, judged: {since, until, to} or {why, field}.
  Picker.prototype.judge = function () {
    var now = nowS();
    var a = readMoment(this.fromDate.value, this.fromTime.value, 'From');
    if (a.why) return { why: a.why, field: this.fromDate };
    var b = readMoment(this.toDate.value, this.toTime.value, 'To');
    if (b.why) return { why: b.why, field: this.toDate };
    if (a.at >= b.at) {
      return { why: 'From must be before To', field: this.toTime };
    }
    // A minute of grace: To written as the current minute is now.
    if (b.at > now + 60) {
      return { why: 'To is in the future: nothing is there yet',
               field: this.toTime };
    }
    if (this.oldest > 0 && b.at <= this.oldest) {
      return { why: 'Nothing is kept that far back. ' + this.note,
               field: this.fromDate };
    }
    if (this.longest > 0 && b.at - a.at > this.longest) {
      return { why: 'At most ' + longDuration(this.longest) + ' at once',
               field: this.fromDate };
    }
    // To as the dialog wrote it for a live period, or the current
    // minute typed: now.
    var live = this.toIsNow === true ||
               (b.at >= now - 60 && this.toIsNow !== false);
    return { since: a.at, until: Math.min(b.at, now),
             to: live || b.at >= now ? 'now' : isoUtc(b.at) };
  };

  Picker.prototype.check = function () {
    var j = this.judge();
    [this.fromDate, this.fromTime, this.toDate, this.toTime].forEach(
        function (i) { i.removeAttribute('aria-invalid'); });
    if (j.why) {
      j.field.setAttribute('aria-invalid', 'true');
      j.field.setAttribute('aria-describedby', this.absMsg.id);
    }
    this.absMsg.textContent = j.why || '';
    this.absMsg.dataset.state = j.why ? 'bad' : '';
    return j;
  };

  // Typed into a field: the calendar shows what the fields say.
  Picker.prototype.typed = function () {
    var a = readMoment(this.fromDate.value, '00:00', 'From');
    var b = readMoment(this.toDate.value, '00:00', 'To');
    if (!a.why) {
      this.selStart = a.at;
      this.selEnd = b.why ? null : Math.max(a.at, b.at);
      var p = partsOf(this.selEnd !== null ? this.selEnd : a.at);
      this.month = momentOf(p.y, p.mo, 1);
      this.render();
    }
    if (this.absMsg.textContent) this.check();
  };

  Picker.prototype.applyAbsolute = function () {
    var j = this.check();
    if (j.why) {
      j.field.focus();
      return;
    }
    this.dlg.close();
    go(isoUtc(j.since), j.to);
  };

  // today, yesterday or a time of day (time_range.h reads them too), in
  // the zone: the start it names, or null.
  function dayPoint(text, now) {
    var s = String(text || '').trim().toLowerCase();
    var today = dayStart(now);
    if (s === 'today') return today;
    if (s === 'yesterday') return addDays(today, -1);
    var m = /^(\d{2}):(\d{2})(?::(\d{2}))?$/.exec(s);
    if (!m || +m[1] > 23 || +m[2] > 59 || +(m[3] || 0) > 59) return null;
    var p = partsOf(now);
    return momentOf(p.y, p.mo, p.d, +m[1], +m[2], +(m[3] || 0));
  }

  Picker.prototype.applyRelative = function () {
    var now = nowS();
    var at = dayPoint(this.relInput.value, now);
    if (at !== null && at < now) {
      this.dlg.close();
      go(isoUtc(at), 'now');
      return;
    }
    if (at !== null) {
      this.relMsg.textContent = this.relInput.value.trim() +
          ' is later than now: a start must be in the past';
      this.relMsg.dataset.state = 'bad';
      this.relInput.setAttribute('aria-invalid', 'true');
      this.relInput.focus();
      return;
    }
    var back = parseRelative(this.relInput.value);
    if (back === null) {
      this.relMsg.textContent = '“' + this.relInput.value.trim() +
          '” is not a length of time: a number and a unit, like ' +
          '3h, 2d, 90 min or last 1w, or today, yesterday, 14:30';
      this.relMsg.dataset.state = 'bad';
      this.relInput.setAttribute('aria-invalid', 'true');
      this.relInput.focus();
      return;
    }
    if (this.longest > 0 && back > this.longest) {
      back = this.longest;
    }
    this.dlg.close();
    go('now-' + durationToken(back), 'now');
  };

  Picker.prototype.open = function () {
    if (!this.dlg) this.makeDialog();
    var r = this.range;
    var now = nowS();
    this.toIsNow = r.live;
    this.selStart = dayStart(r.since);
    this.selEnd = dayStart(r.live ? now : r.until - 1);
    this.hover = null;
    this.focusDay = this.selEnd;
    var p = partsOf(this.selEnd);
    this.month = momentOf(p.y, p.mo, 1);
    var a = partsOf(r.since);
    var b = partsOf(r.until);
    this.fromDate.value = a.y + '-' + two(a.mo) + '-' + two(a.d);
    this.fromTime.value = clock(a);
    // A period that ends at a midnight ends its day at 24:00.
    if (!r.live && b.h === 0 && b.mi === 0 && b.s === 0) {
      b = partsOf(r.until - 1);
      b.h = 24;
      b.mi = 0;
      b.s = 0;
    }
    this.toDate.value = b.y + '-' + two(b.mo) + '-' + two(b.d);
    this.toTime.value = clock(b);
    this.relInput.value = '';
    this.relInput.removeAttribute('aria-invalid');
    this.relMsg.textContent = '';
    this.absMsg.textContent = '';
    this.zoneNote.textContent = 'Times in ' + zoneName(now);
    this.oldNote.textContent = this.oldest > 0 ? this.note : '';
    this.oldNote.hidden = !(this.oldest > 0 && this.note);
    this.fillRecent();
    this.fillDays();
    this.render();
    this.returnTo = doc.activeElement;
    this.place();
    this.dlg.showModal();
    // After the click that opened it has reached the document, where
    // console.js says every menu is closed.
    var trigger = this.trigger;
    var dlg = this.dlg;
    setTimeout(function () {
      if (dlg.open) trigger.setAttribute('aria-expanded', 'true');
    }, 0);
    doc.documentElement.dataset.timerangeOpen = 'true';
    // The first thing to choose: the range now chosen, else the first.
    var on = this.dlg.querySelector('.f-tr-choice[aria-pressed="true"]') ||
             this.dlg.querySelector('.f-tr-choice');
    if (on) on.focus();
  };

  // Under the trigger on a wide screen; a sheet from the bottom on a
  // phone (timerange.css).
  Picker.prototype.place = function () {
    var dlg = this.dlg;
    dlg.style.left = '';
    dlg.style.top = '';
    if (window.matchMedia('(max-width: 640px)').matches) return;
    var r = this.trigger.getBoundingClientRect();
    var w = Math.min(720, window.innerWidth - 16);
    var left = Math.max(8, Math.min(r.left, window.innerWidth - w - 8));
    dlg.style.left = left + 'px';
    dlg.style.top = Math.round(r.bottom + 6) + 'px';
  };

  Picker.prototype.close = function () {
    if (this.dlg && this.dlg.open) this.dlg.close();
  };

  Picker.prototype.closed = function () {
    this.trigger.setAttribute('aria-expanded', 'false');
    delete doc.documentElement.dataset.timerangeOpen;
    var back = this.returnTo && doc.contains(this.returnTo)
        ? this.returnTo : this.trigger;
    back.focus();
  };

  // ---- times to the millisecond ------------------------------------------

  // time[data-ms] (milliseconds since the epoch) is written HH:MM:SS.mmm
  // in the zone of every other time of the console, with the zone's
  // name after it where it has data-ms-named; [data-ms-zone] is that
  // name (a table's head). The Drops table and its inspector use them;
  // what the server wrote stays where there is no script.
  function renderMs(scope) {
    Array.prototype.forEach.call(scope.querySelectorAll('time[data-ms]'),
                                 function (t) {
      var ms = Number(t.dataset.ms);
      if (!(ms > 0)) return;
      var p = partsOf(Math.floor(ms / 1000));
      var text = two(p.h) + ':' + two(p.mi) + ':' + two(p.s) + '.' +
                 String(1000 + ms % 1000).slice(1);
      if (t.hasAttribute('data-ms-named')) {
        text += ' ' + zoneName(Math.floor(ms / 1000));
      }
      if (t.textContent !== text) t.textContent = text;
      t.setAttribute('datetime', new Date(ms).toISOString());
    });
    Array.prototype.forEach.call(scope.querySelectorAll('[data-ms-zone]'),
                                 function (z) {
      var name = zoneName(nowS());
      if (z.textContent !== name) z.textContent = name;
    });
  }

  function initMs() {
    renderMs(doc);
    new MutationObserver(function (records) {
      records.forEach(function (r) {
        Array.prototype.forEach.call(r.addedNodes, function (n) {
          if (n.nodeType === 1) renderMs(n.parentNode || n);
        });
      });
    }).observe(doc.body, { childList: true, subtree: true });
  }

  function init() {
    initMs();
    var made = [];
    if (!doc.querySelector('[data-timerange]')) return;
    Array.prototype.forEach.call(doc.querySelectorAll('[data-timerange]'),
                                 function (box) {
                                   if (box.dataset.timerangeReady) return;
                                   box.dataset.timerangeReady = 'true';
                                   made.push(new Picker(box));
                                 });
    window.FTimeRange.pickers = made;
    doc.documentElement.dataset.timerangeReady = 'true';
  }

  window.FTimeRange = {
    parseDuration: parseDuration,
    parseRelative: parseRelative,
    parsePoint: parsePoint,
    durationToken: durationToken,
    words: words,
    resolve: resolve,
    went: '',
    pickers: [],
  };

  // After console.js, whose preferences say which zone times are in.
  function start() {
    if (window.Console) { init(); return; }
    setTimeout(start, 20);
  }
  if (doc.readyState === 'loading') {
    doc.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }
})();
