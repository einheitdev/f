#!/usr/bin/env python3
"""End-to-end check of the dashboard in a real browser.

Drives a headless Chromium over the DevTools protocol against a running
einheit-f-ui: logs in, loads every page, fails on any JavaScript error
or failed request, checks the elements each page exists for, exercises
the keyboard and the inspector, and takes screenshots in both themes at
a desktop and a phone width.

It needs a dashboard that is already serving, a login for it, the
`websockets` package and a Chromium. It starts nothing but the browser
and stops only that, by pid.

  console_e2e.py --url http://127.0.0.1:8444 --user demo \
      --password-file pw.txt --shots /tmp/shots [--expect-drops]

`--expect-drops` also requires drop events to be arriving, which a box
whose policy records none cannot satisfy.
"""

import argparse
import base64
import collections
import itertools
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

from websockets.sync.client import connect

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import bounded  # noqa: E402  pylint: disable=wrong-import-position

# One frame from a browser: a full-page screenshot is a few megabytes;
# nothing a page says is larger than this.
MAX_FRAME = 64 * 1024 * 1024
# How long one command to a browser may go unanswered.
CALL_SECONDS = 90
# Whether the browsers are held by the run's memory scope (run_capped).
IN_SCOPE = True

def _browser_preexec():
  """A browser cannot start under the script's own address-space cap."""
  if not IN_SCOPE:
    bounded.lift_address_space()

DESKTOP = (1440, 900)
PHONE = (390, 844)

# Window sizes the layout must hold at: (name, CSS width, CSS height,
# device scale factor). A browser zoomed to 125% or 150% in a 1920
# pixel window is a narrower viewport at a higher scale factor.
LAYOUTS = [
    ("1920x1080", 1920, 1080, 1),
    ("1680x1050", 1680, 1050, 1),
    ("1280x800", 1280, 800, 1),
    ("1024x768", 1024, 768, 1),
    ("1920x1080-zoom125", 1536, 864, 1.25),
    ("1920x1080-zoom150", 1280, 720, 1.5),
    ("390x844", 390, 844, 1),
]

# What a layout may never do, found by measuring the page. Returns a
# list of sentences, empty when the page holds.
SHELL_AUDIT = r"""
(() => {
  const bad = [];
  const vw = window.innerWidth, vh = window.innerHeight;
  const name = (el) => {
    const label = el.getAttribute('aria-label') || el.dataset.cell ||
                  el.id || el.className.toString().split(' ')[0];
    return el.tagName.toLowerCase() + '[' + label + ']';
  };
  const shown = (el) => {
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0 &&
           getComputedStyle(el).visibility !== 'hidden';
  };
  // 1. Nothing scrolls sideways: not the document, not the page area.
  const doc = document.documentElement;
  if (doc.scrollWidth > vw + 1) {
    bad.push('the document is ' + doc.scrollWidth + 'px wide in a ' + vw +
             'px window');
  }
  for (const sel of ['.c-content', '.c-top', '.c-toolbar', '.c-status']) {
    const el = document.querySelector(sel);
    if (el && el.scrollWidth > el.clientWidth + 1) {
      bad.push(sel + ' is ' + el.scrollWidth + 'px wide in ' +
               el.clientWidth + 'px');
    }
  }
  // 2. The shell and every card and panel are inside the window.
  const inside = '.c-top > *, .c-top-right > *, .c-toolbar > *, ' +
                 '.c-cell, .c-panel, .c-legacy .card, .c-rail, ' +
                 '.c-auth-card, .c-auth-card input, ' +
                 '.c-auth-card .c-btn';
  for (const el of document.querySelectorAll(inside)) {
    if (!shown(el)) continue;
    const r = el.getBoundingClientRect();
    if (r.right > vw + 1 || r.left < -1) {
      bad.push(name(el) + ' reaches from ' + Math.round(r.left) + ' to ' +
               Math.round(r.right) + ' in a ' + vw + 'px window');
    }
  }
  // 3. No panel or card clips its content: what does not fit scrolls.
  for (const el of document.querySelectorAll(
           '.c-panel, .c-cell, .c-legacy .card')) {
    if (!shown(el)) continue;
    if (el.scrollHeight > el.clientHeight + 1) {
      bad.push(name(el) + ' clips its content: ' + el.scrollHeight +
               'px in ' + el.clientHeight + 'px');
    }
  }
  for (const el of document.querySelectorAll('.c-panel-body')) {
    if (!shown(el)) continue;
    const oy = getComputedStyle(el).overflowY;
    const scrolls = oy === 'auto' || oy === 'scroll';
    const inner = el.querySelector('.c-scroll');
    if (el.scrollHeight > el.clientHeight + 1 && !scrolls && !inner) {
      bad.push('a panel body clips ' + el.scrollHeight + 'px in ' +
               el.clientHeight + 'px without scrolling');
    }
    // A body squeezed to a sliver shows nothing, scrollbar or not: one
    // that scrolls must still show three rows of what it holds.
    if (el.clientHeight < Math.min(78, el.scrollHeight - 1)) {
      bad.push('a panel body of ' + name(el.parentElement) + ' is ' +
               el.clientHeight + 'px high');
    }
  }
  // 4. Nothing lies over a panel's title bar or a card.
  for (const el of document.querySelectorAll('.c-panel-head, .c-cell')) {
    if (!shown(el)) continue;
    const r = el.getBoundingClientRect();
    if (r.top < 0 || r.bottom > vh || r.left < 0 || r.right > vw) continue;
    // Scrolled out of the page area is hidden, not covered.
    const page = (el.closest('.c-content') || document.body)
        .getBoundingClientRect();
    if (r.top < page.top || r.bottom > page.bottom) continue;
    for (const fx of [0.15, 0.5, 0.85]) {
      const top = document.elementFromPoint(r.left + r.width * fx,
                                            r.top + r.height / 2);
      if (top && !el.contains(top) && !top.contains(el)) {
        bad.push(name(top) + ' "' + top.textContent.trim().slice(0, 24) +
                 '" lies over ' + name(el));
        break;
      }
    }
  }
  // 5. What is for screen readers only takes no room and shows nothing.
  for (const el of document.querySelectorAll('.c-sr')) {
    const r = el.getBoundingClientRect();
    if (r.width > 1.5 || r.height > 1.5) {
      bad.push('a screen-reader-only block is ' + Math.round(r.width) +
               'x' + Math.round(r.height) + ' and visible');
    }
  }
  // 5b. A column is wide enough to read its own heading.
  for (const th of document.querySelectorAll('.c-table th')) {
    if (!shown(th)) continue;
    if (th.scrollWidth > th.clientWidth + 1) {
      bad.push('the column "' + th.textContent.trim() + '" of ' +
               name(th.closest('.c-panel') || th) +
               ' is too narrow for its heading');
    }
  }
  // 5c. The status bar says whole words.
  for (const el of document.querySelectorAll('.c-status-item')) {
    if (!shown(el)) continue;
    const r = el.getBoundingClientRect();
    if (r.right > vw + 1) {
      bad.push('the status bar item "' + el.textContent.trim() +
               '" runs off the window');
    }
  }
  // 5d. A button's words can be read: not the colour of the button.
  for (const el of document.querySelectorAll('.c-btn, .c-word, .c-tab')) {
    if (!shown(el) || !el.textContent.trim()) continue;
    const cs = getComputedStyle(el);
    if (cs.color === cs.backgroundColor) {
      bad.push('the words of ' + name(el) + ' "' +
               el.textContent.trim().slice(0, 20) +
               '" are the colour of their background');
    }
  }
  // 6. No text paints outside the panel or card it belongs to.
  const walker = document.createTreeWalker(
      document.querySelector('.c-main') || document.body,
      NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    if (!n.textContent.trim()) continue;
    const host = n.parentElement.closest('.c-panel, .c-cell');
    if (!host || n.parentElement.closest('.c-sr')) continue;
    const range = document.createRange();
    range.selectNodeContents(n);
    const r = range.getBoundingClientRect();
    const h = host.getBoundingClientRect();
    if (r.width === 0 || r.height === 0) continue;
    // Scrolled-away rows are clipped by their scroller, which is fine.
    if (n.parentElement.closest('.c-scroll, .c-panel-body, .c-code')) {
      if (r.left >= h.left - 1 && r.right <= h.right + 1) continue;
    }
    if (r.left < h.left - 1 || r.right > h.right + 1 ||
        r.top < h.top - 1 || r.bottom > h.bottom + 1) {
      const clipped = (() => {
        for (let p = n.parentElement; p && p !== host.parentElement;
             p = p.parentElement) {
          const cs = getComputedStyle(p);
          if (cs.overflowX !== 'visible' || cs.overflowY !== 'visible') {
            return true;
          }
        }
        return false;
      })();
      if (!clipped) {
        bad.push('text "' + n.textContent.trim().slice(0, 30) +
                 '" paints outside ' + name(host));
      }
    }
  }
  // 7. A state is a word, never a pill, and every button says what it
  // is: by its words or by a name.
  if (document.querySelector('.c-pill, .c-pill-solid')) {
    bad.push('an element still has the pill class');
  }
  for (const el of document.querySelectorAll(
           '.c-app button, .c-app a[role="button"], .c-app a.c-btn, ' +
           '.c-app a.c-ibtn')) {
    if (!shown(el)) continue;
    const said = el.textContent.trim() || el.getAttribute('aria-label') ||
                 el.getAttribute('aria-labelledby');
    if (!said) {
      bad.push(name(el) + ' is a button with no words and no aria-label');
    }
  }
  return bad;
})()
"""

# How the controls of a page stand, found by measuring them. Returns
# {bad: sentences, heads: [...], feet: [...]}: `heads` is the size of
# every button in a panel's title bar and `feet` that of every sheet's
# footer, for comparing one page with another.
#
#  a. A button's content (its icon and its words) is in the middle of
#     the button: within 1 px vertically, and with the same room on
#     both sides within 2 px. Its icon is as readable as its words.
#  b. In a row of a form the names stand on one line and the controls
#     on one line, with one height.
#  c. The buttons in a panel's title bar have one size; so have a
#     sheet's footer and its buttons.
#  d. An action row keeps the standard inset (--c-pad, --c-pad-y)
#     between its buttons and the border of what holds it, and the
#     panel it is in does not scroll it under its own edge.
POLISH_AUDIT = r"""
(() => {
  const bad = [];
  const heads = [];
  const feet = [];
  const shown = (el) => {
    const r = el.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) return false;
    if (getComputedStyle(el).visibility === 'hidden') return false;
    return !el.checkVisibility || el.checkVisibility();
  };
  const said = (el) => {
    const words = (el.getAttribute('aria-label') ||
                   el.textContent.trim().replace(/\s+/g, ' ') ||
                   el.id || el.className.toString()).slice(0, 32);
    return el.tagName.toLowerCase() + ' "' + words + '"';
  };
  const px = (v) => Math.round(v * 10) / 10;
  // What can be seen of an element: what its scrolling ancestors leave.
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    let top = r.top, bottom = r.bottom, left = r.left, right = r.right;
    for (let p = el.parentElement; p; p = p.parentElement) {
      const cs = getComputedStyle(p);
      if (cs.overflowX === 'visible' && cs.overflowY === 'visible') continue;
      const q = p.getBoundingClientRect();
      top = Math.max(top, q.top); bottom = Math.min(bottom, q.bottom);
      left = Math.max(left, q.left); right = Math.min(right, q.right);
    }
    if (bottom <= top || right <= left) return 'none';
    return (top > r.top + 0.5 || bottom < r.bottom - 0.5 ||
            left > r.left + 0.5 || right < r.right - 0.5) ? 'part' : 'all';
  };
  // The box of what a button holds: its words and its icons.
  const content = (el) => {
    let box = null;
    const add = (r) => {
      if (!r || r.width <= 0 || r.height <= 0) return;
      box = box ? {left: Math.min(box.left, r.left),
                   right: Math.max(box.right, r.right),
                   top: Math.min(box.top, r.top),
                   bottom: Math.max(box.bottom, r.bottom)}
                : {left: r.left, right: r.right, top: r.top,
                   bottom: r.bottom};
    };
    for (const n of el.childNodes) {
      if (n.nodeType === Node.TEXT_NODE) {
        if (!n.textContent.trim()) continue;
        const range = document.createRange();
        range.selectNodeContents(n);
        add(range.getBoundingClientRect());
      } else if (n.nodeType === Node.ELEMENT_NODE) {
        const cs = getComputedStyle(n);
        if (cs.position === 'absolute' || cs.position === 'fixed') continue;
        if (cs.display === 'none') continue;
        add(n.getBoundingClientRect());
      }
    }
    return box;
  };
  const lum = (c) => {
    const m = c.match(/[\d.]+/g);
    if (!m) return null;
    const f = (v) => { v /= 255;
      return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
    return {l: 0.2126 * f(+m[0]) + 0.7152 * f(+m[1]) + 0.0722 * f(+m[2]),
            a: m.length > 3 ? +m[3] : 1};
  };
  const ground = (el) => {
    for (let p = el; p; p = p.parentElement) {
      const g = lum(getComputedStyle(p).backgroundColor);
      if (g && g.a > 0.5) return g.l;
    }
    return null;
  };
  // a. Buttons. One that is a field (a picker shows its value at the
  // start and its mark at the end), a row of a menu or of the rail, a
  // column heading and a tab are laid out as what they are.
  const fieldlike = '.c-picker-btn, .c-picker-opt, .c-menu-item, ' +
      '.c-rail-item, .c-rail-sub, .c-tab, th button, .c-cmd-box, ' +
      '.c-node, .c-avatar, .c-chip button, .cm-editor button';
  for (const el of document.querySelectorAll(
           'button, a.c-btn, a.c-ibtn, label.c-btn')) {
    if (!shown(el) || el.matches(fieldlike) ||
        el.closest('.cm-editor, .c-picker-pop')) continue;
    if (visible(el) !== 'all') continue;
    const box = content(el);
    if (!box) continue;
    const r = el.getBoundingClientRect();
    const above = box.top - r.top, below = r.bottom - box.bottom;
    const before = box.left - r.left, after = r.right - box.right;
    if (Math.abs(above - below) > 2) {
      bad.push('the content of ' + said(el) + ' is not in the middle of ' +
               'the button: ' + px(above) + 'px above it, ' + px(below) +
               'px below');
    }
    if (Math.abs(before - after) > 2) {
      bad.push('the content of ' + said(el) + ' has ' + px(before) +
               'px before it and ' + px(after) + 'px after it');
    }
    if (el.matches('.c-btn')) {
      const g = ground(el);
      const words = lum(getComputedStyle(el).color);
      for (const ic of el.querySelectorAll(':scope > svg.c-ic')) {
        const i = lum(getComputedStyle(ic).color);
        if (g === null || !i || !words) continue;
        const ratio = (a, b) => (Math.max(a, b) + 0.05) /
                                (Math.min(a, b) + 0.05);
        if (ratio(i.l, g) < Math.min(3, ratio(words.l, g) - 0.01)) {
          bad.push('the icon of ' + said(el) + ' is fainter than its ' +
                   'words: ' + px(ratio(i.l, g)) + ' to 1 on its ground');
        }
      }
    }
  }
  // b. Rows of a form.
  const control = 'input:not([type="hidden"]):not([type="checkbox"])' +
      ':not([type="radio"]):not([type="file"]), select, textarea, ' +
      '.c-picker-btn';
  for (const fields of document.querySelectorAll('.c-fields')) {
    const rows = new Map();
    for (const fld of fields.querySelectorAll(':scope > .c-fld')) {
      if (!shown(fld)) continue;
      const key = Math.round(fld.getBoundingClientRect().top);
      let row = null;
      for (const [k, v] of rows) if (Math.abs(k - key) <= 1) row = v;
      if (!row) { row = []; rows.set(key, row); }
      row.push(fld);
    }
    for (const row of rows.values()) {
      if (row.length < 2) continue;
      const first = (fld, sel) => {
        for (const el of fld.querySelectorAll(sel)) if (shown(el)) return el;
        return null;
      };
      const names = row.map((f) => first(f, ':scope > span'))
          .filter(Boolean).map((e) => e.getBoundingClientRect());
      const ctls = row.map((f) => first(f, control)).filter(Boolean);
      const boxes = ctls.map((e) => e.getBoundingClientRect());
      const spread = (list, key) => list.length
          ? Math.max(...list.map((r) => r[key])) -
            Math.min(...list.map((r) => r[key])) : 0;
      const what = '"' + row.map((f) => (f.querySelector(':scope > span') ||
          f).textContent.trim().slice(0, 18)).join('", "') + '"';
      if (spread(names, 'top') > 1 || spread(names, 'height') > 1) {
        bad.push('the names of the row ' + what + ' do not stand on one ' +
                 'line: tops ' + names.map((r) => px(r.top)).join(', ') +
                 ', heights ' + names.map((r) => px(r.height)).join(', '));
      }
      if (spread(boxes, 'top') > 1) {
        bad.push('the controls of the row ' + what + ' do not stand on ' +
                 'one line: tops ' + boxes.map((r) => px(r.top)).join(', '));
      }
      const high = boxes.filter((r, i) => ctls[i].tagName !== 'TEXTAREA');
      if (spread(high, 'height') > 1) {
        bad.push('the controls of the row ' + what + ' differ in height: ' +
                 high.map((r) => px(r.height)).join(', '));
      }
    }
  }
  // c. Title-bar buttons and sheet footers.
  const face = (el) => {
    const cs = getComputedStyle(el);
    return px(el.getBoundingClientRect().height) + 'px high, ' +
           cs.fontSize + ' ' + cs.fontWeight;
  };
  for (const head of document.querySelectorAll('.c-panel-head')) {
    if (!shown(head)) continue;
    for (const el of head.querySelectorAll('.c-btn')) {
      if (shown(el) && !heads.includes(face(el))) heads.push(face(el));
    }
  }
  if (heads.length > 1) {
    bad.push('the buttons in the title bars of this page differ: ' +
             heads.join(' / '));
  }
  for (const foot of document.querySelectorAll('.c-sheet-foot')) {
    if (!shown(foot)) continue;
    const cs = getComputedStyle(foot);
    const faces = [];
    for (const el of foot.querySelectorAll('.c-btn')) {
      if (shown(el) && !faces.includes(face(el))) faces.push(face(el));
    }
    if (faces.length > 1) {
      bad.push('the buttons of a sheet\'s footer differ: ' +
               faces.join(' / '));
    }
    const sig = 'padding ' + cs.padding + ', buttons ' + faces.join(' / ');
    if (!feet.includes(sig)) feet.push(sig);
  }
  // d. Action rows.
  const root = getComputedStyle(document.documentElement);
  const padX = parseFloat(root.getPropertyValue('--c-pad')) || 12;
  const padY = parseFloat(root.getPropertyValue('--c-pad-y')) || 8;
  const holder = '.c-panel, .c-sheet, .c-dialog, .c-auth-card, ' +
                 '.c-sheet-foot, .c-banner-box';
  for (const row of document.querySelectorAll(
           '.c-form-actions, .c-sheet-foot, .c-dialog-actions')) {
    if (!shown(row)) continue;
    // A panel whose body is one form; a dock that lists several
    // things and their forms scrolls, as any list does.
    const body = row.closest('.c-panel-body');
    if (body && body.querySelector(':scope > form') &&
        body.scrollHeight > body.clientHeight + 1 &&
        getComputedStyle(body).overflowY !== 'visible') {
      bad.push('the panel ' + said(body.parentElement).slice(0, 40) +
               ' scrolls the form its buttons are in (' +
               body.scrollHeight + 'px in ' + body.clientHeight + 'px)');
    }
    for (const el of row.querySelectorAll('.c-btn')) {
      if (!shown(el) || visible(el) !== 'all') continue;
      const r = el.getBoundingClientRect();
      const host = row.matches('.c-sheet-foot') ? row : row.closest(holder);
      if (!host) continue;
      const h = host.getBoundingClientRect();
      const gaps = {left: r.left - h.left, right: h.right - r.right,
                    top: r.top - h.top, bottom: h.bottom - r.bottom};
      for (const side of ['left', 'right']) {
        if (gaps[side] < padX - 1) {
          bad.push(said(el) + ' is ' + px(gaps[side]) + 'px from the ' +
                   side + ' border of what holds it: less than ' + padX);
        }
      }
      for (const side of ['top', 'bottom']) {
        if (gaps[side] < padY - 1) {
          bad.push(said(el) + ' is ' + px(gaps[side]) + 'px from the ' +
                   side + ' border of what holds it: less than ' + padY);
        }
      }
    }
  }
  return {bad: bad, heads: heads, feet: feet};
})()
"""

# Both, as one list of sentences: wherever a page's layout is audited,
# its controls are measured as well.
LAYOUT_AUDIT = ("(() => { const shell = " + SHELL_AUDIT.strip() +
                "; const polish = " + POLISH_AUDIT.strip() +
                "; return shell.concat(polish.bad); })()")

# History's facts of a change (#chg-cmeta): every term and value is
# inside the grid and no word of it is broken over two lines. A word
# split by the line box is two client rects of one range. Returns
# sentences, empty when it holds.
META_AUDIT = r"""
(() => {
  const bad = [];
  const grid = document.querySelector('#chg-cmeta');
  if (!grid) return ['there is no #chg-cmeta'];
  const g = grid.getBoundingClientRect();
  for (const el of grid.querySelectorAll('dt, dd')) {
    const r = el.getBoundingClientRect();
    const what = el.tagName.toLowerCase() + ' "' +
                 el.textContent.trim().slice(0, 40) + '"';
    if (r.left < g.left - 1 || r.right > g.right + 1) {
      bad.push(what + ' reaches outside the grid');
    }
    if (el.scrollWidth > el.clientWidth + 1) {
      bad.push(what + ' is ' + el.scrollWidth + 'px wide in ' +
               el.clientWidth + 'px');
    }
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      const s = n.textContent;
      for (const m of s.matchAll(/\S+/g)) {
        const range = document.createRange();
        range.setStart(n, m.index);
        range.setEnd(n, m.index + m[0].length);
        const lines = new Set(Array.from(range.getClientRects())
            .filter(q => q.width > 0).map(q => Math.round(q.top)));
        if (lines.size > 1) {
          bad.push('the word "' + m[0] + '" of ' + what +
                   ' is broken over ' + lines.size + ' lines');
        }
      }
    }
  }
  return bad;
})()
"""

# The rule list may never cut a rule: no cell narrower than its text,
# no ellipsis in effect, nothing outside its panel, and the document
# does not scroll sideways. Returns sentences, empty when it holds.
RULES_AUDIT = r"""
(() => {
  const bad = [];
  const list = document.querySelector('#rules-table');
  if (!list) return ['there is no rule list'];
  const rows = list.querySelectorAll('tr[data-row]');
  if (!rows.length) bad.push('the rule list has no rows');
  if (document.documentElement.scrollWidth > window.innerWidth + 1) {
    bad.push('the document scrolls sideways');
  }
  if (list.scrollWidth > list.clientWidth + 1) {
    bad.push('the rule list scrolls sideways: ' + list.scrollWidth +
             ' in ' + list.clientWidth);
  }
  const box = list.getBoundingClientRect();
  for (const row of rows) {
    const n = row.dataset.row;
    for (const el of [row, ...row.querySelectorAll('*')]) {
      const cs = getComputedStyle(el);
      if (cs.display === 'none') continue;
      if (cs.textOverflow === 'ellipsis') {
        bad.push('rule ' + n + ': ' + el.className + ' ends in an ellipsis');
      }
      if (el.tagName === 'TD' && el.scrollWidth > el.clientWidth + 1) {
        bad.push('rule ' + n + ': the cell ' + el.className + ' is ' +
                 el.clientWidth + 'px for ' + el.scrollWidth + 'px of text');
      }
      const r = el.getBoundingClientRect();
      if (r.width && (r.left < box.left - 1 || r.right > box.right + 1)) {
        bad.push('rule ' + n + ': ' + el.className + ' is outside the list');
      }
    }
    // Its text is all there: a statement is not cut by the page.
    const raw = row.querySelector('.c-rule-raw code');
    if (raw && raw.textContent !== row.dataset.text) {
      bad.push('rule ' + n + ' does not show its whole statement');
    }
  }
  return bad;
})()
"""

# On Policy, Tables: a row's button never lies over the row's text, and
# no cell of the list or of "Used by" is narrower than what it says.
TABLES_AUDIT = r"""
(() => {
  const bad = [];
  const hit = (a, b) => a.left < b.right - 1 && b.left < a.right - 1 &&
                        a.top < b.bottom - 1 && b.top < a.bottom - 1;
  for (const row of document.querySelectorAll('#tables-list tr[data-table]')) {
    const texts = [];
    const walker = document.createTreeWalker(row, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      if (!n.textContent.trim() || n.parentElement.closest('.c-btn')) continue;
      const range = document.createRange();
      range.selectNodeContents(n);
      texts.push(range.getBoundingClientRect());
    }
    for (const btn of row.querySelectorAll('.c-btn, .c-ibtn')) {
      const r = btn.getBoundingClientRect();
      if (texts.some((t) => t.width && hit(r, t))) {
        bad.push('the button "' + btn.textContent.trim() + '" of table ' +
                 row.dataset.table + ' lies over text of its row');
      }
    }
  }
  for (const td of document.querySelectorAll(
           '#tables-list td, #tables-list th, #table-refs td, ' +
           '#table-refs th')) {
    if (td.scrollWidth > td.clientWidth + 1) {
      bad.push('a cell "' + td.textContent.trim().slice(0, 24) +
               '" is cut: ' + td.clientWidth + 'px for ' + td.scrollWidth);
    }
  }
  if (document.documentElement.scrollWidth > window.innerWidth + 1) {
    bad.push('the document scrolls sideways');
  }
  return bad;
})()
"""

class Browser:
  """One headless Chromium tab, spoken to over the DevTools protocol."""

  def __init__(self, chromium):
    self._profile = tempfile.mkdtemp(prefix="console-e2e-")
    self._proc = subprocess.Popen(
        [chromium, "--headless=new", "--no-sandbox", "--disable-gpu",
         "--hide-scrollbars", "--remote-debugging-port=0",
         f"--user-data-dir={self._profile}", "about:blank"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        preexec_fn=_browser_preexec)
    port_file = pathlib.Path(self._profile) / "DevToolsActivePort"
    deadline = time.time() + 20
    while not port_file.exists():
      if time.time() > deadline:
        self.close()
        raise RuntimeError("Chromium did not open its DevTools port")
      time.sleep(0.1)
    port = port_file.read_text().split()[0]
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json") as r:
      tabs = json.load(r)
    page = next(t for t in tabs if t["type"] == "page")
    self._ws = connect(page["webSocketDebuggerUrl"], max_size=MAX_FRAME,
                       ping_interval=None)
    self._ids = itertools.count(1)
    self._held = False
    self.errors = []
    self.dialogs = []
    for domain in ("Page", "Runtime", "Network", "Log"):
      self.call(f"{domain}.enable")

  def close(self):
    """Stop the browser this object started, and only that one."""
    NATIVE_DIALOGS.extend(self.dialogs)
    self.dialogs = []
    try:
      self._ws.close()
    except Exception:  # pylint: disable=broad-except
      pass
    self._proc.terminate()
    try:
      self._proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
      self._proc.kill()
    shutil.rmtree(self._profile, ignore_errors=True)

  def _note(self, msg):
    """Keep what a page must never do: throw, log an error, fail a fetch."""
    method = msg.get("method")
    p = msg.get("params", {})
    if method == "Page.javascriptDialogOpening":
      # The browser's own confirm, prompt, alert or "leave this page?".
      # The console has none: every one is kept and fails the run. It
      # is dismissed so the run can go on and report the rest.
      bounded.keep(self.dialogs,
                   f"{p.get('type')}: {p.get('message')!r} on "
                   f"{p.get('url')}", what="native dialogs")
      self._ws.send(json.dumps({"id": next(self._ids),
                                "method": "Page.handleJavaScriptDialog",
                                "params": {"accept": False}}))
      return
    if method == "Runtime.exceptionThrown":
      d = p["exceptionDetails"]
      text = d.get("exception", {}).get("description") or d.get("text")
      bounded.keep(self.errors, f"exception: {text}")
    elif method == "Runtime.consoleAPICalled" and p["type"] == "error":
      args = " ".join(str(a.get("value", a.get("description", "")))
                      for a in p["args"])
      bounded.keep(self.errors, f"console.error: {args}")
    elif method == "Log.entryAdded" and p["entry"]["level"] == "error":
      e = p["entry"]
      bounded.keep(self.errors, f"log: {e.get('text')} {e.get('url', '')}")
    elif method == "Network.responseReceived":
      r = p["response"]
      if r["status"] >= 400:
        bounded.keep(self.errors, f"HTTP {r['status']} {r['url']}")
    elif method == "Network.loadingFailed" and not p.get("canceled"):
      bounded.keep(self.errors, f"request failed: {p.get('errorText')}")

  def call(self, method, **params):
    """Send one command and return its result."""
    msg_id = next(self._ids)
    self._ws.send(json.dumps({"id": msg_id, "method": method,
                              "params": params}))
    deadline = bounded.Deadline(CALL_SECONDS, f"the answer to {method}")
    while True:
      # A page that keeps talking and never answers ends here.
      deadline.check()
      msg = json.loads(self._ws.recv(timeout=30))
      if msg.get("id") == msg_id:
        if "error" in msg:
          raise RuntimeError(f"{method}: {msg['error']}")
        return msg.get("result", {})
      self._note(msg)

  def pump(self, seconds):
    """Let the page run, collecting what it reports."""
    end = time.time() + seconds
    while time.time() < end:
      try:
        self._note(json.loads(self._ws.recv(timeout=0.1)))
      except TimeoutError:
        pass

  def js(self, expression):
    """Evaluate JavaScript in the page and return its value."""
    r = self.call("Runtime.evaluate", expression=expression,
                  returnByValue=True, awaitPromise=True)
    if "exceptionDetails" in r:
      raise RuntimeError(
          f"js failed: {bounded.bounded_text(expression, 300)}: "
          f"{bounded.bounded_text(r['exceptionDetails'])}")
    return r["result"].get("value")

  def wait(self, expression, what, seconds=10):
    """Wait until a JavaScript expression is truthy.

    Between two pages a browser has, for a moment, a document with
    nothing in it: an expression that cannot be evaluated then is not
    true yet. If it still cannot be when the time is up, that is said.
    """
    end = time.time() + seconds
    last = ""
    while time.time() < end:
      try:
        if self.js(expression):
          return
        last = ""
      except RuntimeError as e:
        last = f" ({bounded.bounded_text(str(e), 300)})"
      self.pump(0.15)
    raise AssertionError(f"timed out waiting for {what}{last}")

  def goto(self, url, ready=True):
    """Navigate, and wait for the console to have wired itself up."""
    self.call("Page.navigate", url=url)
    self.wait("document.readyState === 'complete'", f"{url} to load")
    if ready:
      self.wait("document.documentElement.dataset.consoleReady === 'true'",
                f"console.js on {url}")

  def size(self, width, height, scale=1):
    self.call("Emulation.setDeviceMetricsOverride", width=width,
              height=height, deviceScaleFactor=scale, mobile=width < 600)

  def key(self, key, code=None, ctrl=False):
    """Press and release one key."""
    text = key if len(key) == 1 and not ctrl else ""
    # Enter types a carriage return: without it a form is not submitted.
    if key == "Enter":
      text = "\r"
    base = {"key": key, "code": code or key,
            "modifiers": 2 if ctrl else 0}
    vk = {"Enter": 13, "Escape": 27, "Tab": 9}.get(key)
    if vk:
      base["windowsVirtualKeyCode"] = vk
    self.call("Input.dispatchKeyEvent", type="keyDown", text=text, **base)
    self.call("Input.dispatchKeyEvent", type="keyUp", **base)

  def mouse(self, kind, x, y):
    """Press, move or release the left mouse button at a point."""
    event = {"down": "mousePressed", "move": "mouseMoved",
             "up": "mouseReleased"}[kind]
    self.call("Input.dispatchMouseEvent", type=event, x=x, y=y,
              button="none" if kind == "move" and not self._held else "left",
              buttons=0 if kind == "up" or (
                  kind == "move" and not self._held) else 1,
              clickCount=0 if kind == "move" else 1)
    self._held = kind == "down" or (kind == "move" and self._held)

  def click(self, x, y, shift=False):
    """A real click at a point, with Shift held or not."""
    for kind in ("mousePressed", "mouseReleased"):
      self.call("Input.dispatchMouseEvent", type=kind, x=x, y=y,
                button="left", buttons=1 if kind == "mousePressed" else 0,
                clickCount=1, modifiers=8 if shift else 0)

  def own_focus(self):
    """Act as a window that has the system's focus.

    A headless tab does not: focus() then moves activeElement and fires
    no focus, blur or focusout, and a field that judges itself when it
    is left is never judged.
    """
    self.call("Emulation.setFocusEmulationEnabled", enabled=True)

  def set_files(self, selector, paths):
    """Choose files in a file input, as its dialog would."""
    root = self.call("DOM.getDocument")["root"]["nodeId"]
    node = self.call("DOM.querySelector", nodeId=root,
                     selector=selector)["nodeId"]
    self.call("DOM.setFileInputFiles", files=paths, nodeId=node)

  def shot(self, path):
    data = self.call("Page.captureScreenshot", format="png")["data"]
    pathlib.Path(path).write_bytes(base64.b64decode(data))

class Firefox:
  """A headless Firefox tab, spoken to over WebDriver BiDi.

  Enough of `Browser` for the layout checks: Firefox lays out tables,
  captions and flex rows by its own reading of the rules, and a page
  that holds in Chromium has broken in it.
  """

  def __init__(self, firefox):
    self._profile = tempfile.mkdtemp(prefix="console-e2e-ff-")
    self._proc = subprocess.Popen(
        [firefox, "--headless", "--no-remote", "--profile", self._profile,
         "--remote-debugging-port", "0", "about:blank"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        preexec_fn=_browser_preexec)
    url = None
    deadline = time.time() + 60
    read = 0
    while time.time() < deadline and read < 10000:
      line = self._proc.stderr.readline()
      read += 1
      if "WebDriver BiDi listening on" in line:
        url = line.rsplit(" ", 1)[1].strip()
        break
      if not line and self._proc.poll() is not None:
        break
    if not url:
      self.close()
      raise RuntimeError("Firefox did not open its BiDi port")
    # Firefox goes on writing to stderr (a warning for every password
    # field on an http page, among others). A pipe nobody reads fills,
    # and then Firefox blocks on its next write and every page hangs.
    self.stderr_tail = collections.deque(maxlen=50)
    threading.Thread(target=self._drain, daemon=True).start()
    self._ws = connect(url + "/session", max_size=MAX_FRAME,
                       ping_interval=None)
    self._ids = itertools.count(1)
    self.errors = []
    self.dialogs = []
    self.call("session.new", capabilities={})
    self.call("session.subscribe",
              events=["browsingContext.userPromptOpened"])
    tree = self.call("browsingContext.getTree")
    self._ctx = tree["contexts"][0]["context"]

  def _drain(self):
    """Read Firefox's stderr to its end, keeping the last lines."""
    for line in self._proc.stderr:
      self.stderr_tail.append(line.rstrip())

  def close(self):
    """Stop the browser this object started, and only that one."""
    NATIVE_DIALOGS.extend(self.dialogs)
    self.dialogs = []
    try:
      self._ws.close()
    except Exception:  # pylint: disable=broad-except
      pass
    self._proc.terminate()
    try:
      self._proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
      self._proc.kill()
    shutil.rmtree(self._profile, ignore_errors=True)

  def call(self, method, **params):
    """Send one command and return its result."""
    msg_id = next(self._ids)
    self._ws.send(json.dumps({"id": msg_id, "method": method,
                              "params": params}))
    deadline = bounded.Deadline(CALL_SECONDS, f"the answer to {method}")
    while True:
      deadline.check()
      msg = json.loads(self._ws.recv(timeout=60))
      if msg.get("method") == "browsingContext.userPromptOpened":
        p = msg.get("params", {})
        bounded.keep(self.dialogs,
                     f"{p.get('type')}: {p.get('message')!r}",
                     what="native dialogs")
        continue
      if msg.get("id") == msg_id:
        if msg.get("type") == "error":
          raise RuntimeError(f"{method}: {msg.get('message')}")
        return msg.get("result", {})

  def pump(self, seconds):
    time.sleep(seconds)

  def js(self, expression):
    """Evaluate JavaScript in the page and return its value."""
    # A promise is awaited and its value returned, as Browser.js does.
    r = self.call("script.evaluate",
                  expression="Promise.resolve(eval("
                             f"{json.dumps(expression)}))"
                             ".then(v => JSON.stringify(v))",
                  target={"context": self._ctx}, awaitPromise=True)
    if r.get("type") != "success":
      raise RuntimeError(f"js failed: {expression}: {r}")
    value = r["result"].get("value")
    return None if value is None else json.loads(value)

  def wait(self, expression, what, seconds=15):
    end = time.time() + seconds
    last = ""
    while time.time() < end:
      try:
        if self.js(expression):
          return
        last = ""
      except RuntimeError as e:
        # A page between two documents: see Browser.wait.
        last = f" ({bounded.bounded_text(str(e), 300)})"
      time.sleep(0.15)
    raise AssertionError(f"timed out waiting for {what}{last}")

  def goto(self, url, ready=True):
    self.call("browsingContext.navigate", context=self._ctx, url=url,
              wait="complete")
    if ready:
      self.wait("document.documentElement.dataset.consoleReady === 'true'",
                f"console.js on {url}")

  def size(self, width, height, scale=1):
    self.call("browsingContext.setViewport", context=self._ctx,
              viewport={"width": width, "height": height},
              devicePixelRatio=scale)

  def key(self, key, code=None, ctrl=False):
    """Dispatch a key to the page (enough for j, Enter and Escape)."""
    del code, ctrl
    self.js(f"document.dispatchEvent(new KeyboardEvent('keydown', "
            f"{{key: {key!r}, bubbles: true}})) || true")

  def mouse(self, kind, x, y):
    """Press, move or release the left mouse button at a point."""
    actions = [{"type": "pointerMove", "x": int(x), "y": int(y),
                "duration": 0}]
    if kind == "down":
      actions.append({"type": "pointerDown", "button": 0})
    elif kind == "up":
      actions.append({"type": "pointerUp", "button": 0})
    self.call("input.performActions", context=self._ctx, actions=[
        {"type": "pointer", "id": "mouse",
         "parameters": {"pointerType": "mouse"}, "actions": actions}])

  def own_focus(self):
    """Nothing: a headless Firefox window never gets the focus.

    Neither its focus test mode nor a pointer or key action over BiDi
    gives it one, so blur() fires no focusout there. A check that needs
    it sends the event the window would (LEAVE).
    """

  def shot(self, path):
    data = self.call("browsingContext.captureScreenshot",
                     context=self._ctx)["data"]
    pathlib.Path(path).write_bytes(base64.b64decode(data))

class Check:
  """Counts what held and what did not, and says which."""

  def __init__(self):
    self.failed = []
    self.passed = 0

  def that(self, ok, what):
    if ok:
      self.passed += 1
    else:
      self.failed.append(what)
      print(f"  FAIL {what}")

  def has(self, browser, selector, what=None):
    self.that(browser.js(f"!!document.querySelector({selector!r})"),
              what or f"{selector} is on the page")

  def text(self, browser, needle, what=None):
    self.that(
        browser.js(f"document.body.innerText.includes({needle!r})"),
        what or f"the page says {needle!r}")

  def no_errors(self, browser, page):
    for e in browser.errors:
      self.that(False, f"{page}: {e}")
    if not browser.errors:
      self.passed += 1
    browser.errors.clear()

PAGES = [
    # path, title, the element the page exists for
    ("/", "Overview", "#ov-cells .c-cell"),
    ("/traffic/drops", "Drops", "#drops-rows"),
    ("/traffic/connections", "Connections", "#rows"),
    ("/traffic/nat", "NAT", "#rows"),
    ("/policy/rules", "Rules", "#rules-table"),
    ("/policy/forwards", "Forwards", "#forwards-list"),
    ("/policy/tables", "Tables", "#tables-list"),
    ("/policy/names", "Names", "#names-status"),
    ("/policy/editor", "Editor", "#fwl-editor .cm-content"),
    ("/changes/pending", "Pending", "#chg-list"),
    ("/changes/history", "History", "#chg-hlist"),
    ("/policy", "Loaded policy", "#policy-rules"),
    ("/counters", "Counters", "#counters-table"),
    ("/zones", "Zones", "#zones-table"),
    ("/network/interfaces", "Interfaces", "#if-table tr[data-row]"),
    ("/network/dhcp", "DHCP", "#dhcp-servers"),
    ("/network/dns", "DNS", "#dns-forwarders"),
    ("/network/ntp", "NTP", "#ntp-clock-facts"),
    ("/network/routes", "Routes", "#routes-kernel"),
    ("/network/logging", "Logging", "#logging-targets"),
    ("/network/diagnostics", "Diagnostics", "#diag-neighbours"),
    ("/settings/backup", "Backup", "#backup-page"),
    ("/settings", "Settings", "#settings .c-set"),
    ("/settings/access", "Access", "#console-certificate"),
    ("/account", "My account", "#account .c-set"),
]

def login(b, c, url, user, password):
  """An anonymous caller is sent to the login page; log in there."""
  b.goto(url + "/", ready=False)
  c.that(b.js("location.pathname") == "/login",
         "an anonymous caller lands on /login")
  b.goto(url + "/no/such/page", ready=False)
  c.that(b.js("location.pathname") == "/login",
         "a path nothing serves also lands on /login, not on a 404")
  b.errors.clear()
  c.has(b, 'input[name="csrf"]', "the login form carries a CSRF token")
  b.js(f"document.querySelector('#user').value = {user!r};"
       f"document.querySelector('#password').value = {password!r};"
       "document.querySelector('form').submit()")
  b.wait("location.pathname !== '/login' && "
         "document.readyState === 'complete'", "the login to go through")
  c.that(b.js("location.pathname") == "/no/such/page",
         "after the login the caller is where it was going")
  c.text(b, "There is no such page", "a logged-in caller is told 404")
  c.has(b, ".c-rail", "the 404 page is inside the console shell")
  b.errors.clear()

def shell_checks(b, c, url):
  b.goto(url + "/")
  c.that(b.js("document.querySelectorAll('.c-rail-item').length") == 6,
         "the rail has six sections (Changes is one)")
  c.has(b, ".c-top .c-logo img", "the logo is in the top bar")
  c.has(b, ".c-node .c-dot", "the node shows its state dot")
  c.has(b, "[data-cmd]", "the command field is there")
  c.has(b, ".c-status [data-live='fd']", "the status bar says fd's state")
  c.has(b, 'form[action="/logout"] input[name="csrf"]',
        "the logout form carries the CSRF token")
  b.wait("document.querySelector('[data-clock]').textContent.length > 4",
         "the clock")
  c.that(b.js("getComputedStyle(document.body).fontFamily")
         .startswith('"IBM Plex Sans"'), "the page is set in IBM Plex Sans")
  c.that(b.js("document.fonts.check('13px \"IBM Plex Sans\"') && "
              "document.fonts.check('12px \"IBM Plex Mono\"')"),
         "both Plex faces loaded from the box")
  c.that(b.js("document.querySelector('.c-logo-dark').naturalWidth") > 0,
         "the dark lockup loaded")

  # Keyboard: Ctrl-K, filter the navigation, Enter goes there.
  b.key("k", "KeyK", ctrl=True)
  c.that(b.js("document.activeElement.hasAttribute('data-cmd')"),
         "Ctrl-K focuses the command field")
  for ch in "conn":
    b.key(ch)
  b.wait("document.querySelectorAll('#c-cmd-menu .c-menu-item').length "
         "=== 1", "the command field to narrow to one page")
  b.key("Enter")
  b.wait("location.pathname === '/traffic/connections'",
         "Enter in the command field to open Connections")
  b.wait("document.documentElement.dataset.consoleReady === 'true'",
         "Connections to be ready")
  b.key("g")
  b.key("o")
  b.wait("location.pathname === '/'", "g o to open the Overview")
  b.wait("document.documentElement.dataset.consoleReady === 'true'",
         "the Overview to be ready")
  b.key("g")
  b.key("t")
  b.wait("location.pathname === '/traffic/drops'", "g t to open Traffic")
  b.wait("document.documentElement.dataset.consoleReady === 'true'",
         "Drops to be ready")
  b.key("/")
  c.that(b.js("document.activeElement.hasAttribute('data-filter')"),
         "/ focuses the filter")
  b.key("Escape")
  c.that(b.js("document.activeElement === document.body"),
         "Esc leaves the filter")

def overview_checks(b, c, url, expect_stats=False):
  b.goto(url + "/")
  c.that(b.js("document.querySelectorAll('#ov-cells .c-cell').length") == 7,
         "the Overview has seven status cells")
  b.wait("!!document.querySelector('#ov-plot .uplot canvas')",
         "the throughput plot to draw")
  c.that(b.js("document.querySelectorAll('#ov-plot .c-plot-legend "
              ".c-swatch').length") == 2,
         "the plot has a legend entry per series")
  c.has(b, "#ov-plot .c-plot-table tbody tr",
        "the plot has a table of its numbers")
  c.has(b, "#ov-bottom .c-table", "the ports table rendered")
  # Allowed where a zone counts its verdicts, Received (the kernel's
  # interface counters, under that name) where none does. Never both.
  cells = b.js("Array.from(document.querySelectorAll('#ov-cells "
               "[data-cell]')).map(e => e.dataset.cell)")
  c.that(("Allowed" in cells) != ("Received" in cells),
         "the traffic cell is Allowed or Received, by what is measured")
  if expect_stats:
    c.that("Allowed" in cells, "a zone counts, so the cell is Allowed")
    b.wait("/[0-9]/.test(document.querySelector('#ov-cells [data-cell="
           "\"Allowed\"]').textContent)", "an allowed rate")
    c.that(b.js("Array.from(document.querySelectorAll('#ov-plot "
                ".c-plot-legend')).some(e => e.textContent.includes("
                "'allowed'))"), "the plot draws what the zones allowed")
    heads = b.js("Array.from(document.querySelectorAll('#ov-bottom th'))"
                 ".map(e => e.textContent)")
    c.that("Allow/s" in heads and "Drop/s" in heads,
           "the ports table has the zone's allowed and dropped")
    row = b.js("Array.from(document.querySelectorAll('#ov-bottom tbody "
               "tr')).map(r => Array.from(r.cells).map(e => e.textContent))"
               ".filter(r => r.length === 7 && r[1] === 'lan')[0]")
    c.that(row is not None and row[4] == "\u2013",
           "a zone that does not count shows a dash, not a zero")
  for word in ("Datapath", "Policy", "Dropped", "Connections",
               "Learned tables", "Pending change", "Throughput", "Ports",
               "Recent changes"):
    c.text(b, word)
  # The time range is in the URL (the picker, timerange.js; its own
  # checks are `--only timerange`).
  b.wait("document.documentElement.dataset.timerangeReady === 'true'",
         "the time range picker")
  b.js("document.querySelector('.f-tr-trigger').click()")
  b.wait("!!document.querySelector('dialog.f-tr-pop[open]')",
         "the time range dialog")
  b.js("document.querySelector('dialog[open] .f-tr-choice[data-from="
       "\"now-24h\"]').click()")
  b.wait("new URLSearchParams(location.search).get('from') === 'now-24h'"
         " && document.readyState === 'complete' && document"
         ".documentElement.dataset.timerangeReady === 'true'",
         "the page of the last 24 hours")
  c.that(b.js("document.querySelector('.f-tr-words').textContent")
         == "Last 24 hours", "the chosen range is the one shown")
  # A region re-fetched from the box replaces itself without an error.
  before = b.js("document.querySelector('#ov-cells').innerHTML")
  b.pump(4.5)
  c.that(b.js("document.querySelector('#ov-cells .c-cell') !== null"),
         "the cells survive their refresh")
  c.that(before is not None, "the cells were rendered by the server")

def drops_checks(b, c, url, expect_drops, expect_stats=False):
  b.goto(url + "/traffic/drops")
  b.wait("!!document.querySelector('#drops-plot .uplot canvas')",
         "the drop-rate plot to draw")
  if not expect_drops:
    c.has(b, "#drops-rows .c-empty, #drops-rows .c-table",
          "the drops table or its empty state rendered")
    return
  b.wait("document.querySelectorAll('#drops-rows tr[data-row]').length > 0",
         "drop events to arrive", seconds=20)
  first = b.js("document.querySelector('#drops-rows tr[data-row]')"
               ".dataset.row")
  if expect_stats:
    # A firewall zone's records: its TCP flags are a column.
    c.that("Flags" in b.js("Array.from(document.querySelectorAll("
                           "'#drops-rows th')).map(e => e.textContent)"),
           "drops that carry TCP flags have a Flags column")
    b.wait("Array.from(document.querySelectorAll('#drops-rows tbody tr'))"
           ".some(r => r.cells[1].textContent === 'wan' && "
           "/syn/.test(r.cells[5].textContent))",
           "a SYN dropped in the XDP zone wan", seconds=40)
  # j selects the first row, Enter opens the inspector on it.
  b.key("j")
  c.that(b.js("document.querySelector('#drops-rows tr[aria-selected="
              "\"true\"]') !== null"), "j selects a row")
  b.key("Enter")
  b.wait("!document.querySelector('[data-inspector]').hidden && "
         "!!document.querySelector('[data-inspector] .c-verdict')",
         "Enter to open the inspector")
  # The verdict is the action's keyword, as a rule writes it. (This
  # asked for "DROP" anywhere on the page, which the verdict has not
  # said since it stopped being a pill, and held only while some row
  # happened to carry the word.)
  verdict = b.js("(document.querySelector('[data-inspector] .c-verdict "
                 ".c-act[data-act=\"drop\"]') || {}).textContent || ''")
  c.that(verdict == "drop",
         f"the inspector's verdict is the keyword drop ({verdict!r})")
  c.has(b, "[data-inspector] .c-code .c-code-line[data-mark='drop']",
        "the deciding rule is marked in its place")
  c.has(b, "[data-inspector] .c-code .e-tok-keyword",
        "the rule is highlighted FWL")
  c.has(b, "[data-inspector] .c-cli", "the CLI equivalent is shown")
  # The selection survives the table being re-fetched under it.
  selected = b.js("document.querySelector('#drops-rows tr[aria-selected="
                  "\"true\"]').dataset.row")
  b.pump(2.5)
  c.that(b.js("(document.querySelector('#drops-rows tr[aria-selected="
              "\"true\"]') || {dataset: {}}).dataset.row") == selected,
         "the selected row stays selected across a refresh")
  # Raw tab.
  b.js("document.querySelector('[data-inspector] .c-tab[data-tab=\"raw\"]')"
       ".click()")
  c.that(b.js("!document.querySelector('[data-inspector] [data-tabpanel="
              "\"raw\"]').hidden && document.querySelector('[data-inspector]"
              " .c-raw').textContent.includes('\"seq\"')"),
         "the Raw tab shows the event's JSON")
  # k moves, and the inspector follows.
  b.key("k")
  b.key("j")
  b.key("j")
  b.pump(0.6)
  # A chip from the inspector narrows the table.
  b.js("document.querySelector('[data-inspector] .c-tab[data-tab="
       "\"explain\"]').click()")
  b.js("document.querySelector('[data-inspector] [data-add-chip^=\"src=\"]')"
       ".click()")
  c.that("src=" in b.js("location.search"), "a chip goes into the URL")
  b.wait("document.querySelectorAll('[data-chips] .c-chip').length === 1",
         "the chip to show in the toolbar")
  src = b.js("new URLSearchParams(location.search).get('src')")
  b.pump(1.5)
  c.that(b.js("Array.from(document.querySelectorAll('#drops-rows "
              "tr[data-row] td:nth-child(3)')).every(td => "
              f"td.textContent.startsWith({src!r} + ':') || "
              f"td.textContent === {src!r})"),
         "with a source chip every row is that source")
  b.js("document.querySelector('[data-chips] .c-chip button').click()")
  c.that("src=" not in b.js("location.search"), "removing the chip clears it")
  # Pause stops the table; Esc closes the inspector.
  b.js("document.querySelector('[data-pause]').click()")
  b.pump(0.3)
  frozen = b.js("document.querySelector('#drops-rows').innerHTML")
  b.pump(3.0)
  c.that(b.js("document.querySelector('#drops-rows').innerHTML") == frozen,
         "a paused table does not move")
  c.text(b, "paused")
  b.js("document.querySelector('[data-pause]').click()")
  b.key("Escape")
  c.that(b.js("document.querySelector('[data-inspector]').hidden"),
         "Esc closes the inspector")
  c.that(first is not None, "there was a first row")

def table_checks(b, c, url):
  b.goto(url + "/traffic/connections")
  if b.js("document.querySelectorAll('#rows tr[data-row]').length") > 0:
    b.key("j")
    b.key("Enter")
    b.wait("!document.querySelector('[data-inspector]').hidden",
           "the inspector to open on a connection")
    c.that(b.js("document.querySelector('[data-inspector] .c-raw')"
                ".textContent.includes('\"proto\"')"),
           "a connection's inspector shows its raw reply")
    b.key("Escape")
  else:
    c.has(b, "#rows .c-empty", "no connections is said, not left blank")
  b.goto(url + "/traffic/nat")
  c.has(b, "#rows .c-empty, #rows .c-table", "the NAT table or its reason")

def theme_and_shots(b, c, url, shots):
  shots.mkdir(parents=True, exist_ok=True)
  for theme in ("dark", "light"):
    for name, (w, h) in (("1440", DESKTOP), ("390", PHONE)):
      b.size(w, h)
      _set_pref(b, url, "theme", theme)
      for path, title, _ in PAGES:
        b.goto(url + path)
        c.that(b.js("document.documentElement.dataset.theme") == theme,
               f"{title} is in the {theme} theme")
        if path == "/traffic/drops" and b.js(
            "!!document.querySelector('#drops-rows tr[data-row]')"):
          b.key("j")
          b.key("Enter")
        b.pump(1.2)
        slug = path.strip("/").replace("/", "-") or "overview"
        b.shot(shots / f"{slug}-{theme}-{name}.png")
        # A column heading is small text like any other: 4.5 to 1.
        _legible(b, c, f"{title}, column headings ({theme}, {w}px)",
                 "th", 0)
        # Nothing may be wider than a phone's screen.
        if w < 600:
          c.that(b.js("document.documentElement.scrollWidth <= "
                      "window.innerWidth + 1"),
                 f"{title} does not scroll sideways at {w}px")
        c.no_errors(b, f"{title} ({theme}, {w}px)")
  # The theme switch itself, from the user menu.
  b.size(*DESKTOP)
  b.goto(url + "/")
  b.js("document.querySelector('.c-avatar').click()")
  c.that(b.js("!document.querySelector('#c-user-menu').hidden"),
         "the user menu opens")
  now = b.js("document.documentElement.dataset.theme")
  b.js("document.querySelector('[data-theme-toggle]').click()")
  c.that(b.js("document.documentElement.dataset.theme") != now,
         "the theme switch switches")
  # And the switch is kept with the account, not in this browser.
  b.pump(0.5)
  b.goto(url + "/")
  c.that(b.js("document.documentElement.dataset.theme") != now,
         "what the theme switch chose is still chosen on the next page")
  _set_pref(b, url, "theme", "dark")

def auth_page_checks(b, c, url, setup_url, shots, tag=""):
  """The login and setup pages, before anybody is logged in."""
  shots.mkdir(parents=True, exist_ok=True)
  pages = [("login", url + "/login")]
  if setup_url:
    pages.append(("setup", setup_url.rstrip("/") + "/"))
  for name, w, h, scale in LAYOUTS:
    b.size(w, h, scale)
    for page, address in pages:
      b.goto(address, ready=False)
      b.js("localStorage.setItem('einheit:theme', 'dark')")
      b.goto(address, ready=False)
      b.pump(0.4)
      b.shot(shots / f"layout-{page}-{name}{tag}.png")
      for problem in b.js(LAYOUT_AUDIT):
        c.that(False, f"{page} at {name}{tag}: {problem}")
      c.that(b.js("document.documentElement.scrollWidth <= "
                  "window.innerWidth + 1"),
             f"{page} at {name}{tag} does not scroll sideways")
      c.that(b.js("document.querySelector('.c-logo-dark').naturalWidth > 0"),
             f"{page} at {name}{tag} shows the lockup")
      # The lockup heads the card: inside it, above the first field,
      # and the largest thing in it.
      box = b.js("(function () { var r = Array.from(document."
                 "querySelectorAll('.c-auth-card .c-auth-logo img'))."
                 "map(e => e.getBoundingClientRect()).filter(r => "
                 "r.height > 0)[0]; var c = document.querySelector("
                 "'.c-auth-card').getBoundingClientRect(); var f = "
                 "document.querySelector('.c-auth-card .c-field, "
                 ".c-auth-card pre, .c-auth-card .c-btn')."
                 "getBoundingClientRect(); return [r.height, r.left, "
                 "r.right, c.left, c.right, r.top, c.top, r.bottom, "
                 "f.top]; })()")
      c.that(box[0] >= (40 if w < 600 else 44),
             f"{page} at {name}{tag}: the lockup is {box[0]:.0f}px tall")
      c.that(box[1] >= box[3] and box[2] <= box[4] and box[5] >= box[6],
             f"{page} at {name}{tag}: the lockup is inside the card")
      c.that(box[7] <= box[8],
             f"{page} at {name}{tag}: the form sits below the lockup")
      c.that(not b.js("document.body.innerText.includes('einheit f on')"),
             f"{page} at {name}{tag}: no 'einheit f on' line")
  b.size(*DESKTOP)
  # Light, as a system set to light gets it with no choice stored.
  b.goto(url + "/login", ready=False)
  b.js("localStorage.setItem('einheit:theme', 'light')")
  b.goto(url + "/login", ready=False)
  c.that(b.js("document.documentElement.dataset.theme") == "light",
         "the login page follows the chosen theme")
  b.shot(shots / f"layout-login-light{tag}.png")
  b.js("localStorage.removeItem('einheit:theme')")
  b.goto(url + "/login", ready=False)
  c.that(b.js("document.documentElement.dataset.theme") == b.js(
      "matchMedia('(prefers-color-scheme: light)').matches ? 'light' : "
      "'dark'"), "with no choice stored the login page follows the system")
  c.that(b.js("performance.getEntriesByType('resource').every(e => "
              "new URL(e.name).origin === location.origin)"),
         "the login page asks nothing of any other host")
  # The form: a show-password toggle, and an error that says which.
  c.has(b, 'input[name="csrf"]', "the login form carries a CSRF token")
  b.js("document.querySelector('#password').value = 'x'; "
       "document.querySelector('#reveal').click()")
  c.that(b.js("document.querySelector('#password').type") == "text",
         "Show reveals the password")
  b.js("document.querySelector('#reveal').click()")
  c.that(b.js("document.querySelector('#password').type") == "password",
         "Hide hides it again")
  b.js("document.querySelector('#user').value = 'nobody-e2e'; "
       "document.querySelector('#password').value = 'not the password'; "
       "document.querySelector('form').submit()")
  b.wait("!!document.querySelector('.c-auth-msg')",
         "the wrong-password message")
  c.that(b.js("document.querySelector('.c-auth-msg').dataset.kind") ==
         "credentials", "a wrong password is said to be one")
  b.shot(shots / f"layout-login-wrong-password{tag}.png")
  b.js("localStorage.setItem('einheit:theme', 'dark')")
  b.errors.clear()
  if setup_url:
    setup_form_checks(b, c, setup_url.rstrip("/"), shots, tag)

def setup_form_checks(b, c, setup_url, shots, tag=""):
  """A console with no account: every path is the setup form, which
  asks for the box's setup code and makes nothing without it."""
  shots.mkdir(parents=True, exist_ok=True)
  b.size(*DESKTOP)
  b.goto(setup_url + "/policy/rules", ready=False)
  c.has(b, '#setup-form input[name="code"]',
        "with no account every path is the setup form")
  c.has(b, '#setup-form input[name="csrf"]',
        "the setup form carries a CSRF token")
  c.that(b.js("Array.from(document.querySelectorAll('#setup-form "
              "input[type=password]')).length") == 2,
         "the password is asked for twice, unshown")
  c.that(not b.js("!!document.querySelector('.c-side, .c-main')"),
         "nothing of the console is behind the form")
  c.that(b.js("performance.getEntriesByType('resource').every(e => "
              "new URL(e.name).origin === location.origin)"),
         "the setup page asks nothing of any other host")
  guess = "ZZZZZ-ZZZZZ-ZZZZZ-ZZZZZ"
  b.js(f"document.querySelector('#setup-code').value = {guess!r};"
       "document.querySelector('#setup-user').value = 'e2e-setup';"
       "document.querySelector('#setup-password').value = "
       "'a long password';"
       "document.querySelector('#setup-password2').value = "
       "'a long password';"
       "document.querySelector('#setup-form').submit()")
  b.wait("!!document.querySelector('#setup-error')", "the setup refusal")
  c.that(guess not in b.js("document.body.innerText") and
         guess not in b.js("document.querySelector('#setup-code').value"),
         "a refused code is not repeated on the page")
  c.has(b, '#setup-form input[name="code"]',
        "after a refusal the form is still the only thing served")
  b.shot(shots / f"layout-setup-refused{tag}.png")
  b.js("document.querySelector('#setup-password').value = 'a long "
       "password'; document.querySelector('#setup-password2').value = "
       "'another long one'; document.querySelector('#setup-code').value = "
       f"{guess!r}; document.querySelector('#setup-user').value = 'e2e';"
       "document.querySelector('#setup-form').submit()")
  b.wait("(document.querySelector('#setup-error') || {}).innerText && "
         "document.querySelector('#setup-error').innerText.includes("
         "'not the same')", "two passwords that differ are refused")
  b.errors.clear()

def layout_checks(b, c, url, shots, tag=""):
  """Every page at every window size: measured, then photographed."""
  shots.mkdir(parents=True, exist_ok=True)
  b.js("localStorage.setItem('einheit:theme', 'dark')")
  for name, w, h, scale in LAYOUTS:
    b.size(w, h, scale)
    for path, title, _ in PAGES:
      b.goto(url + path)
      opened = False
      if path == "/traffic/drops" and b.js(
          "!!document.querySelector('#drops-rows tr[data-row]')"):
        b.js("document.querySelector('#drops-rows tr[data-row]').click()")
        b.wait("!document.querySelector('[data-inspector]').hidden",
               "the inspector to open")
        opened = True
      # Long enough for the plots to draw and one refresh to land.
      b.pump(2.4)
      slug = path.strip("/").replace("/", "-") or "overview"
      b.shot(shots / f"layout-{slug}-{name}{tag}.png")
      for problem in b.js(LAYOUT_AUDIT):
        c.that(False, f"{title} at {name}{tag}: {problem}")
      c.passed += 1
      if path == "/":
        cells = b.js(
            "Array.from(document.querySelectorAll('#ov-cells .c-cell'))"
            ".map(e => { const r = e.getBoundingClientRect(); return "
            "[r.left, r.right, r.width]; })")
        c.that(len(cells) == 7 and all(
            lo >= 0 and hi <= w + 1 and width >= 130
            for lo, hi, width in cells),
               f"Overview at {name}{tag}: all seven cards are whole and "
               f"inside the window")
      if opened:
        b.js("document.querySelector('[data-inspector-close]').click()")
      b.errors.clear()
  b.size(*DESKTOP)

def firefox_layout(c, args, url, password):
  """The same measurements in Firefox, which lays out by its own lights."""
  f = Firefox(args.firefox)
  try:
    f.size(*DESKTOP)
    auth_page_checks(f, c, url, args.setup_url, args.shots, "-firefox")
    f.goto(url + "/login", ready=False)
    f.js(f"document.querySelector('#user').value = {args.user!r};"
         f"document.querySelector('#password').value = {password!r};"
         "document.querySelector('form').submit()")
    f.wait("location.pathname !== '/login' && "
           "document.readyState === 'complete'", "the Firefox login")
    layout_checks(f, c, url, args.shots, "-firefox")
  finally:
    f.close()
  if not args.policy:
    return
  # Dragging, as the policy account, in a Firefox of its own.
  user, secret = _policy_account(args, password)
  f = Firefox(args.firefox)
  try:
    f.size(*DESKTOP)
    f.goto(url + "/login", ready=False)
    f.js(f"document.querySelector('#user').value = {user!r};"
         f"document.querySelector('#password').value = {secret!r};"
         "document.querySelector('form').submit()")
    f.wait("location.pathname !== '/login' && "
           "document.readyState === 'complete'", "the Firefox login")
    print(f"drag and drop, in Firefox, as {user}")
    drag_checks(f, c, url, args.shots, "-firefox")
  finally:
    f.close()

# What a form refuses, as text: the refusal of the box (its
# [data-error]) or, where a typed field held the request back, the
# fields' own refusals (widgets.js). '' when nothing is refused. Takes
# the form's selector.
REFUSAL = ("(function (s) { var f = document.querySelector(s);"
           " if (!f) return ''; var e = f.querySelector('[data-error]');"
           " if (e && !e.hidden && e.textContent) return e.textContent;"
           " return Array.from(f.querySelectorAll('.c-fld-err'))"
           ".filter(x => !x.hidden).map(x => x.textContent).join(' '); "
           "})(%r)")

def _login_as(b, url, user, password):
  b.goto(url + "/login", ready=False)
  b.js(f"document.querySelector('#user').value = {user!r};"
       f"document.querySelector('#password').value = {password!r};"
       "document.querySelector('form').submit()")
  b.wait("location.pathname !== '/login' && "
         "document.readyState === 'complete'", f"the login of {user}")

# Every confirm(), prompt(), alert() or "leave this page?" any browser
# of this run opened. The console has none; one entry fails the run.
NATIVE_DIALOGS = []

OPEN_DIALOG = "document.querySelector('dialog.c-dialog[open]')"

def _dialog(b, c, what, shot=None):
  """Wait for the console's own dialog and check it is a proper one."""
  b.wait(f"!!{OPEN_DIALOG}", f"the console's dialog: {what}")
  facts = b.js(
      "(function () { var d = " + OPEN_DIALOG + ";"
      " var t = document.getElementById(d.getAttribute('aria-labelledby'));"
      " return {modal: d.matches(':modal'), title: t ? t.textContent : '',"
      " focus: d.contains(document.activeElement),"
      " effect: (d.querySelector('.c-dialog-effect') || {}).textContent"
      " || '', ok: d.querySelector('[data-dialog=\"ok\"]').textContent,"
      " inside: (function (r) { return r.left >= 0 && r.top >= 0 &&"
      " r.right <= innerWidth && r.bottom <= innerHeight; })("
      "d.getBoundingClientRect())}; })()")
  c.that(facts["modal"] and facts["title"] != "" and facts["focus"] and
         facts["inside"],
         f"{what}: a modal dialog with a title, the focus in it, inside "
         f"the window ({facts})")
  if shot:
    b.pump(0.2)
    b.shot(pathlib.Path(str(shot) + "-dark.png"))
    b.js("document.documentElement.dataset.theme = 'light'")
    b.pump(0.2)
    b.shot(pathlib.Path(str(shot) + "-light.png"))
    b.js("document.documentElement.dataset.theme = 'dark'")
  return facts

def _dialog_press(b, which="ok"):
  b.js(OPEN_DIALOG + f".querySelector('[data-dialog=\"{which}\"]').click()")
  b.wait(f"!{OPEN_DIALOG}", "the dialog to close")

class Interfered(Exception):
  """Somebody else changed the box while the test was changing it.

  A pending change is the box's, not a session's: any operator's
  browser shows its bar and can confirm or revert it. A run that finds
  its own change confirmed or reverted by another hand cannot go on
  and has found no fault; it says who did what and stops.
  """

def _who_did(b, url, change):
  """The change log's rows about one change, as text."""
  b.goto(url + "/changes/log")
  return b.js("Array.from(document.querySelectorAll('.c-table tbody tr'))"
              f".filter(r => r.innerHTML.includes({change!r}))"
              ".map(r => Array.from(r.cells).slice(0, 4).map("
              "e => e.textContent).join(' '))")

def _discard(b, c, shot=None):
  """Discard the candidate through its dialog."""
  if not b.js("!!document.querySelector('[data-post=\"/policy/discard\"]')"):
    c.that(False, "there is a candidate to discard on "
                  f"{b.js('location.pathname')}")
    return
  b.js("document.querySelector('[data-post=\"/policy/discard\"]').click()")
  facts = _dialog(b, c, "discard candidate", shot)
  c.that("not touched" in facts["effect"],
         "discarding says what it does and what it leaves alone")
  _dialog_press(b)

def _status(b, key):
  return b.js(f"document.querySelector('.c-status [data-live=\"{key}\"]')"
              ".textContent")

def _add_rule(b, c, url, zone, port, comment):
  """Add `allow tcp <port>` to a zone in the builder; the candidate only."""
  b.goto(url + f"/policy/rules?zone={zone}")
  before = b.js("document.querySelectorAll('#rules-table tr[data-row]')"
                ".length")
  b.js("var f = document.querySelector('#rule-form');"
       "f.elements.action.value = 'allow';"
       "f.elements.proto.value = 'tcp';"
       f"f.elements.ports.value = '{port}';"
       f"f.elements.comment.value = {comment!r};"
       "f.dispatchEvent(new Event('input', {bubbles: true}))")
  want = f"allow if pkt.proto == tcp and pkt.dst_port == {port}"
  b.wait(f"document.querySelector('#rule-preview').textContent"
         f".includes({want!r})", "the FWL the form writes")
  c.that(b.js("document.querySelector('#rule-preview').textContent") ==
         f"# {comment}\n{want}",
         "under the form is exactly the FWL the rule writes")
  b.js("document.querySelector('#rule-form button[type=submit]"
       ":not([hidden])').click()")
  b.wait("document.querySelectorAll('#rules-table tr[data-row]').length "
         f"=== {before + 1}", "the new rule to be a row")
  return want

def _forget(b, path):
  """A refusal of `path` that a check asked for is not an error of the
  page: drop what the browser noted about it."""
  b.pump(0.2)
  b.errors[:] = [e for e in b.errors if path not in e]

def _post(b, path, body):
  """POST JSON as the page would; returns [status, the reply's text].
  The caller judges the answer, so a refusal is not noted as an error."""
  got = b.js(
      "fetch(" + json.dumps(path) + ", {method: 'POST', credentials: "
      "'same-origin', headers: {'Content-Type': 'application/json', "
      "'X-CSRF-Token': document.querySelector('meta[name=csrf-token]')"
      ".content}, body: " + json.dumps(json.dumps(body)) + "})"
      ".then(r => r.text().then(t => [r.status, t]))")
  _forget(b, path)
  return got

def _set_pref(b, url, key, value):
  """Set one of the signed-in user's preferences, from any page."""
  if b.js("location.origin") != url:
    b.goto(url + "/settings")
  got = _post(b, "/settings/prefs", {key: value})
  if got[0] != 200 or '"ok":true' not in got[1]:
    raise AssertionError(f"the preference {key}={value} was not kept: {got}")

# ---- Changes: the one place a candidate is read and applied ----------------

CHG_ERROR = ("(document.querySelector('#chg-apply-fields [data-error]') || "
             "document.querySelector('#chg [data-error]'))")

def _changes_state(b):
  """What /changes/state says: the live change's number, whose, its
  policy part's id and whether it has a system part."""
  return b.js("fetch('/changes/state', {credentials: 'same-origin', "
              "headers: {'Accept': 'application/json'}}).then(r => r.json())")

def strip_state(b, key):
  """The state of one check of Changes, Pending's strip, or None."""
  return b.js("(e => e ? e.dataset.state : null)(document.querySelector("
              f"'[data-check=\"{key}\"]'))")

def _changes_diff(b):
  """Every group's one-column diff on the page, as text."""
  return b.js("Array.from(document.querySelectorAll('[data-detail] "
              ".chg-view[data-v=\"inline\"]')).map(d => d.textContent)"
              ".join('\\n')")

def _changes_words(b, group):
  """What a group of Changes, Pending says in words."""
  return b.js("(e => e ? e.textContent.replace(/\\s+/g, ' ') : '')("
              "document.querySelector('[data-detail=\"" + group + "\"] "
              ".chg-view[data-v=\"sem\"]'))")

def _changes_view_all(b, c, url, what="the change"):
  """Tick every group of the caller's candidates viewed, in the list of
  Changes, Pending, as a person does."""
  b.goto(url + "/changes/pending")
  b.wait("!!document.querySelector('#chg')", "Changes, Pending")
  ids = b.js("Array.from(document.querySelectorAll("
             "'.chg-li input[data-chg-viewed]')).filter(x => !x.checked)"
             ".map(x => x.dataset.chgViewed)")
  for gid in ids:
    b.js("document.querySelector('.chg-li input[data-chg-viewed=\"" + gid +
         "\"]').click()")
    b.wait("(i => !!i && i.checked && !i.disabled)(document.querySelector("
           "'.chg-li input[data-chg-viewed=\"" + gid + "\"]'))",
           f"{what}: {gid} ticked viewed")
  b.wait("(t => t.length === 2 && t[0] === t[1])((document.querySelector("
         "'[data-chg-viewed-n]') || {textContent: '0/1'}).textContent"
         ".trim().split('/'))", f"{what}: every group viewed")
  _forget(b, "/changes/viewed")

def _changes_open_apply(b, url):
  """Changes, Pending with its apply open (the sheet, or the footer on a
  phone)."""
  b.goto(url + "/changes/pending")
  b.wait("!!document.querySelector('[data-chg-apply-open]')",
         "the Apply button")
  b.js("Array.from(document.querySelectorAll('[data-chg-apply-open]'))"
       ".find(x => x.offsetParent !== null).click()")
  b.wait("!!document.querySelector('#chg-apply-fields') && "
         "document.querySelector('#chg-apply-fields').offsetParent !== null",
         "the apply's fields")

def _changes_apply(b, c, url, minutes=1, comment="", reason="",
                   what="the change", expect_live=True):
  """Apply the caller's candidates from Changes: every group viewed, a
  window of `minutes`, a comment, and an override with `reason` when a
  test fails. Returns /changes/state of the change that went live, or,
  with `expect_live` false, the refusal the page showed."""
  _changes_view_all(b, c, url, what)
  _changes_open_apply(b, url)
  c.that(not b.js("document.querySelector('#chg-apply').disabled"),
         f"{what}: the candidate can be applied ("
         + str(b.js("(document.querySelector('#chg-why-not') || "
                    "{textContent: ''}).textContent")) + ")")
  b.js("document.querySelector('#chg-apply-fields select[name=minutes]')"
       f".value = '{minutes}'")
  b.js("document.querySelector('#chg-apply-fields input[name=comment]')"
       f".value = {comment!r}")
  if reason and b.js("!!document.querySelector('[data-chg-override]')"):
    b.js("document.querySelector('[data-chg-override]').click()")
    b.js("document.querySelector('#chg-apply-fields input[name=reason]')"
         f".value = {reason!r}")
  b.js("document.querySelector('#chg-apply').click()")
  if not expect_live:
    b.wait(f"!{CHG_ERROR}.hidden", f"{what}: the refusal", seconds=45)
    _forget(b, "/changes/apply")
    return b.js(f"{CHG_ERROR}.textContent")
  b.wait("location.pathname.startsWith('/changes/live')",
         f"{what}: the apply to land on Live", seconds=60)
  b.wait("document.documentElement.dataset.consoleReady === 'true'",
         f"{what}: Changes, Live")
  return _changes_state(b)

def _changes_end(b, c, url, how="confirm", what="the change"):
  """Confirm the live change, or revert it now, from Changes, Live."""
  b.goto(url + "/changes/live")
  b.wait(f"!!document.querySelector('#chg-{how}')", f"{what}: {how}")
  asks = b.js(f"!!document.querySelector('#chg-{how}').dataset.confirm")
  b.js(f"document.querySelector('#chg-{how}').click()")
  if asks:
    _dialog(b, c, f"{what}: {how}")
    _dialog_press(b)
  b.wait("location.pathname.startsWith('/changes/history') || "
         "location.pathname === '/changes/pending'",
         f"{what}: {how} to land", seconds=60)
  b.wait("document.readyState === 'complete'", f"{what}: the next page")

def _apply(b, c, url, minutes):
  """Apply the policy candidate from Changes and open the page the
  console keeps for it (/changes/record/<id>); returns its id."""
  b.goto(url + "/changes/pending")
  c.that(b.js("(document.querySelector('[data-check=\"compile\"]') || "
              "{dataset: {}}).dataset.state") == "good",
         "the strip shows the candidate compiles")
  state = _changes_apply(b, c, url, minutes, comment="e2e",
                         what="the policy change")
  change = state.get("policy_id", "")
  b.goto(url + f"/changes/record/{change}")
  b.wait("document.documentElement.dataset.consoleReady === 'true'",
         "the change page")
  return change

def policy_checks(b, c, url, shots):
  """The write path, end to end, against a box that really reloads."""
  shots.mkdir(parents=True, exist_ok=True)
  b.size(*DESKTOP)
  # Ports no earlier run of this test left in the policy.
  kept = 20000 + int(time.time()) % 20000
  dropped = kept + 1
  # A clean start: no candidate, nothing pending.
  b.goto(url + "/policy/rules")
  if not b.js("document.querySelector('.c-pending').hidden"):
    raise Interfered(
        "a change is pending on the box before the test made one: "
        "somebody else is changing the policy. Confirm or revert it, and "
        "run this when nobody else is")
  c.that(True, "no change is pending at the start")
  if b.js("!!document.querySelector('[data-post=\"/policy/discard\"]')"):
    _discard(b, c, shots / "modal-discard")
    b.pump(1.5)
  in_sync = _status(b, "policy")
  c.that("in sync" in in_sync, "the policy file is what is loaded")
  c.has(b, "#rule-form", "an admin has the builder's form")
  c.has(b, "#rules-table tr[data-editable='false'] code .e-tok-keyword",
        "a rule the form cannot hold is shown as highlighted FWL")
  c.that(len(json.loads(b.js(
      "document.querySelector('#zone-picker').dataset.options"))) >= 2 and
         b.js("!!document.querySelector('#zone-picker[data-picker-ready]')"),
         "each zone is in the picker, and the picker is wired up")
  c.that(not b.js("!!document.querySelector('.c-side, #zones-list')"),
         "the builder is one column: no list of zones beside the rules")
  c.that(not b.js("document.querySelector('#rule-sheet').open"),
         "the rule form is a sheet, and it is closed until it is asked for")

  # ---- 1. add a rule, see the diff, apply, watch the bar, confirm
  want = _add_rule(b, c, url, "lan", kept, "e2e: added and confirmed")
  c.that("1 edit" in b.js("document.querySelector('#candidate-note')"
                          ".textContent"), "the toolbar counts the edit")
  c.that(_status(b, "policy") == in_sync,
         "editing the candidate does not touch the policy on the box")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"builder: {problem}")
  # A click on the new row opens it in the sheet.
  b.js("Array.from(document.querySelectorAll('#rules-table tr[data-row]'))"
       f".find(r => r.dataset.text.includes('{kept}')).click()")
  c.that(b.js("document.querySelector('#rule-sheet').open") and
         b.js("document.querySelector('#rule-form').elements.ports.value")
         == str(kept), "a click on a row opens it in the sheet's form")
  c.that(b.js("document.querySelector('#rule-title').textContent")
         .startswith("Rule "), "the sheet says which rule it is editing")
  b.pump(0.5)
  b.shot(shots / "phase2-builder.png")
  b.key("Escape")
  b.wait("!document.querySelector('#rule-sheet').open", "Esc to close it")

  b.goto(url + "/changes/pending")
  c.that(b.js("Array.from(document.querySelectorAll('[data-detail] "
              ".chg-view[data-v=\"inline\"] .c-diff-row[data-kind=\"add\"]'))"
              f".some(r => r.textContent.includes({want!r}))"),
         "the candidate's diff shows the added rule")
  b.pump(0.5)
  b.shot(shots / "phase2-review.png")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"review: {problem}")
  change = _apply(b, c, url, 1)
  c.that(not b.js("document.querySelector('.c-pending').hidden"),
         "the pending bar is up")
  c.that(re.search(r"\d+:\d\d", b.js(
      "document.querySelector('.c-pending-clock').textContent")) is not None,
         "the bar says when it reverts")
  c.that(b.js("Array.from(document.querySelectorAll('.c-pending-actions "
              "button')).filter(x => x.offsetParent).map(x => "
              "x.textContent.trim())") == ["Confirm", "Revert now", "Extend"],
         "the bar offers Confirm, Revert now, Extend")
  c.that(b.js("document.querySelector('#change-state').textContent") ==
         "unconfirmed", "the change is unconfirmed")
  first = b.js("document.querySelector('.c-pending').textContent")
  b.pump(4.5)
  c.that(b.js("document.querySelector('.c-pending').textContent") != first,
         "the bar counts down")
  c.has(b, "#change-live .c-kv", "the change page shows what happened since")
  c.text(b, "your session")
  b.shot(shots / "phase2-change-unconfirmed.png")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"change: {problem}")
  b.js("document.querySelector('#confirm-button').click()")
  b.wait("document.querySelector('#change-state') && "
         "document.querySelector('#change-state').textContent === "
         "'confirmed'", "the change to be confirmed", seconds=20)
  c.that(b.js("document.querySelector('.c-pending').hidden"),
         "after the confirm the bar is gone, on the very next page")
  b.pump(2.5)
  c.that("in sync" in _status(b, "policy") and
         _status(b, "policy") != in_sync,
         "another policy is loaded now, and the file is that policy")
  b.shot(shots / "phase2-change-confirmed.png")
  b.goto(url + "/policy/rules?zone=lan")
  c.that(b.js("Array.from(document.querySelectorAll('#rules-table "
              f"tr[data-row]')).some(r => r.dataset.text.includes('{kept}'))"),
         "the confirmed rule is in the policy")
  c.that("as it is loaded" in b.js(
      "document.querySelector('#candidate-note').textContent"),
         "and there is no candidate left")
  confirmed = _status(b, "policy")

  # ---- 2. another change, not confirmed: it reverts by itself
  _add_rule(b, c, url, "lan", dropped, "e2e: never confirmed")
  expiring = _apply(b, c, url, 1)
  c.that(expiring != change, "a second change has an id of its own")
  b.shot(shots / "phase2-change-expiring.png")
  b.wait("document.querySelector('.c-pending').hidden",
         "the window to run out and the bar to go", seconds=110)
  b.goto(url + f"/policy/changes/{expiring}")
  # The dashboard records the expiry at its next sample.
  deadline = bounded.Deadline(10, "the expiry to be recorded")
  state = b.js("document.querySelector('#change-state').textContent")
  while state == "unconfirmed" and not deadline.passed():
    b.pump(1)
    b.goto(url + f"/policy/changes/{expiring}")
    state = b.js("document.querySelector('#change-state').textContent")
  if state in ("confirmed", "reverted"):
    raise Interfered(
        f"the change this test left unconfirmed was {state} by another "
        f"hand while the test waited for it to expire: "
        f"{_who_did(b, url, expiring)}. The pending bar is on every "
        "operator's page; run this when nobody else is using the box")
  c.that(state == "expired",
         f"the change that nobody confirmed is recorded as expired "
         f"({state!r})")
  b.shot(shots / "phase2-change-expired.png")
  # The dashboard puts the file back at its next sample and says "in
  # sync" once it has read both: a few seconds, not a fixed number.
  deadline = time.time() + 15
  while _status(b, "policy") != confirmed and time.time() < deadline:
    b.pump(0.5)
  c.that(_status(b, "policy") == confirmed,
         "the previous policy is loaded again, and the file is that policy"
         f" ({_status(b, 'policy')!r} for {confirmed!r})")
  b.goto(url + "/policy")
  c.that(b.js(f"document.body.innerText.includes('{kept}') && "
              f"!document.body.innerText.includes('{dropped}')"),
         "what fd has loaded has the confirmed rule and not the expired one")
  b.goto(url + "/policy/rules?zone=lan")
  c.that("not applied" in b.js("document.querySelector('#candidate-note')"
                               ".textContent"),
         "the candidate that expired is still its author's")
  b.goto(url + "/changes/log")
  c.that(b.js("Array.from(document.querySelectorAll('.c-table tbody tr'))"
              ".some(r => r.textContent.includes('expired') && "
              "r.textContent.includes('fd'))"),
         "the change log says fd reverted it")
  c.that(b.js("Array.from(document.querySelectorAll('.c-table tbody tr'))"
              ".some(r => r.textContent.includes('confirmed'))"),
         "and who confirmed the first")
  b.shot(shots / "phase2-changes.png")
  _discard(b, c)
  b.wait("!document.querySelector('[data-post=\"/policy/discard\"]')",
         "the candidate to be discarded")

  # "Allow this" from a drop arrives as a filled-in form, not a change.
  b.goto(url + "/policy/rules?zone=lan&action=allow&proto=udp&ports=5353"
               "&src=10.9.0.9&comment=allowed+from+a+drop")
  b.wait("document.querySelector('#rule-preview').textContent"
         ".includes('5353')", "the prefilled rule's FWL")
  c.that(b.js("document.querySelector('#rule-preview').textContent") ==
         "# allowed from a drop\nallow if pkt.proto == udp and "
         "pkt.src_ip == 10.9.0.9 and pkt.dst_port == 5353",
         "a drop's Allow this fills the form with the rule it means")
  c.that("as it is loaded" in b.js(
      "document.querySelector('#candidate-note').textContent"),
         "and changes nothing until it is added")

  # Observing a zone is a change like any other: the button writes the
  # zone's declaration into the candidate.
  b.goto(url + "/policy/rules?zone=lan")
  c.that(b.js("document.querySelector('[data-observing=\"stats\"]')"
              ".textContent") == "not counting",
         "lan does not count its verdicts, and says so")
  b.js("document.querySelector('#zone-observing [data-body*=\"stats"
       "\"]').click()")
  b.wait("(document.querySelector('[data-observing=\"stats\"]') || "
         "{}).textContent === 'counted'", "the declaration to be rewritten")
  c.that(b.js("!document.querySelector('#zone-observing "
              "[data-body*=\"stats\"]')"),
         "what is on is not offered again")
  b.goto(url + "/changes/pending")
  diff = _changes_diff(b)
  c.that("zone lan = [lan0] { drop_events = on  stats = on }" in diff,
         "the candidate's diff shows the zone's declaration with what was "
         "added")
  c.that(strip_state(b, "compile") == "good",
         "and the compiler takes it: it can be applied")
  b.shot(shots / "phase2-observe-zone.png")
  b.goto(url + "/policy/rules")
  _discard(b, c)
  b.wait("!document.querySelector('[data-post=\"/policy/discard\"]')",
         "the candidate to be discarded")

  # ---- 3. the editor: a deliberate error is shown and cannot be applied
  b.goto(url + "/policy/editor")
  b.wait("document.querySelector('#fwl-editor').dataset.ready === 'true' "
         "&& document.querySelector('#fwl-editor').dataset.vocab === 'true'",
         "the editor")
  b.wait("document.querySelector('#check-state').textContent === "
         "'compiles'", "the loaded policy to check clean")
  c.has(b, "#fwl-editor .cm-content .e-tok-allow",
        "the editor highlights FWL with the same classes")
  c.that(b.js("document.querySelectorAll('#outline li').length") >= 3,
         "the outline lists the policy's blocks")
  good = b.js("window.fwlEditor.view.state.doc.toString()")
  bad = good.replace(
      "default drop",
      "allow if pkt.proto == tcp and pkt.dst_prt == 22\ndefault drop", 1)
  b.js(f"window.fwlEditor.setText({bad!r})")
  b.wait("document.querySelector('#check-state').textContent === "
         "'1 problem'", "the compiler's diagnostic")
  c.that(b.js("document.querySelector('#diagnostics').textContent"
              ".includes('did you mean')"),
         "the diagnostic is the compiler's own message")
  c.has(b, "#fwl-editor .cm-lintRange-error",
        "the diagnostic is marked in the text, on its line")
  b.pump(0.4)
  b.shot(shots / "phase2-editor-error.png")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"editor: {problem}")
  # The bar over the text: Save says the text is modified, and saves.
  c.that(b.js("document.querySelector('#ed-save').dataset.dirty") == "true"
         and b.js("document.querySelector('#editor-state').textContent")
         == "modified" and
         not b.js("document.querySelector('#ed-revert').disabled"),
         "typed text shows as modified: on Save, in the foot, on Revert")
  c.that("1 problem" in b.js("document.querySelector('#editor-problems')"
                             ".textContent") and
         b.js("document.querySelector('#editor-cursor').textContent")
         .startswith("Ln "),
         "the editor's foot says where the cursor is and counts problems")
  # Leaving with unsaved text asks, in the console's own dialog.
  b.js("document.querySelector('.c-rail a[href=\"/changes/pending\"]')"
       ".click()")
  facts = _dialog(b, c, "leave with unsaved text")
  c.that("Leave" in facts["title"], "leaving with unsaved text asks first")
  _dialog_press(b, "cancel")
  c.that(b.js("location.pathname") == "/policy/editor",
         "and staying stays")
  b.js("document.querySelector('#ed-undo').click()")
  b.wait("document.querySelector('#ed-save').dataset.dirty === 'false'",
         "Undo to take the typed text back")
  b.js("document.querySelector('#ed-redo').click()")
  b.wait("document.querySelector('#ed-save').dataset.dirty === 'true'",
         "Redo to bring it back")
  b.js("document.querySelector('#ed-find').click()")
  b.wait("!!document.querySelector('#fwl-editor .cm-search')",
         "the search panel")
  b.key("Escape")
  b.js("document.querySelector('#ed-save').click()")
  b.wait("document.querySelector('#editor-state').textContent === 'saved'",
         "the save")
  c.that(b.js("document.querySelector('#ed-save').dataset.dirty") == "false"
         and b.js("document.querySelector('#ed-revert').disabled"),
         "saved, the Save button is quiet again")
  b.goto(url + "/changes/pending")
  c.that(b.js("document.querySelector('#chg-apply').disabled"),
         "a candidate that does not compile has no Apply")
  c.that("does not compile" in b.js(
      "document.querySelector('#chg-why-not').textContent"),
         "and the page says why")
  c.that(strip_state(b, "compile") == "bad" and b.js(
      "!!document.querySelector('[data-detail] .chg-anno')"),
         "with the compiler's message, on its line")
  refused = b.js(
      "window.Console.postJson('/policy/apply', {minutes: 1})")
  c.that(refused.get("ok") is False and
         "does not compile" in refused.get("error", ""),
         "the server refuses to apply it whatever a page sends")
  c.that(b.js("document.querySelector('.c-pending').hidden"),
         "nothing was applied")
  b.shot(shots / "phase2-review-refused.png")
  b.errors.clear()

  # Completion, typed: `pkt.dst_p` offers the field, with its type.
  b.goto(url + "/policy/editor")
  b.wait("document.querySelector('#fwl-editor').dataset.vocab === 'true'",
         "the vocabulary")
  b.js("var v = window.fwlEditor.view; v.focus();"
       "v.dispatch({changes: {from: v.state.doc.length, insert: '\\n'},"
       " selection: {anchor: v.state.doc.length + 1}})")
  for ch in "pkt.dst_p":
    b.key(ch)
  b.wait("!!document.querySelector('.cm-tooltip-autocomplete')",
         "the completion list")
  c.that(b.js("document.querySelector('.cm-tooltip-autocomplete')"
              ".textContent.includes('pkt.dst_port')"),
         "completion offers the packet fields fwl has")
  c.that(b.js("document.querySelector('.cm-tooltip-autocomplete')"
              ".textContent.includes('port')"),
         "with what kind of value each is")
  b.shot(shots / "phase2-editor-completion.png")
  b.key("Escape")
  # Leaving with unsaved text is asked about in the console's dialog,
  # when a link of the page is followed.
  b.js("document.querySelector('.c-rail a[href=\"/changes/pending\"]')"
       ".click()")
  facts = _dialog(b, c, "leave with unsaved text",
                  shots / "modal-unsaved")
  c.that(facts["ok"] == "Save and leave", "leaving offers to save first")
  b.key("Escape")
  b.wait(f"!{OPEN_DIALOG}", "Esc to close the dialog")
  c.that(b.js("location.pathname") == "/policy/editor",
         "Esc stays on the page")
  b.js("document.querySelector('.c-rail a[href=\"/changes/pending\"]')"
       ".click()")
  _dialog(b, c, "leave with unsaved text, again")
  _dialog_press(b, "extra")
  b.wait("location.pathname === '/changes/pending'",
         "leaving without saving")
  # The candidate still holds the saved mistake: let none of it stay.
  b.goto(url + "/policy/rules")
  _discard(b, c)
  b.wait("document.readyState === 'complete' && "
         "!document.querySelector('[data-post=\"/policy/discard\"]')",
         "the discard")
  b.errors.clear()
  modal_checks(b, c, url, shots)
  drag_checks(b, c, url, shots)
  drag_keyboard_and_warning(b, c, url, shots)
  sheet_and_card_checks(b, c, url, shots)
  tables_checks(b, c, url, shots)
  print("policy: filling a table")
  fill_checks(b, c, url, shots)
  print("network: an interface's address through f-confd, and all the "
        "ways it ends (about three minutes)")
  network_checks(b, c, url, shots)

def _type_in_dialog(b, text):
  b.js("(function () { var i = " + OPEN_DIALOG + ".querySelector('input');"
       f" i.focus(); i.value = {text!r};"
       " i.dispatchEvent(new Event('input', {bubbles: true})); })()")

def modal_checks(b, c, url, shots):
  """Everything the console asks, it asks in its own dialog."""
  # ---- a new test case: a name, validated where it is typed
  b.goto(url + "/policy/editor")
  b.wait("document.querySelector('#fwl-editor').dataset.ready === 'true'",
         "the editor")
  b.js("document.querySelector('#new-test').focus();"
       "document.querySelector('#new-test').click()")
  facts = _dialog(b, c, "new test case", shots / "modal-new-test")
  c.that(facts["title"] == "New test case" and
         facts["ok"] == "Create test", "the dialog says what it makes")
  c.that(b.js("document.activeElement.name") == "name" and
         b.js(OPEN_DIALOG + ".querySelector('label span').textContent") ==
         "File name", "the name field is labelled and has the focus")
  _type_in_dialog(b, "not a name!")
  b.key("Enter")
  note = b.js(OPEN_DIALOG + ".querySelector('.c-dialog-note').textContent")
  c.that(b.js(f"!!{OPEN_DIALOG}") and "Only letters" in note,
         f"a name with other characters is refused in the dialog ({note!r})")
  c.that(b.js(OPEN_DIALOG + ".querySelector('input')"
              ".getAttribute('aria-invalid')") == "true",
         "and the field is marked invalid")
  b.shot(shots / "modal-new-test-invalid.png")
  _type_in_dialog(b, "e2e-case.pkt")
  b.key("Enter")
  b.wait(f"!{OPEN_DIALOG}", "Enter to submit the dialog")
  b.wait("!!document.querySelector('#file-tabs "
         "[data-file=\"e2e-case.pkt\"]')", "the new test's tab")
  names = b.js("Array.from(document.querySelectorAll('#file-tabs "
               "[data-file]')).map(e => e.dataset.file)")
  c.that(names.count("e2e-case.pkt") == 1,
         f"the test is a tab, with .pkt once ({names})")
  b.js("document.querySelector('#new-test').focus();"
       "document.querySelector('#new-test').click()")
  _dialog(b, c, "a second new test case")
  _type_in_dialog(b, "e2e-case")
  b.key("Enter")
  note = b.js(OPEN_DIALOG + ".querySelector('.c-dialog-note').textContent")
  c.that("already a test called e2e-case.pkt" in note,
         f"a name that exists is refused with a message ({note!r})")
  b.key("Escape")
  b.wait(f"!{OPEN_DIALOG}", "Esc to close the dialog")
  c.that(b.js("document.activeElement.id") == "new-test",
         "the focus goes back to the button that opened the dialog")
  text = b.js("window.fwlEditor.files.filter(f => f.name === "
              "'e2e-case.pkt')[0].text")
  c.that("ingress_zone: wan" in text and "bpf_action" in text,
         "the new test starts as a case for the policy's first zone")
  # Not saved: the test would stay in the candidate of every later step.

  # ---- remove a rule: cancel keeps it, Remove removes it
  port = 40000 + int(time.time()) % 20000
  _add_rule(b, c, url, "lan", port, "e2e: to be removed")
  row = ("Array.from(document.querySelectorAll('#rules-table tr[data-row]'))"
         f".filter(r => r.dataset.text.includes('{port}'))[0]")
  b.js(row + ".click()")
  b.wait("!document.querySelector('#rule-form [data-op=\"remove\"]')"
         ".hidden", "the row's buttons")
  b.js("document.querySelector('#rule-form [data-op=\"remove\"]').click()")
  facts = _dialog(b, c, "remove rule", shots / "modal-remove-rule")
  c.that(facts["ok"] == "Remove" and "candidate" in facts["effect"],
         "removing says it is the candidate that changes")
  _dialog_press(b, "cancel")
  c.that(b.js(f"!!{row}"), "Cancel removes nothing")
  b.js("document.querySelector('#rule-form [data-op=\"remove\"]').click()")
  _dialog(b, c, "remove rule, again")
  b.key("Enter")
  b.wait(f"!({row})", "the rule to be removed")

  # ---- revert now, from the bar
  _add_rule(b, c, url, "lan", port + 1, "e2e: reverted by hand")
  before = _status(b, "policy")
  _apply(b, c, url, 5)
  b.js("document.querySelector('.c-pending [data-post=\"/changes/revert\"]')"
       ".click()")
  facts = _dialog(b, c, "revert now", shots / "modal-revert-now")
  c.that(facts["ok"] == "Revert now" and "at once" in facts["effect"],
         "reverting says it happens at once")
  _dialog_press(b)
  b.wait("document.querySelector('.c-pending').hidden",
         "the pending bar to go", seconds=30)
  deadline = time.time() + 15
  while _status(b, "policy") != before and time.time() < deadline:
    b.pump(0.5)
  c.that(_status(b, "policy") == before,
         "the policy from before the change is loaded again")

  # ---- lift a ban: immediate, and the dialog says so
  b.goto(url + "/traffic/drops?src=10.9.0.66")
  try:
    b.wait("document.querySelectorAll('#drops-rows tr[data-row]').length "
           "> 0", "a drop of the banned source", seconds=100)
  except RuntimeError:
    c.that(False, "the banned source was dropped and recorded")
    return
  b.js("Array.from(document.querySelectorAll('#drops-rows tr[data-row]'))"
       ".filter(r => r.textContent.includes('banned'))[0].click()")
  b.wait("!!document.querySelector('[data-inspector] "
         "[data-action=\"forget\"]')", "the inspector's Lift the ban")
  b.js("document.querySelector('[data-inspector] [data-action=\"forget\"]')"
       ".click()")
  facts = _dialog(b, c, "lift ban", shots / "modal-lift-ban")
  c.that("10.9.0.66" in facts["title"] and "at once" in facts["effect"] and
         "nothing to revert" in facts["effect"],
         "lifting a ban says it is immediate and cannot be reverted")
  c.that(b.js(OPEN_DIALOG + ".dataset.kind") == "immediate",
         "and is drawn as an immediate action")
  _dialog_press(b)
  b.pump(1.5)
  c.that(b.js("(document.querySelector('[data-inspector] [data-error]')"
              " || {hidden: true}).hidden"),
         "the ban was lifted: fd took the table write")

RULE_TEXTS = ("Array.from(document.querySelectorAll('#rules-table "
              "tr[data-row]')).map(r => r.dataset.text)")

def _grip(b, index):
  """The middle of rule `index`'s grip, and the row's top and bottom."""
  return b.js(
      "(function () { var r = document.querySelector('#rules-table "
      f"tr[data-row=\"{index}\"]'); r.scrollIntoView({{block: 'nearest'}});"
      " var g = r.querySelector('[data-grip]').getBoundingClientRect();"
      " var q = r.getBoundingClientRect();"
      " return [g.left + g.width / 2, g.top + g.height / 2, q.top,"
      " q.bottom]; })()")

def _carry(b, index, above):
  """Pick rule `index` up by its grip and carry it over rule `above`."""
  # Rows are as high as what they say, so the list may have to scroll
  # to show either: bring the target in, then the rule, and read where
  # the target is only once nothing scrolls any more.
  _grip(b, above)
  x, y, _, _ = _grip(b, index)
  top, bottom = b.js(
      "(function () { var q = document.querySelector('#rules-table "
      f"tr[data-row=\"{above}\"]').getBoundingClientRect();"
      " return [q.top, q.bottom]; })()")
  b.mouse("move", x, y)
  b.mouse("down", x, y)
  target = top + (bottom - top) * 0.25
  for step in range(1, 7):
    b.mouse("move", x + 3 * step, y + (target - y) * step / 6)
  b.pump(0.2)
  return x + 18, target

def drag_checks(b, c, url, shots, tag=""):
  """Reordering in the builder by dragging a rule's grip."""
  b.size(*DESKTOP)
  b.goto(url + "/policy/rules?zone=wan")
  if b.js("!!document.querySelector('[data-post=\"/policy/discard\"]')"):
    _discard(b, c)
    b.wait("location.pathname === '/policy/rules' && "
           "document.readyState === 'complete' && "
           "!document.querySelector('[data-post=\"/policy/discard\"]')",
           "the candidate to be discarded")
    b.goto(url + "/policy/rules?zone=wan")
  before = b.js(RULE_TEXTS)
  c.that(len(before) >= 6, f"wan has rules to reorder ({len(before)}){tag}")
  c.that(b.js("document.querySelectorAll('#rules-table [data-grip]')"
              ".length") == len(before) - 1 and b.js(
      "document.querySelector('#rules-table tr[data-default=\"true\"] "
      ".c-grip').getAttribute('aria-disabled')") == "true",
         f"every rule has a grip and the default says why it has none{tag}")

  # Carried, then Esc: nothing moves and nothing is recorded.
  x, y = _carry(b, 5, 3)
  state = b.js("window.rulesDrag()")
  c.that(state == {"from": 5, "to": 3},
         f"rule 5 carried over rule 3 would land at 3 ({state}){tag}")
  c.that(b.js("document.querySelector('#rules-table tr[data-row=\"5\"]')"
              ".dataset.dragging") == "true" and b.js(
      "(function () { var l = document.querySelector('.c-drop-line');"
      " var r = document.querySelector('#rules-table tr[data-row=\"3\"]')"
      ".getBoundingClientRect(); return !l.hidden && Math.abs("
      "l.getBoundingClientRect().top + 1 - r.top) < 3; })()") and b.js(
      "!!document.querySelector('.c-drag-ghost')"),
         f"the row is dimmed, carried, and a line shows where it lands{tag}")
  b.shot(shots / f"drag-mid{tag}.png")
  b.key("Escape")
  b.pump(0.2)
  c.that(b.js("window.rulesDrag()") is None and
         not b.js("!!document.querySelector('.c-drop-line')"),
         f"Esc cancels the drag{tag}")
  b.mouse("up", x, y)
  b.pump(0.5)
  c.that(b.js(RULE_TEXTS) == before and "moved=" not in b.js(
      "location.search"), f"and nothing moved{tag}")

  # Carried and dropped: one edit, the statement and nothing else.
  x, y = _carry(b, 5, 3)
  b.mouse("up", x, y)
  b.wait("location.search.includes('moved=3')", "the move to be saved")
  b.wait("document.documentElement.dataset.consoleReady === 'true'",
         "the page after the move")
  want = before[:2] + [before[4]] + before[2:4] + before[5:]
  after = b.js(RULE_TEXTS)
  c.that(after == want, f"rule 5 is now rule 3, the rest in order{tag}")
  c.that(b.js("document.querySelector('#rules-table tr[data-moved]')"
              ".dataset.row") == "3", f"the moved row is marked{tag}")
  note = b.js("document.querySelector('#move-note').textContent")
  c.that("fwl test:" in note and "pass with the new order" in note,
         f"the tests ran on the new order, and the row says so "
         f"({note.strip()!r}){tag}")
  b.shot(shots / f"drag-dropped{tag}.png")
  b.goto(url + "/changes/pending")
  rows = b.js("Array.from(document.querySelectorAll('[data-detail] "
              ".chg-view[data-v=\"inline\"] .c-diff-row')).filter(r => "
              "['add', 'del'].includes(r.dataset.kind)).map(r => "
              "[r.dataset.kind, r.querySelector('.c-diff-text')"
              ".textContent])")
  adds = sorted(r[1] for r in rows if r[0] == "add")
  dels = sorted(r[1] for r in rows if r[0] == "del")
  c.that(len(rows) >= 2 and adds == dels,
         f"the diff shows a move and nothing else ({rows}){tag}")
  c.that(strip_state(b, "tests") == "good",
         f"the tests ran and they pass{tag}")
  b.shot(shots / f"drag-review{tag}.png")
  b.goto(url + "/policy/rules")
  _discard(b, c)
  b.wait("document.readyState === 'complete' && "
         "!document.querySelector('[data-post=\"/policy/discard\"]')",
         "the discard")

def drag_keyboard_and_warning(b, c, url, shots):
  """The keyboard's way to reorder, and a move that breaks a test."""
  b.goto(url + "/policy/rules?zone=wan")
  before = b.js(RULE_TEXTS)
  b.js("document.querySelector('#rules-table tr[data-row=\"2\"] "
       "[data-grip]').focus()")
  b.key(" ", code="Space")
  c.that(b.js("window.rulesDrag()") == {"from": 2, "to": 2} and
         "Picked up rule 2" in b.js(
             "document.querySelector('#rules-live').textContent"),
         "Space picks the rule up and says so")
  b.key("ArrowDown")
  b.key("ArrowDown")
  c.that(b.js("window.rulesDrag()") == {"from": 2, "to": 4} and
         "Position 4" in b.js(
             "document.querySelector('#rules-live').textContent"),
         "the arrows move it and the position is announced")
  b.key("Escape")
  c.that(b.js("window.rulesDrag()") is None and
         "Cancelled" in b.js(
             "document.querySelector('#rules-live').textContent") and
         b.js(RULE_TEXTS) == before, "Esc cancels it")
  b.key(" ", code="Space")
  b.key("ArrowDown")
  b.key(" ", code="Space")
  b.wait("location.search.includes('moved=3')", "the keyboard's move")
  b.wait("document.documentElement.dataset.consoleReady === 'true'",
         "the page after the move")
  c.that(b.js(RULE_TEXTS) == [before[0], before[2], before[1]] + before[3:],
         "Space drops it one place down")
  _discard(b, c)

  # A rule that would shadow SSH, added below it and then carried above:
  # the policy's own test notices, and the row says so.
  b.goto(url + "/policy/rules?zone=wan")
  b.js("var f = document.querySelector('#rule-form');"
       "f.elements.action.value = 'drop';"
       "f.elements.proto.value = 'tcp';"
       "f.elements.ports.value = '22';"
       "f.elements.src_kind.value = 'address';"
       "f.elements.src.value = '192.0.2.10';"
       "f.dispatchEvent(new Event('input', {bubbles: true}))")
  shadow = ("drop if pkt.proto == tcp and pkt.src_ip == 192.0.2.10 and "
            "pkt.dst_port == 22")
  b.wait("document.querySelector('#rule-preview').textContent.includes("
         "'192.0.2.10')", "the FWL of the shadowing rule")
  b.js("document.querySelector('#rule-form button[type=submit]"
       ":not([hidden])').click()")
  b.wait(f"({RULE_TEXTS}).includes({shadow!r})", "the rule to be added")
  texts = b.js(RULE_TEXTS)
  ssh = texts.index("allow if pkt.proto == tcp and pkt.dst_port == 22") + 1
  mine = texts.index(shadow) + 1
  c.that(mine > ssh, "set rule put it below the SSH rule")
  x, y = _carry(b, mine, ssh)
  b.mouse("up", x, y)
  b.wait(f"location.search.includes('moved={ssh}')", "the move")
  b.wait("document.documentElement.dataset.consoleReady === 'true'",
         "the page after the move")
  note = b.js("document.querySelector('#move-note').textContent")
  c.that(b.js("document.querySelector('#move-note').dataset.state") == "bad"
         and "1 of 2 test(s) fail" in note and "SSH" in note,
         f"a move that changes what decides for a test says so at the "
         f"rule ({note.strip()!r})")
  b.shot(shots / "drag-warning.png")
  b.goto(url + "/changes/pending")
  c.that(b.js("document.querySelector('#chg-apply').disabled"),
         "and the pipeline will not apply it")
  b.goto(url + "/policy/rules")
  _discard(b, c)
  b.wait("document.readyState === 'complete' && "
         "!document.querySelector('[data-post=\"/policy/discard\"]')",
         "the discard")

def _set_field(b, name, value):
  """Set one field of the open dialog as a person typing would."""
  b.js("(function () { var i = " + OPEN_DIALOG +
       f".querySelector('[name=\"{name}\"]'); i.value = {value!r};"
       " i.dispatchEvent(new Event('input', {bubbles: true}));"
       " i.dispatchEvent(new Event('change', {bubbles: true})); })()")

def _entries(b):
  return b.js("Array.from(document.querySelectorAll('#entries-rows "
              "tr[data-entry]')).map(r => r.dataset.entry)")

RULE_WIDTHS = ((1440, 900), (1100, 800), (390, 844))

def sheet_and_card_checks(b, c, url, shots):
  """The one-column builder: no rule is cut at any width, the form is
  a sheet that gives the focus back, and on a phone a rule is a card
  that moves by its own buttons."""
  sheet = "document.querySelector('#rule-sheet')"
  for w, h in RULE_WIDTHS:
    b.size(w, h)
    b.goto(url + "/policy/rules?zone=wan")
    b.pump(0.5)
    for problem in b.js(RULES_AUDIT):
      c.that(False, f"rules at {w}px: {problem}")
    for problem in b.js(LAYOUT_AUDIT):
      c.that(False, f"rules page at {w}px: {problem}")
    c.passed += 1
    facts = b.js(
        "(function () { var r = document.querySelector('#rules-table "
        "tr[data-editable=\"false\"]:not([data-default=\"true\"])');"
        " var code = r.querySelector('code');"
        " var a = r.querySelector('.c-act');"
        " return {wraps: getComputedStyle(code).whiteSpace,"
        " bar: getComputedStyle(r).boxShadow, word: a.textContent,"
        " ground: getComputedStyle(a).backgroundColor,"
        " border: getComputedStyle(a).borderTopWidth,"
        " display: getComputedStyle(r).display}; })()")
    c.that(facts["wraps"] == "pre-wrap",
           f"a raw statement wraps at {w}px ({facts['wraps']})")
    c.that(facts["word"] != "" and facts["border"] == "0px" and
           facts["ground"] in ("rgba(0, 0, 0, 0)", "transparent") and
           "inset" in facts["bar"],
           f"an action is its word and an edge on the row, no pill, at "
           f"{w}px ({facts})")
    b.shot(shots / f"roomy-rules-{w}.png")

    # The sheet: opened by its button, focus inside, closed by Esc and
    # by its button, focus back where it was.
    b.js("document.querySelector('#rule-add').focus();"
         "document.querySelector('#rule-add').click()")
    b.wait(f"{sheet}.open", f"the sheet at {w}px")
    b.pump(0.3)
    facts = b.js(
        "(function () { var d = " + sheet + ";"
        " var r = d.getBoundingClientRect();"
        " var p = document.querySelector('#rules-table')"
        ".getBoundingClientRect();"
        " return {modal: d.matches(':modal'),"
        " focus: d.contains(document.activeElement),"
        " left: r.left, right: r.right, width: r.width, height: r.height,"
        " vw: innerWidth, vh: innerHeight, list: p.width,"
        " title: document.querySelector('#rule-title').textContent}; })()")
    c.that(facts["modal"] and facts["focus"] and
           facts["title"].startswith("Add a rule"),
           f"Add rule opens a modal sheet with the focus in it ({facts})")
    c.that(facts["right"] <= facts["vw"] + 1 and facts["left"] >= -1 and
           facts["height"] >= facts["vh"] - 1,
           f"the sheet is inside the window and as high as it ({facts})")
    if w < 640:
      c.that(facts["width"] >= facts["vw"] - 1,
             f"on a phone the sheet is the screen ({facts})")
    else:
      c.that(facts["width"] < facts["vw"] * 0.6,
             f"on a desktop the sheet lies over the list's side ({facts})")
    listed = b.js("document.querySelector('#rules-table')"
                  ".getBoundingClientRect().width")
    c.that(abs(listed - facts["list"]) < 1,
           "and the list under it keeps its width: it is not squeezed")
    b.shot(shots / f"roomy-sheet-{w}.png")
    # Tab stays inside it: the focus is in the sheet or, between its
    # last control and its first, with the browser itself; never on
    # anything of the page under the sheet.
    inside, moved = True, set()
    for _ in range(30):
      b.key("Tab")
      at = b.js("(function () { var a = document.activeElement;"
                f" return [{sheet}.contains(a) || a === document.body,"
                " a.name || a.id || a.className]; })()")
      inside = inside and at[0]
      moved.add(at[1])
    c.that(inside and len(moved) > 3,
           f"Tab moves through the open sheet and never leaves it at "
           f"{w}px ({len(moved)} stops)")
    b.key("Escape")
    b.wait(f"!{sheet}.open", "Esc to close the sheet")
    c.that(b.js("document.activeElement.id") == "rule-add",
           "closing the sheet gives the focus back to Add rule")
    b.js("document.querySelector('#rules-table tr[data-row=\"9\"] "
         "[data-edit]').focus();"
         "document.querySelector('#rules-table tr[data-row=\"9\"] "
         "[data-edit]').click()")
    b.wait(f"{sheet}.open", "the sheet on rule 9")
    c.that(b.js("document.querySelector('#rule-title').textContent")
           .startswith("Rule 9") and
           b.js("document.querySelector('#rule-form').elements.ports"
                ".value") == "22",
           "a rule's edit button opens that rule in the sheet")
    b.js(f"{sheet}.querySelector('.c-sheet-close').click()")
    b.wait(f"!{sheet}.open", "the close button to close the sheet")
    c.that(b.js("!!document.activeElement.closest('tr[data-row=\"9\"]')"),
           "and the focus is back on the rule")

  # On a phone: a card per rule, readable, and movable without a drag.
  b.size(390, 844)
  b.goto(url + "/policy/rules?zone=wan")
  before = b.js(RULE_TEXTS)
  card = b.js(
      "(function () { var r = document.querySelector('#rules-table "
      "tr[data-row=\"10\"]'); var q = r.getBoundingClientRect();"
      " var up = r.querySelector('[data-move=\"up\"]')"
      ".getBoundingClientRect();"
      " var ed = r.querySelector('[data-edit]').getBoundingClientRect();"
      " var sum = r.querySelector('.c-rule-sum');"
      " return {width: q.width, vw: innerWidth, up: [up.width, up.height],"
      " edit: [ed.width, ed.height], sum: sum.textContent,"
      " sumShown: sum.getBoundingClientRect().width > 0,"
      " grip: r.querySelector('.c-rule-grip').getBoundingClientRect().width,"
      " head: document.querySelector('#rules-table thead')"
      ".getBoundingClientRect().height}; })()")
  c.that(card["sumShown"] and "tcp" in card["sum"] and
         ":443" in card["sum"] and "\u2192" in card["sum"],
         f"on a phone a rule is a card with its one line ({card})")
  c.that(min(card["up"]) >= 40 and min(card["edit"]) >= 40,
         f"its buttons are at least 40 px ({card})")
  c.that(card["grip"] == 0 and card["head"] == 0,
         "the card has no grip and the list no column headings")
  b.js("document.querySelector('#rules-table tr[data-row=\"10\"] "
       "[data-move=\"up\"]').click()")
  b.wait("location.search.includes('moved=')", "the move by button")
  # The new page's rows, not the moment between two documents.
  b.wait(f"document.querySelectorAll('#rules-table tr[data-row]').length "
         f"=== {len(before)}", "the rules after the move")
  after = b.js(RULE_TEXTS)
  c.that(after[8] == before[9] and after[9] == before[8],
         "a rule moves up on a phone by its button, with no drag")
  c.that(b.js("(function () { var r = document.querySelector("
              "'#rules-table tr[data-moved]').getBoundingClientRect();"
              " var s = document.querySelector('#rules-table')"
              ".getBoundingClientRect();"
              " return r.top >= s.top - 1 && r.bottom <= s.bottom + 1; })()"),
         "and the moved rule is in view, to be moved again")
  b.shot(shots / "roomy-card-moved-390.png")
  b.js("document.querySelector('#rules-table tr[data-moved] "
       "[data-move=\"down\"]').click()")
  b.wait("location.search.includes('moved=10')", "the move back")
  b.wait(f"document.querySelectorAll('#rules-table tr[data-row]').length "
         f"=== {len(before)} && document.readyState === 'complete'",
         "the rules after the move back")
  c.that(b.js(RULE_TEXTS) == before, "and moves down again the same way")
  _discard(b, c)
  b.wait("!document.querySelector('[data-post=\"/policy/discard\"]')",
         "the candidate to be discarded")
  b.size(*DESKTOP)
  # Policy, Tables at every width: nothing over anything, nothing cut.
  for w, h in RULE_WIDTHS:
    b.size(w, h)
    for path in ("/policy/tables", "/policy/tables?table=banned"):
      b.goto(url + path)
      b.pump(0.5)
      for problem in b.js(TABLES_AUDIT):
        c.that(False, f"tables at {w}px: {problem}")
      for problem in b.js(LAYOUT_AUDIT):
        c.that(False, f"tables page at {w}px: {problem}")
      c.passed += 1
    refs = b.js("Array.from(document.querySelectorAll('#table-refs thead "
                "th')).map(t => t.textContent)")
    c.that(refs == ["Zone", "Rule", "Access", "Statement"],
           f"Used by is a table with its columns at {w}px ({refs})")
  b.size(*DESKTOP)

def tables_checks(b, c, url, shots):
  """A table from nothing to dropping packets, and back to nothing."""
  name = "e2e_blocked"
  # Whoever is talking to the uplink and being dropped there now.
  b.goto(url + "/traffic/drops?zone=wan")
  b.wait("document.querySelectorAll('#drops-rows tr[data-row]').length > 0",
         "a drop on the uplink", seconds=40)
  gen = b.js("Array.from(document.querySelectorAll('#drops-rows "
             "tr[data-row]')).map(r => r.cells[2].textContent)"
             ".filter(t => /^[0-9.]+:/.test(t))[0].split(':')[0]")

  # ---- declare: a policy change, asked in the console's dialog
  b.goto(url + "/policy/tables")
  c.that(b.js("!!document.querySelector('#tables-list "
              "tr[data-table=\"banned\"]')"),
         "the tables the policy declares are listed")
  b.js("document.querySelector('#table-new').focus();"
       "document.querySelector('#table-new').click()")
  facts = _dialog(b, c, "new table", shots / "modal-new-table")
  c.that("policy change" in facts["effect"],
         "declaring a table says it is a policy change")
  kinds = b.js("Array.from(" + OPEN_DIALOG + ".querySelector("
               "'[name=\"kind\"]').options).map(o => o.value)")
  c.that({"ipv4", "cidr4", "ipv6", "cidr6", "port"} <= set(kinds),
         f"the kinds are fwl's own ({kinds})")
  _set_field(b, "name", "banned")
  b.key("Enter")
  note = b.js(OPEN_DIALOG + ".querySelector('.c-dialog-note').textContent")
  c.that("already declares a table banned" in note,
         f"a name that exists is refused in the dialog ({note!r})")
  _set_field(b, "name", name)
  _set_field(b, "max", "64")
  b.js(OPEN_DIALOG + ".querySelector('[data-dialog=\"ok\"]').click()")
  b.wait(f"location.search.includes('table={name}')", "the new table")
  b.wait("document.documentElement.dataset.consoleReady === 'true'",
         "the page with the new table")
  c.that("not applied" in b.js(
      f"document.querySelector('tr[data-table=\"{name}\"]').textContent"),
         "it is in the candidate, and the list says it is not applied")
  c.that(b.js("!document.querySelector('[data-entries]')"),
         "a table that is not loaded offers no entry writes")
  c.that(b.js("document.querySelector('#entries-why').dataset.step") ==
         "review" and "not on the box yet" in b.js(
             "document.querySelector('#entries-why-text').textContent") and
         b.js("document.querySelector('#entries-step')"
              ".getAttribute('href')") == "/changes/pending",
         "it says why, and offers Review right there")
  c.that(b.js(f"document.querySelector('tr[data-table=\"{name}\"] "
              "[data-table-action]').textContent.trim()") ==
         "Review", "and so does its row in the list")
  fwl = b.js("document.querySelector('#table-decl pre').textContent")
  c.that(f"table {name} {{" in fwl and "writable = true" in fwl,
         "the declaration is shown as the FWL it is")

  # ---- a rule that reads it, from the builder
  b.goto(url + "/policy/rules?zone=wan")
  c.that(b.js("Array.from(document.querySelector('#rule-form').elements"
              ".src_table.options).map(o => o.value)")[-1] == "__new__",
         "the rule form's table list offers a new table")
  b.goto(url + f"/policy/rules?zone=wan&src_table={name}")
  want = f"drop if pkt.src_ip in {name}"
  b.wait(f"document.querySelector('#rule-preview').textContent"
         f".includes({want!r})", "the rule that reads the new table")
  b.js("var f = document.querySelector('#rule-form');"
       "f.elements.position.value = '2';"
       "f.elements.comment.value = 'e2e: a pasted blocklist';"
       "f.dispatchEvent(new Event('input', {bubbles: true}))")
  b.js("document.querySelector('#rule-form button[type=submit]"
       ":not([hidden])').click()")
  b.wait(f"({RULE_TEXTS}).includes({want!r})", "the rule to be added")
  _apply(b, c, url, 1)
  b.js("document.querySelector('#confirm-button').click()")
  b.wait("document.querySelector('.c-pending').hidden",
         "the confirm", seconds=30)

  # ---- entries: immediate, by paste, counted
  b.goto(url + f"/policy/tables?table={name}")
  c.that("loaded" == b.js(
      f"document.querySelector('tr[data-table=\"{name}\"] .c-word')"
      ".textContent"), "applied, the table is loaded")
  c.that(b.js("Array.from(document.querySelectorAll('#table-refs tbody "
              "tr')).map(r => [r.cells[0].textContent, r.cells[1]"
              ".textContent, r.cells[2].textContent])") ==
         [["wan", "rule 2", "reads"]],
         "and says in columns which rule of which zone reads it")
  c.that("select=2" in b.js("document.querySelector('#table-refs tbody a')"
                            ".getAttribute('href')"),
         "the rule links to itself on the Rules page")
  for problem in b.js(TABLES_AUDIT):
    c.that(False, f"tables: {problem}")
  b.js("document.querySelector('[data-entries=\"add\"]').click()")
  facts = _dialog(b, c, "add entries", shots / "modal-add-entries")
  c.that(b.js(OPEN_DIALOG + ".dataset.kind") == "immediate" and
         "at once" in facts["effect"] and "no confirm window" in
         facts["effect"], "adding entries says it is immediate")
  _set_field(b, "text", f"# pasted\n192.0.2.99\n{gen}\nnot-an-address\n")
  _dialog_press(b)
  b.wait("!!document.querySelector('#entries-result-text')",
         "what the write did")
  said = b.js("document.querySelector('#entries-result').textContent")
  c.that("2 entries added" in said and "1 line refused" in said and
         "not-an-address" in said,
         f"the paste is counted: accepted, refused and why ({said!r})")
  c.that(set(_entries(b)) == {"192.0.2.99", gen},
         "the entries are in the table")
  b.shot(shots / "phase2-tables.png")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"tables: {problem}")
  # Search narrows the list.
  b.goto(url + f"/policy/tables?table={name}&q=192.0.2")
  c.that(_entries(b) == ["192.0.2.99"], "search finds an entry")

  # ---- and its packets are dropped by the rule that reads the table
  b.goto(url + f"/traffic/drops?src={gen}")
  b.wait("Array.from(document.querySelectorAll('#drops-rows tr[data-row]'))"
         f".some(r => r.textContent.includes('in {name}'))",
         "a packet of the pasted address dropped by the table's rule",
         seconds=40)
  c.that(True, "an entry's packets are dropped on the box")

  # ---- remove one entry; delete is refused while a rule reads it
  b.goto(url + f"/policy/tables?table={name}")
  b.js(f"document.querySelector('[data-entries=\"remove\"]"
       f"[data-entry=\"{gen}\"]').click()")
  facts = _dialog(b, c, "remove entry")
  c.that(gen in facts["title"] and "at once" in facts["effect"],
         "removing an entry says it is immediate")
  _dialog_press(b)
  b.wait("!!document.querySelector('#entries-result-text')", "the removal")
  c.that(_entries(b) == ["192.0.2.99"], "the entry is gone")
  b.js("document.querySelector('#table-delete').click()")
  _dialog(b, c, "delete table")
  _dialog_press(b)
  b.wait("!document.querySelector('#table-decl [data-error]').hidden",
         "the refusal")
  why = b.js("document.querySelector('#table-decl [data-error]')"
             ".textContent")
  c.that("still used" in why and want in why,
         f"deleting a table a rule reads is refused, with the rule "
         f"({why!r})")
  # That refusal is a 400 by design, not a fault of the page.
  b.pump(0.3)
  b.errors.clear()

  # ---- a learned table: age, time left, forget
  b.goto(url + "/policy/tables?table=banned")
  deadline = bounded.Deadline(110, "a source to be banned")
  while not _entries(b) and not deadline.passed():
    b.pump(3)
    b.goto(url + "/policy/tables?table=banned")
  rows = b.js("Array.from(document.querySelectorAll('#entries-rows "
              "tr[data-entry]')).map(r => Array.from(r.cells).map("
              "e => e.textContent))")
  c.that(len(rows) > 0 and rows[0][1] != "" and rows[0][2] != "",
         f"a learned entry shows its age and the time it has left ({rows})")
  if rows:
    banned = rows[0][0]
    b.js("document.querySelector('[data-entries=\"forget\"]').click()")
    facts = _dialog(b, c, "forget entry", shots / "modal-forget-entry")
    c.that(banned in facts["title"] and "writes it again" in
           facts["effect"], "forgetting says what it does and does not")
    _dialog_press(b)
    b.wait("!!document.querySelector('#entries-result-text')", "the forget")
    c.that("1 entry forgotten" in b.js(
        "document.querySelector('#entries-result').textContent") and
           banned not in _entries(b), "the learned entry is forgotten")

  # ---- both kinds of change are on the record
  b.goto(url + "/changes/log")
  log = b.js("document.querySelector('.c-table').textContent")
  c.that("table add" in log and f"{name}: 2 entries" in log and
         "table remove" in log and "table forget" in log and
         f"in {name}" in log,
         "the table writes and the change that declared the table are in "
         "the change log, by name")

  # ---- back to nothing: the rule and the table go through the pipeline
  b.goto(url + "/policy/rules?zone=wan")
  b.js("Array.from(document.querySelectorAll('#rules-table tr[data-row]'))"
       f".filter(r => r.dataset.text === {want!r})[0].click()")
  b.wait("!document.querySelector('#rule-form [data-op=\"remove\"]')"
         ".hidden", "the row's buttons")
  b.js("document.querySelector('#rule-form [data-op=\"remove\"]').click()")
  _dialog(b, c, "remove the table's rule")
  _dialog_press(b)
  b.wait(f"!({RULE_TEXTS}).includes({want!r})", "the rule to be removed")
  b.goto(url + f"/policy/tables?table={name}")
  b.js("document.querySelector('#table-delete').click()")
  _dialog(b, c, "delete table, unused now")
  _dialog_press(b)
  b.wait("location.search === ''", "the table to be deleted")
  b.wait("document.documentElement.dataset.consoleReady === 'true'",
         "the page without the table")
  c.that("deleted in your candidate" in b.js(
      f"document.querySelector('tr[data-table=\"{name}\"]').textContent"),
         "deleted in the candidate, still loaded until it is applied")
  _apply(b, c, url, 1)
  b.js("document.querySelector('#confirm-button').click()")
  b.wait("document.querySelector('.c-pending').hidden",
         "the confirm", seconds=30)
  b.goto(url + "/policy/tables")
  c.that(b.js(f"!document.querySelector('tr[data-table=\"{name}\"]')"),
         "applied, the table is gone from the box")

def _in_view(b, selector):
  """True if the element is inside the window and inside whatever
  scrolls it: a person can see it without scrolling."""
  return b.js(
      "(function () { var e = document.querySelector(" + repr(selector) +
      "); if (!e) return false; var r = e.getBoundingClientRect();"
      " if (r.width === 0 || r.right > innerWidth + 1 || r.left < 0)"
      " return false;"
      " for (var p = e.parentElement; p; p = p.parentElement) {"
      "   var cs = getComputedStyle(p);"
      "   if (cs.overflowX === 'visible') continue;"
      "   var q = p.getBoundingClientRect();"
      "   if (r.right > q.right + 1 || r.left < q.left - 1) return false;"
      " } return true; })()")

def _type(b, selector, text):
  """Put text in a field as a person typing would."""
  b.js("(function () { var i = document.querySelector(" + repr(selector) +
       f"); i.focus(); i.value = {text!r};"
       " i.dispatchEvent(new Event('input', {bubbles: true})); })()")

def _result(b):
  """Wait for what the last table write did, and return its words.

  The page reloads into the result: `_writing` marks the page the
  write is made from, and this waits for one without the mark.
  """
  b.wait("!window.e2eWriting && "
         "document.documentElement.dataset.consoleReady === 'true' && "
         "!!document.querySelector('#entries-result-text')",
         "what the write did", seconds=20)
  return b.js("document.querySelector('#entries-result').textContent")

def _writing(b):
  """Mark this page as the one a table write is about to be made from."""
  b.js("window.e2eWriting = true")

BASE_BLOCKED = ["198.51.100.0/24", "203.0.113.66/32"]

def fill_checks(b, c, url, shots):
  """Filling a table: one entry, a pasted list, a file, replace all,
  reload. Every way in is on the page, and none needs to be found."""
  b.goto(url + "/policy/tables")
  c.that(b.js("document.querySelector('tr[data-table=\"blocked\"] "
              "[data-table-action]').textContent.trim()") == "Add entries"
         and _in_view(b, "tr[data-table=\"blocked\"] [data-table-action]"),
         "a writable table's row offers Add entries, where it can be seen")
  c.that(b.js("document.querySelector('tr[data-table=\"banned\"] "
              "[data-table-action]').textContent.trim()") == "Entries",
         "a table rules write offers its entries")
  b.js("document.querySelector('tr[data-table=\"blocked\"] "
       "[data-table-action]').click()")
  b.wait("location.search.includes('table=blocked') && "
         "document.documentElement.dataset.consoleReady === 'true'",
         "the table's page")
  b.wait("document.activeElement === document.querySelector('#entry-one')",
         "the entry field to have the focus")
  c.that(True, "the row's action lands in the field an entry is typed in")
  if set(_entries(b)) != set(BASE_BLOCKED):
    c.that(False, f"blocked holds its base entries at the start "
                  f"({_entries(b)}): run devbox.py dev")

  # ---- one entry: judged as it is typed, added with Enter
  _type(b, "#entry-one", "not-an-address")
  b.wait("document.querySelector('#entry-one-note').dataset.state === 'bad'",
         "the field to say what is wrong")
  said = b.js("document.querySelector('#entry-one-note').textContent")
  c.that("not an IPv4 prefix" in said and "IPv4 prefix like" in said,
         f"what is not an entry is refused in plain words ({said!r})")
  b.key("Enter")
  b.pump(0.6)
  c.that(set(_entries(b)) == set(BASE_BLOCKED),
         "and Enter does not add it")
  _type(b, "#entry-one", "192.0.2.77")
  b.wait("document.querySelector('#entry-one-note').dataset.state === "
         "'good'", "the field to say what Enter will add")
  c.that("192.0.2.77/32" in b.js(
      "document.querySelector('#entry-one-note').textContent"),
         "the field says what will be added, as fd will hold it")
  b.shot(shots / "tables-add-one.png")
  _writing(b)
  b.key("Enter")
  said = _result(b)
  c.that("1 entry added" in said and "192.0.2.77/32" in _entries(b),
         f"Enter adds one entry ({said!r})")
  b.wait("document.activeElement === document.querySelector('#entry-one')",
         "the field to have the focus again")
  c.that(True, "and the next one can be typed at once")

  # ---- a pasted list: counted as it is pasted
  b.js("document.querySelector('[data-entries=\"add\"]').click()")
  facts = _dialog(b, c, "paste a list")
  c.that("at once" in facts["effect"], "pasting says it is immediate")
  _set_field(b, "text", "192.0.2.80\n192.0.2.81/32\nnope\n")
  b.wait("/2 entries, 1 line/.test(" + OPEN_DIALOG +
         ".querySelector('.c-dialog-note').textContent)",
         "the dialog to count the list")
  c.that("nope" in b.js(OPEN_DIALOG + ".querySelector('.c-dialog-note')"
                        ".textContent"),
         "the paste box says which line is not an entry before it is sent")
  _writing(b)
  _dialog_press(b)
  said = _result(b)
  c.that("2 entries added" in said and "1 line refused" in said,
         f"the pasted list is added and counted ({said!r})")

  # ---- a file: read in the page, shown before it is sent
  feed = shots / "entries-feed.txt"
  feed.write_text("# from a file\n192.0.2.90/31\n192.0.2.92\n")
  if hasattr(b, "set_files"):
    b.set_files("#entries-file", [str(feed)])
    facts = _dialog(b, c, "entries from a file")
    b.wait(OPEN_DIALOG + ".querySelector('textarea').value.includes("
           "'192.0.2.90/31')", "the file's text in the dialog")
    c.that("entries-feed.txt" in b.js(
        OPEN_DIALOG + ".querySelector('.c-dialog-text').textContent"),
           "a picked file is shown, by name, before anything is sent")
    b.wait("/2 entries, every line/.test(" + OPEN_DIALOG +
           ".querySelector('.c-dialog-note').textContent)",
           "the file's lines to be counted")
    _writing(b)
    _dialog_press(b)
    said = _result(b)
    c.that("2 entries added" in said and "192.0.2.90/31" in _entries(b),
           f"the file's entries are added ({said!r})")
  c.that(b.js("!!document.querySelector('[data-entries=\"file\"]')"),
         "the page offers a file beside the paste box")

  # ---- replace all, then reload from the file fd keeps
  b.js("document.querySelector('[data-entries=\"replace\"]').click()")
  facts = _dialog(b, c, "replace all")
  c.that("exactly these" in b.js(
      OPEN_DIALOG + ".querySelector('.c-dialog-text').textContent"),
         "replacing says the table will hold exactly the list")
  _set_field(b, "text", "\n".join(BASE_BLOCKED + ["192.0.2.99"]) + "\n")
  _writing(b)
  _dialog_press(b)
  said = _result(b)
  c.that("now holds 3 entries" in said and
         set(_entries(b)) == set(BASE_BLOCKED + ["192.0.2.99/32"]),
         f"replace all leaves exactly the list ({said!r}, {_entries(b)})")
  b.js("document.querySelector('[data-entries=\"reload\"]').click()")
  _dialog(b, c, "reload from source")
  _writing(b)
  _dialog_press(b)
  said = _result(b)
  c.that("Re-read from its source" in said and
         set(_entries(b)) == set(BASE_BLOCKED + ["192.0.2.99/32"]),
         f"reload re-reads the file fd wrote ({said!r})")
  b.shot(shots / "tables-filled.png")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"tables, filled: {problem}")
  # Back to the base list.
  b.js("document.querySelector('[data-entries=\"replace\"]').click()")
  _dialog(b, c, "replace all, back to the base")
  _set_field(b, "text", "\n".join(BASE_BLOCKED) + "\n")
  b.js(OPEN_DIALOG + ".querySelector('[name=\"force\"]').checked = true")
  _writing(b)
  _dialog_press(b)
  _result(b)
  c.that(set(_entries(b)) == set(BASE_BLOCKED),
         "the table is back at its base entries")

  # ---- a table that cannot be filled says why, and what would help
  b.goto(url + "/policy/tables?table=banned")
  why = b.js("document.querySelector('#entries-why-text').textContent")
  c.that("Rules fill this table" in why and b.js(
      "!!document.querySelector('#entries-step[data-new-table]')") and
         b.js("!document.querySelector('#entry-one')"),
         f"a table rules write says why nothing is added by hand, and "
         f"offers a table that can be ({why!r})")

  # ---- a rule can read a table for its destination too
  b.goto(url + "/policy/rules?zone=lan")
  b.js("var f = document.querySelector('#rule-form');"
       "f.elements.action.value = 'drop'; f.elements.proto.value = 'any';"
       "f.elements.dst_kind.value = 'table';"
       "f.elements.dst_table.value = 'blocked';"
       "f.dispatchEvent(new Event('input', {bubbles: true}))")
  b.wait("document.querySelector('#rule-preview').textContent.includes("
         "'drop if pkt.dst_ip in blocked')",
         "the rule that reads a table for its destination")
  c.that(not b.js("document.querySelector('#f-dst-table').hidden") and
         b.js("document.querySelector('#f-dst').hidden"),
         "the rule form offers a destination in a table")

def _net_pending(b):
  """A change with a part of system.yaml waits, and the bar says so."""
  return b.js("!document.querySelector('.c-pending').hidden") and bool(
      _changes_state(b).get("system"))

def _iface_row(b, name):
  """One row of the interfaces table, as {column heading: text}."""
  return b.js(
      "(function () { var t = document.querySelector('#if-table');"
      " var heads = Array.from(t.tHead.rows[0].cells).map("
      "c => c.textContent.trim());"
      f" var r = t.querySelector('tr[data-row=\"{name}\"]');"
      " if (!r) return null; var out = {};"
      " Array.from(r.cells).forEach((c, i) => { out[heads[i]] = "
      "c.textContent.trim(); }); return out; })()")

def _open_iface(b, url, name):
  b.goto(url + f"/network/interfaces?iface={name}")
  b.wait("document.documentElement.dataset.networkReady === 'true'",
         "network.js")
  b.wait("!document.querySelector('[data-inspector]').hidden && "
         "!!document.querySelector('.c-detail[data-iface=\"" + name +
         "\"]')", f"the dock for {name}")

def _set_address(b, c, url, iface, address):
  """Put an address for a port into the network candidate."""
  _open_iface(b, url, iface)
  b.js("var f = document.querySelector('#detail-address');"
       "f.elements.mode.value = 'static';"
       "f.elements.mode.dispatchEvent(new Event('change', {bubbles: true}));"
       f"f.elements.address.value = {address!r}")
  b.js("document.querySelector('#detail-address-save').click()")

def _apply_network(b, c, url, minutes=1):
  """Apply the network candidate from Changes; lands on Live. Returns
  /changes/state of the change."""
  return _changes_apply(b, c, url, minutes, comment="e2e",
                        what="the network change")

def _change_outcome(b, url, n, seconds=0):
  """How change #n ended, as its History says; waits up to `seconds`
  for it to have ended."""
  deadline = time.time() + seconds
  while True:
    b.goto(url + f"/changes/history/{n}")
    o = b.js("(e => e ? e.dataset.o : '')(document.querySelector("
             "'#chg-cmeta .chg-out'))")
    if o not in ("", "watching") or time.time() >= deadline:
      return o
    b.pump(1)

def network_checks(b, c, url, shots):
  """An interface's address through the pipeline: candidate, check,
  a confirmed apply by f-confd, and all three ways it can end."""
  base, other, third = "10.9.0.1/24", "10.9.0.5/24", "10.9.0.9/24"
  b.goto(url + "/network/interfaces")
  b.wait("document.documentElement.dataset.networkReady === 'true'",
         "network.js")
  if _net_pending(b) or b.js("!!document.querySelector('#confd-down')"):
    c.that(False, "the network pipeline can be tested: f-confd answers "
                  "and no network change is pending (devbox.py dev)")
    return
  if b.js("!!document.querySelector('#review-network')"):
    b.js("window.Console.postJson('/network/discard', {})")
    b.pump(0.5)
  for name in ("eth0", "lan0", "g1"):
    c.that(_iface_row(b, name) is not None, f"{name} is a row")
  lan = _iface_row(b, "lan0")
  c.that(lan["Link"] == "up" and base in lan["Addresses"] and
         lan["Configured"] == base and lan["Filtered in"] == "lan" and
         lan["Services"] == "lan",
         f"a row says link, live address, configured address, policy "
         f"zone and service zone ({lan})")
  c.that("the host's" in _iface_row(b, "eth0")["Configured"],
         "a port the host addresses says so")
  c.has(b, "#session-path", "the page says where the session arrives")

  # ---- the dock: what can be changed, and what cannot
  _open_iface(b, url, "eth0")
  c.has(b, "#detail-external",
        "a port the host addresses has no address form, and says why")
  _open_iface(b, url, "lan0")
  c.that(b.js("document.querySelector('#detail-address').elements.address"
              ".value") == base, "the form holds the configured address")
  c.that("einheit-f set mtu" in b.js(
      "document.querySelector('#detail-not-here').textContent"),
         "what is not offered (MTU, admin state) is named with why")
  b.shot(shots / "network-interface.png")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"interfaces, a port open: {problem}")

  # ---- an address that is not one is refused where it is typed
  b.js("document.querySelector('#detail-address').elements.address.value = "
       "'10.9.0.5'")
  b.js("document.querySelector('#detail-address-save').click()")
  # Refused at the field (a cidr), before anything is sent.
  b.wait(REFUSAL % "#detail-address", "the refusal")
  said = b.js(REFUSAL % "#detail-address")
  c.that("prefix length" in said and b.js(
      "document.querySelector('#detail-address [name=address]')"
      ".getAttribute('aria-invalid')") == "true",
         f"an address without its prefix length is refused at its field, "
         f"in plain words ({said!r})")
  b.pump(0.3)
  b.errors.clear()

  # ---- moving a port to a zone is a policy change
  _open_iface(b, url, "lan0")
  b.js("document.querySelector('#detail-zone .c-picker-btn').click()")
  b.wait("!!document.querySelector('.c-picker-pop')", "the zone picker")
  b.js("var s = document.querySelector('.c-picker-search'); s.value = "
       "'wan'; s.dispatchEvent(new Event('input', {bubbles: true}))")
  b.key("Enter")
  b.wait("document.querySelector('#detail-zone input[name=\"zone\"]')"
         ".value === 'wan'", "the picker's choice")
  b.js("document.querySelector('#detail-zone-save').click()")
  b.wait("!document.querySelector('#detail-zone [data-error]').hidden",
         "the refusal of an empty zone")
  c.that("leave zone lan with no interface" in b.js(
      "document.querySelector('#detail-zone [data-error]').textContent"),
         "a move that would leave a zone empty is refused, with why")
  b.pump(0.3)
  b.errors.clear()
  _open_iface(b, url, "g1")
  b.js("document.querySelector('#detail-zone .c-picker-btn').click()")
  b.wait("!!document.querySelector('.c-picker-pop')", "the zone picker")
  b.js("var s = document.querySelector('.c-picker-search'); s.value = "
       "'lan'; s.dispatchEvent(new Event('input', {bubbles: true}))")
  b.key("Enter")
  b.js("document.querySelector('#detail-zone-save').click()")
  b.wait("!!document.querySelector('#review-policy')",
         "the policy candidate")
  row = _iface_row(b, "g1")
  c.that(row["Filtered in"] == "lan" and "candidate" in row["Interface"],
         f"the move is in the policy candidate, and the row says so ({row})")
  b.goto(url + "/changes/pending")
  c.that("zone lan = [lan0, g1]" in _changes_diff(b),
         "it goes through Changes as the policy's zone line it is")
  b.goto(url + "/policy/rules")
  _discard(b, c)
  b.pump(1.0)

  # ---- a VLAN and a service zone: edits of the same candidate
  _open_iface(b, url, "lan0")
  b.js("var f = document.querySelector('#detail-vlan');"
       "f.elements.name.value = 'lan0v120'; f.elements.id.value = '4095'")
  b.js("document.querySelector('#detail-vlan-save').click()")
  b.wait(REFUSAL % "#detail-vlan", "the refusal of a VLAN id")
  c.that("1 to 4094" in b.js(REFUSAL % "#detail-vlan") and
         b.js("document.querySelector('#detail-vlan [name=id]')"
              ".getAttribute('aria-invalid')") == "true",
         "a VLAN id out of range is refused at the field it is typed "
         "in, with the range")
  b.pump(0.3)
  b.errors.clear()
  b.js("document.querySelector('#detail-vlan').elements.id.value = '120'")
  b.js("document.querySelector('#detail-vlan-save').click()")
  b.wait("!!document.querySelector('#review-network') && "
         "!!document.querySelector('tr[data-row=\"lan0v120\"]')",
         "the VLAN in the candidate")
  row = _iface_row(b, "lan0v120")
  c.that(b.js("document.querySelector('tr[data-row=\"lan0v120\"]')"
              ".dataset.parent") == "lan0" and row["Link"] == "absent",
         f"a VLAN declared in the candidate is a row under its port, and "
         f"says the kernel has no such device yet ({row})")
  _open_iface(b, url, "lan0")
  _pick_in(b, "#detail-syszone", "wan")
  b.js("document.querySelector('#detail-syszone-save').click()")
  b.wait("location.search.includes('iface=lan0') && "
         "document.documentElement.dataset.networkReady === 'true' && "
         "(_r => _r && _r.cells.length > 0)(document.querySelector("
         "'tr[data-row=\"lan0\"]'))", "the service zone in the candidate")
  b.pump(0.5)
  c.that(_iface_row(b, "lan0")["Services"] == "wan" and
         _iface_row(b, "lan0")["Filtered in"] == "lan",
         "the zone whose services a port carries is changed apart from "
         "the zone it is filtered in")
  # Both are in the candidate's Interfaces group (the CLI verbs that
  # write them are no longer listed: the group's diff is the record).
  b.goto(url + "/changes/pending")
  diff = _changes_diff(b)
  c.that("lan0v120:" in diff and "vlan: 120" in diff and
         "zone: wan" in diff and
         "sys-interfaces" in b.js("document.querySelector('#chg')"
                                  ".innerHTML"),
         "both are in the candidate's Interfaces group")
  b.js("document.querySelector('#chg-discard-all').click()")
  facts = _dialog(b, c, "discard the network candidate")
  c.that("not touched" in facts["effect"],
         "discarding says what it leaves alone")
  _dialog_press(b)
  b.wait("location.pathname === '/changes/pending' && "
         "document.readyState === 'complete' && "
         "!document.querySelector('.chg-li')", "the discard")
  b.goto(url + "/network/interfaces")
  b.wait("document.documentElement.dataset.networkReady === 'true' && "
         "!!document.querySelector('tr[data-row=\"lan0\"]')", "network.js")
  c.that(_iface_row(b, "lan0v120") is None and
         _iface_row(b, "lan0")["Services"] == "lan" and
         b.js("!document.querySelector('#review-network')"),
         "discarded, the candidate's VLAN and zone are gone ("
         f"{_iface_row(b, 'lan0v120')}, {_iface_row(b, 'lan0')}, "
         f"{b.js('!!document.querySelector(\"#review-network\")')})")

  # ---- 1. an address, applied, not confirmed: it comes back by itself
  _set_address(b, c, url, "lan0", other)
  b.wait("!!document.querySelector('#review-network')",
         "the network candidate")
  c.that("candidate" in _iface_row(b, "lan0")["Interface"] and
         base in _iface_row(b, "lan0")["Addresses"],
         "the candidate is marked on the row, and the link is untouched")
  b.goto(url + "/changes/pending")
  diff = _changes_diff(b)
  c.that(f"address: {other}" in diff and f"address: {base}" in diff,
         "Changes shows the diff of system.yaml")
  c.that(f"lan0: address {base}" in _changes_words(b, "sys-interfaces"),
         "and says it in words")
  b.shot(shots / "network-review.png")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"network review: {problem}")
  state = _apply_network(b, c, url, 1)
  c.that(_net_pending(b), "the bar says a network change is unconfirmed")
  left = b.js("document.querySelector('#chg-live-strip [data-countdown]')"
              ".textContent")
  c.that(left in ("1:00", "0:59", "0:58", "0:57", "0:56"),
         f"the countdown is f-confd's ({left})")
  c.that(b.js("!document.querySelector('[data-post=\"/changes/extend\"]')")
         and "no verb that lengthens" in b.js(
             "document.querySelector('#chg-no-extend').textContent"),
         "there is no Extend, and the page says f-confd has none")
  b.shot(shots / "network-unconfirmed.png")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"network change, unconfirmed: {problem}")
  b.goto(url + "/network/interfaces")
  c.that(other in _iface_row(b, "lan0")["Addresses"],
         "the address is on the link: f-confd applied it")
  # Nothing else is applied while it waits.
  r = b.js("window.Console.postJson('/changes/apply', {minutes: 1})")
  c.that(r.get("ok") is False, "nothing else is applied while it waits")
  b.errors.clear()
  b.wait("document.querySelector('.c-pending').hidden",
         "the window to run out", seconds=100)
  c.that(_change_outcome(b, url, state["live"], 15) == "expired",
         "not confirmed, the change is recorded as expired")
  b.goto(url + "/network/interfaces")
  row = _iface_row(b, "lan0")
  c.that(base in row["Addresses"] and row["Configured"] == base,
         f"and f-confd put the address back on the link ({row})")
  c.that(not _net_pending(b), "the bar is gone")

  # ---- 2. applied and confirmed: it stays
  _set_address(b, c, url, "lan0", other)
  b.wait("!!document.querySelector('#review-network')", "the candidate")
  state = _apply_network(b, c, url, 1)
  _changes_end(b, c, url, "confirm", "the network change")
  c.that(_change_outcome(b, url, state["live"]) == "confirmed",
         "a confirmed change is recorded as confirmed")
  b.goto(url + "/network/interfaces")
  c.that(other in _iface_row(b, "lan0")["Addresses"] and
         not _net_pending(b), "and its address stays on the link")

  # ---- 3. applied and reverted now, from the bar
  _set_address(b, c, url, "lan0", third)
  b.wait("!!document.querySelector('#review-network')", "the candidate")
  state = _apply_network(b, c, url, 2)
  b.goto(url + "/network/interfaces")
  c.that(third in _iface_row(b, "lan0")["Addresses"],
         "the third address is on the link")
  b.js("Array.from(document.querySelectorAll('.c-pending-actions button'))"
       ".find(e => e.textContent.trim() === 'Revert now').click()")
  facts = _dialog(b, c, "revert the network change", shots /
                  "modal-network-revert")
  c.that("comes back at once" in facts["effect"],
         f"reverting says what it does ({facts['effect']!r})")
  _dialog_press(b)
  b.wait("location.pathname === '/changes/pending'", "the revert",
         seconds=45)
  c.that(_change_outcome(b, url, state["live"]) == "reverted",
         "a reverted change is recorded as reverted")
  b.goto(url + "/network/interfaces")
  c.that(other in _iface_row(b, "lan0")["Addresses"],
         "and the address before it is back on the link")

  # ---- back to the base address, confirmed
  _set_address(b, c, url, "lan0", base)
  b.wait("!!document.querySelector('#review-network')", "the candidate")
  _apply_network(b, c, url, 1)
  _changes_end(b, c, url, "confirm", "the network change")
  b.goto(url + "/network/interfaces")
  row = _iface_row(b, "lan0")
  c.that(base in row["Addresses"] and row["Configured"] == base and
         not b.js("!!document.querySelector('#review-network')"),
         f"the box is back at its base address, nothing pending ({row})")

  # ---- all of it is on the record
  # A change applied from Changes is in History with its outcome; the
  # change log keeps how each ended.
  b.goto(url + "/changes/log")
  log = b.js("document.querySelector('.c-table').textContent")
  c.that("network expired" in log and "change confirmed" in log and
         "change reverted" in log,
         "expired, confirmed and reverted are in the change log")
  _type(b, "#changes-filter", "change reverted")
  b.wait("/match/.test(document.querySelector('#changes-count')"
         ".textContent)", "the change log's filter")
  shown = b.js("Array.from(document.querySelectorAll('#changes-table "
               "tbody tr')).filter(r => !r.hidden).map(r => "
               "r.textContent)")
  total = b.js("document.querySelectorAll('#changes-table tbody tr').length")
  c.that(1 <= len(shown) < total and all(
      "change" in r and "reverted" in r for r in shown),
         f"the change log filters by every word typed ({len(shown)} of "
         f"{total})")

def _dhcp_page(b, url):
  b.goto(url + "/network/dhcp")
  b.wait("document.documentElement.dataset.dhcpReady === 'true'",
         "dhcp.js")

def _dhcp_client(box):
  """One run of the DHCP client on the LAN host of tests/cli/dhcpbox.py's
  box: True when it was given a lease."""
  r = subprocess.run(
      ["docker", "exec", box, "sh", "-c",
       "ip netns exec lanhost busybox udhcpc -i eth0 -f -q -n -t 4 -T 2 "
       "-x hostname:alpha -s /opt/dhcpbox/udhcpc_script"],
      capture_output=True, text=True, timeout=90, check=False)
  return r.returncode == 0

def _dhcp_fill(b, form, values):
  """Set fields of one of the DHCP sheets by name."""
  for name, value in values.items():
    b.js(f"document.querySelector({form!r}).elements[{name!r}].value = "
         f"{value!r}")

def _dhcp_save(b, button):
  """Press a sheet's Save and wait for the page it comes back to."""
  b.js("document.documentElement.dataset.dhcpReady = ''")
  b.js(f"document.querySelector({button!r}).click()")
  b.wait("document.documentElement.dataset.dhcpReady === 'true'",
         "the page after the save", seconds=20)

def _dhcp_row(b, selector):
  """The text of one row of the DHCP page, or None."""
  return b.js(f"(document.querySelector({selector!r}) || {{}}).textContent"
              " || null")

def _confirm_network(b, c, url):
  """Apply the network candidate with a window and keep it."""
  _apply_network(b, c, url, 1)
  _changes_end(b, c, url, "confirm", "the network change")

# How long after dnsmasq wrote its lease file an open Leases page was
# told, each time it was measured (seconds).
LEASE_DELAY = []

def _leases_page(b, url, query=""):
  b.goto(url + "/traffic/leases" + query)
  b.wait("document.documentElement.dataset.leasesReady === 'true'",
         "leases.js")

def _lease_macs(b):
  """The MACs the Leases page lists, in order."""
  return b.js("Array.from(document.querySelectorAll('#leases-rows "
              "tr[data-lease]')).map(r => r.dataset.lease)")

def _lease_filter_checks(b, c, url, mac):
  """One held lease on the page: the search, as it is typed and from
  the address bar, and each filter narrow the list to what they say."""
  _leases_page(b, url)
  b.js("var f = document.querySelector('[data-filter]'); f.focus();"
       "f.value = 'alph'; f.dispatchEvent(new Event('input', "
       "{bubbles: true}))")
  b.wait("location.search.includes('q=alph')", "the search in the query")
  b.wait("document.querySelectorAll('#leases-rows tr[data-lease]')"
         ".length === 1", "the search to narrow the list")
  b.js("var f = document.querySelector('[data-filter]');"
       "f.value = 'nothing-like-it'; f.dispatchEvent(new Event('input', "
       "{bubbles: true}))")
  b.wait("!!document.querySelector('#leases-none')", "no match")
  c.that("No device matches" in b.js(
      "document.querySelector('#leases-none').textContent"),
         "a search that matches nothing says so")
  for query, want, what in (
      (f"?q={mac[:8]}", [mac], "a MAC's first half"),
      ("?q=10.9.0", [mac], "part of an address"),
      ("?q=LAN", [mac], "a zone, in capitals"),
      ("?zone=lan", [mac], "the zone"),
      ("?zone=wan", [], "another zone"),
      ("?state=active", [mac], "held"),
      ("?state=expired", [], "gone"),
      ("?state=static", [], "static, before it is"),
      ("?new=1h", [mac], "new in the last hour")):
    _leases_page(b, url, query)
    got = _lease_macs(b)
    c.that(got == want, f"Leases{query}: {what} ({got})")
  _leases_page(b, url, "?state=offline")
  offline = _lease_macs(b)
  _leases_page(b, url)
  says_no = b.js("Array.from(document.querySelectorAll('#leases-rows "
                 "tr[data-state=offline]')).map(r => r.dataset.lease)")
  c.that(offline == says_no,
         f"Leases?state=offline: the leases whose device does not answer "
         f"({offline})")
  # / is the search.
  b.js("document.activeElement.blur()")
  b.key("/")
  c.that(b.js("document.activeElement === "
              "document.querySelector('[data-filter]')"),
         "/ puts the cursor in the search")
  b.key("Escape")

def _leases_has_rows(b, url):
  """Whether Leases lists a lease; the DHCP page is open again after."""
  _leases_page(b, url)
  has = b.js("!!document.querySelector('#leases-rows tr[data-lease]')")
  _dhcp_page(b, url)
  return has

def _leases_shots(b, c, url, shots, name):
  """Leases and the slimmer DHCP page at 1440 and 390, in both themes,
  measured."""
  try:
    for theme in ("dark", "light"):
      _set_pref(b, url, "theme", theme)
      for w, h in (DESKTOP, PHONE):
        b.size(w, h)
        for page, path, ready in (
            ("leases", "/traffic/leases", "leasesReady"),
            ("dhcp", "/network/dhcp", "dhcpReady")):
          b.goto(url + path)
          b.wait(f"document.documentElement.dataset.{ready} === 'true'",
                 path)
          b.pump(0.5)
          where = f"{page}, {theme}, {w}px"
          for problem in b.js(LAYOUT_AUDIT):
            c.that(False, f"{where}: {problem}")
          _legible(b, c, where, ".c-toolbar, .c-content", 10)
          b.shot(shots / f"{page}-{theme}-{w}.png")
          if page == "leases" and w == PHONE[0]:
            # A lease is a card on a phone, not a table to scroll.
            wide = b.js("(function () { var t = document.querySelector("
                        "'#leases-table'); return t ? t.scrollWidth - "
                        "t.parentElement.clientWidth : 0; })()")
            cards = b.js("getComputedStyle(document.querySelector("
                         "'#leases-table tbody tr')).display")
            c.that(wide <= 1 and cards == "block",
                   f"{where}: each lease is a card, and nothing scrolls "
                   f"sideways ({wide}px, {cards})")
  finally:
    b.size(*DESKTOP)
    _set_pref(b, url, "theme", "dark")

def _lease_release_checks(b, c, url, box):
  """A device that lets its address go: its row says so on the open
  page, and the events say it was let go."""
  _leases_page(b, url)
  b.wait("document.documentElement.dataset.leasesStream === 'open'",
         "the lease stream", seconds=10)
  # busybox's udhcpc lets its lease go on SIGUSR2 (-R does not when -q
  # makes it quit).
  subprocess.run(
      ["docker", "exec", box, "sh", "-c",
       "ip netns exec lanhost busybox udhcpc -i eth0 -f -n -t 4 -T 2 "
       "-x hostname:alpha -s /opt/dhcpbox/udhcpc_script & p=$!; "
       "sleep 4; kill -USR2 $p; sleep 1; kill $p"],
      capture_output=True, text=True, timeout=90, check=False)
  b.wait("document.querySelector('#leases-rows tr[data-lease]') && "
         "document.querySelector('#leases-rows tr[data-lease]')"
         ".dataset.state === 'expired'", "the release on the open page",
         seconds=6)
  c.that(True, "a lease let go is gone from the open page's held leases")
  b.wait("document.querySelector('#lease-events').textContent"
         ".includes('go')", "the release among the events", seconds=6)
  c.that("let 10.9.0.50 go" in b.js(
      "document.querySelector('#lease-events').textContent"),
         "and the events say it was let go")
  # The events read like a log: oldest first, the newest at the bottom,
  # where the panel stays while the page is open.
  b.pump(0.3)
  ats = b.js("[...document.querySelectorAll('#lease-events tr[data-key]')]"
             ".map(r => Number(r.dataset.key.split(' ')[0]))")
  last = b.js("(r => r ? r.textContent : '')(document.querySelector("
              "'#lease-events tr[data-key]:last-child'))")
  c.that(len(ats) >= 2 and ats == sorted(ats) and "let 10.9.0.50 go" in last,
         f"the events oldest first, the release the last ({len(ats)})")
  c.that(b.js("(s => s.scrollHeight - s.scrollTop - s.clientHeight <= 8)"
              "(document.querySelector('#lease-events'))") and
         b.js("document.querySelector('#lease-events-jump').hidden"),
         "and the events panel is at its newest")
  _leases_page(b, url, "?state=expired")
  c.that(len(_lease_macs(b)) == 1, "Leases?state=expired: the one let go")

def _dhcp_prefix_checks(b, c, url, shots):
  """A range written as a network, in the server's sheet of the lan
  (10.9.0.1/24): what is not a pool refused at the field in the words
  the server says, and a prefix kept as written, its row saying the
  addresses it hands out. Left in no candidate."""
  _dhcp_page(b, url)
  for typed, says in (
      ("10.9.0.0/31", "10.9.0.0/31 is too small to hand addresses out "
                      "of: a prefix needs to be /30 or wider"),
      ("10.9.0.5/24", "10.9.0.5/24 has host bits set: the network is "
                      "10.9.0.0/24")):
    b.js("document.querySelector('tr[data-server=\"lan\"] "
         "[data-dhcp-server]').click()")
    b.wait("document.querySelector('#dhcp-server-sheet').open",
           "the server sheet")
    _dhcp_fill(b, "#dhcp-server-form", {"ranges": typed})
    b.js("document.querySelector('#dhcp-server-save').click()")
    b.wait(REFUSAL % "#dhcp-server-sheet", "the refusal")
    said = b.js(REFUSAL % "#dhcp-server-sheet")
    status, server = _post(b, "/network/edit",
                           {"op": "dhcp", "zone": "lan", "ranges": typed})
    c.that(said == says and status != 200 and says in server,
           f"{typed} is refused at its field in the words the server "
           f"says for it ({said!r}; the server: {status} {server!r})")
    b.js("document.querySelector('#dhcp-server-sheet [data-sheet-close]')"
         ".click()")
    b.pump(0.3)
    b.errors.clear()
  b.js("document.querySelector('tr[data-server=\"lan\"] "
       "[data-dhcp-server]').click()")
  b.wait("document.querySelector('#dhcp-server-sheet').open",
         "the server sheet")
  hint = b.js("document.querySelector('#dhcp-server-form [name=ranges]')"
              ".closest('.c-fld').textContent")
  c.that("first-last or a prefix" in hint,
         f"the field says it takes a prefix ({hint.strip()!r})")
  _dhcp_fill(b, "#dhcp-server-form", {"ranges": "10.9.0.0/24"})
  _dhcp_save(b, "#dhcp-server-save")
  row = _dhcp_row(b, 'tr[data-server="lan"]')
  c.that(row is not None and "candidate" in row and "10.9.0.0/24" in row
         and "addresses 10.9.0.2-10.9.0.254, gateway 10.9.0.1" in row,
         f"a prefix is taken: the row says it as written and the "
         f"addresses it hands out, not the box's own ({row})")
  b.shot(shots / "dhcp-prefix-1440.png")
  b.goto(url + "/changes/pending")
  diff = _changes_diff(b)
  words = _changes_words(b, "sys-dhcp")
  c.that("range: 10.9.0.0/24" in diff and "10.9.0.0/24" in words,
         f"system.yaml is given the prefix, and DHCP says it in words "
         f"({words})")
  b.js("window.Console.postJson('/network/discard', {})")
  b.pump(0.5)

def dhcp_checks(b, c, url, shots, box):
  """Network, DHCP against a box that really serves (dhcpbox.py
  console): a server added in the sheet and applied, a client that
  takes a lease, the lease made static, and what this box was itself
  leased on its uplink."""
  _dhcp_page(b, url)
  if _net_pending(b) or b.js("!!document.querySelector('#confd-down')"):
    c.that(False, "the DHCP page can be tested: f-confd answers and no "
                  "network change is pending (dhcpbox.py console)")
    return
  if b.js("!!document.querySelector('#review-network')"):
    b.js("window.Console.postJson('/network/discard', {})")
    b.pump(0.5)
    _dhcp_page(b, url)
  c.that(b.js("!document.querySelector('tr[data-server]')") and
         "No server" in b.js(
             "document.querySelector('#dhcp-servers').textContent"),
         "a box with no server says so and offers to add one")
  _leases_page(b, url)
  c.that("No DHCP server is live" in b.js(
      "document.querySelector('#leases-rows').textContent"),
         "and Leases says why it is empty, not just that it is")
  c.that(b.js("!!document.querySelector('.c-rail [aria-current=page]') && "
              "document.querySelector('.c-rail [aria-current=page]')"
              ".textContent.includes('Leases')"),
         "Leases is an entry of Traffic in the navigation")
  _dhcp_page(b, url)
  uplink = _dhcp_row(b, 'tr[data-uplink="wan0"]')
  c.that(uplink is not None and "192.0.2.110/24" in uplink and
         "192.0.2.1" in uplink and "192.0.2.53" in uplink and
         "in " in uplink,
         f"the uplink's own lease is shown: address, gateway, DNS and "
         f"when it runs out ({uplink})")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"DHCP, empty: {problem}")

  # ---- a server, in the sheet: refused where it is wrong
  b.js("document.querySelector('#dhcp-server-new').click()")
  b.wait("document.querySelector('#dhcp-server-sheet').open",
         "the server sheet")
  zones = b.js("Array.from(document.querySelectorAll('[data-zone-pick] "
               "option')).map(o => o.value)")
  c.that("lan" in zones and "wan" not in zones,
         f"the sheet offers the zones a server can be in: not one whose "
         f"port is itself a DHCP client ({zones})")
  b.js("var p = document.querySelector('[data-zone-pick]'); p.value = "
       "'lan'; p.dispatchEvent(new Event('change', {bubbles: true}))")
  _dhcp_fill(b, "#dhcp-server-form", {"ranges": "10.9.0.100"})
  b.js("document.querySelector('#dhcp-server-save').click()")
  b.wait(REFUSAL % "#dhcp-server-sheet", "the refusal")
  said = b.js(REFUSAL % "#dhcp-server-sheet")
  c.that("10.9.0.100 is not a range of two IPv4 addresses or a prefix"
         in said and
         b.js("document.querySelector('#dhcp-server-form [name=ranges]')"
              ".getAttribute('aria-invalid')") == "true",
         f"a range that is not one is refused at its field, in the "
         f"server's words ({said!r})")
  b.pump(0.3)
  b.errors.clear()
  _dhcp_fill(b, "#dhcp-server-form", {
      "ranges": "10.9.0.100-10.9.0.120, 10.9.0.140-10.9.0.150",
      "lease": "30m", "domain": "lab.example",
      "search": "lab.example example.com", "ntp": "10.9.0.7"})
  b.js("var r = document.querySelector('#dhcp-options [data-option]');"
       "r.querySelector('[data-option-code]').value = '66';"
       "r.querySelector('[data-option-value]').value = '10.9.0.5'")
  b.shot(shots / "dhcp-server-sheet-1440.png")
  _dhcp_save(b, "#dhcp-server-save")
  row = _dhcp_row(b, 'tr[data-server="lan"]')
  c.that(row is not None and "candidate" in row and
         "10.9.0.100-10.9.0.120, 10.9.0.140-10.9.0.150" in row and
         "30m" in row and "no DNS server" in row and "NTP 10.9.0.7" in row
         and "1 option" in row,
         f"the server is in the candidate, and its row says what a client "
         f"would be handed ({row})")
  c.has(b, "#review-network", "and the page offers the review")
  b.goto(url + "/changes/pending")
  diff = _changes_diff(b)
  words = _changes_words(b, "sys-dhcp")
  c.that("range: 10.9.0.100-10.9.0.120, 10.9.0.140-10.9.0.150" in diff and
         '66: "10.9.0.5"' in diff,
         "Changes shows the lines of system.yaml it writes")
  c.that("10.9.0.100-10.9.0.120, 10.9.0.140-10.9.0.150" in words and
         "lease 30m" in words and "domain lab.example" in words and
         "1 option" in words,
         f"and DHCP says them in words ({words})")
  _confirm_network(b, c, url)

  # ---- a real client, and its lease on Traffic, Leases, pushed: the
  # page is open before the client asks and is never reloaded.
  _leases_page(b, url)
  b.wait("document.documentElement.dataset.leasesStream === 'open'",
         "the lease stream", seconds=10)
  b.js("window.__notReloaded = true")
  c.that(_dhcp_client(box), "a client on the LAN is given a lease by the "
                            "server the page configured")
  b.wait("!!document.querySelector('#leases-rows tr[data-lease]')",
         "the lease, without a reload", seconds=6)
  told = b.js("Number(document.documentElement.dataset.leasesTold || 0)")
  _, wrote = _box(box, "stat", "-c", "%.3Y", "/var/lib/f/dnsmasq.leases")
  delay = told / 1000 - float(wrote.strip() or 0)
  LEASE_DELAY.append(delay)
  c.that(b.js("window.__notReloaded === true") and 0 <= delay < 2,
         f"the lease is on the open page without a reload, the page told "
         f"{delay * 1000:.0f} ms after dnsmasq wrote its file")
  lease = _dhcp_row(b, "#leases-rows tr[data-lease]")
  c.that(lease is not None and "10.9.0.1" in lease and "alpha" in lease
         and "lan" in lease,
         f"the lease is listed: address, MAC, name, zone, time ({lease})")
  c.that(b.js("document.querySelector('#leases-rows tr[data-lease]')"
              ".dataset.state") in ("active", "offline"),
         "and it is held")
  mac = b.js("document.querySelector('#leases-rows tr[data-lease]')"
             ".dataset.lease")
  # Expires in counts down between two fetches.
  first = b.js("document.querySelector('#leases-rows [data-expires]')"
               ".textContent")
  b.pump(2.2)
  then = b.js("document.querySelector('#leases-rows [data-expires]')"
              ".textContent")
  c.that(first != then and re.match(r"^\d+m \d\ds$", then),
         f"expires in counts down ({first!r}, then {then!r})")
  _lease_filter_checks(b, c, url, mac)
  # Enter on a row shows the device and its history in the dock.
  _leases_page(b, url)
  b.js("document.querySelector('#leases-rows').focus()")
  b.key("j")
  b.key("Enter")
  b.wait("!document.querySelector('[data-inspector]').hidden && "
         "!!document.querySelector('#lease-device')", "the device")
  c.that("took 10.9.0.1" in b.js(
      "document.querySelector('#lease-device').textContent"),
         "j and Enter show the device and its events")
  c.that("took 10.9.0.1" in b.js(
      "document.querySelector('#lease-events').textContent"),
         "and the box's events list the new lease")
  _, kept = _box(box, "cat", "/var/lib/f/ui-dhcp/leases/events.jsonl")
  c.that(f'"mac":"{mac}"' in kept,
         "the event is kept in the console's state directory")
  # Make static: the DHCP page's reservation sheet, with its values.
  b.js("document.querySelector('#leases-rows [data-lease-act=reserve]')"
       ".click()")
  b.wait("location.pathname === '/network/dhcp' && "
         "document.documentElement.dataset.dhcpReady === 'true' && "
         "document.querySelector('#dhcp-reservation-sheet').open",
         "the reservation sheet, from a lease")
  got = b.js("(function () { var f = document.querySelector("
             "'#dhcp-reservation-form'); return [f.elements.mac.value, "
             "f.elements.address.value, f.elements.hostname.value]; })()")
  c.that(got[0] == mac and got[1].startswith("10.9.0.1") and
         got[2] == "alpha",
         f"make static opens the sheet with the lease's own values ({got})")
  row = _dhcp_row(b, 'tr[data-server="lan"]')
  c.that("candidate" not in row, "the applied server is no candidate")
  _dhcp_fill(b, "#dhcp-reservation-form", {"address": "10.99.0.50"})
  b.js("document.querySelector('#dhcp-reservation-save').click()")
  b.wait(REFUSAL % "#dhcp-reservation-sheet", "the refusal")
  c.that("on no segment a DHCP server here serves" in b.js(
      REFUSAL % "#dhcp-reservation-sheet"),
         "an address no server here serves is refused in the sheet")
  b.pump(0.3)
  b.errors.clear()
  _dhcp_fill(b, "#dhcp-reservation-form", {"address": "10.9.0.50"})
  _dhcp_save(b, "#dhcp-reservation-save")
  res = _dhcp_row(b, f'tr[data-reservation="{mac}"]')
  c.that(res is not None and "10.9.0.50" in res and "alpha" in res and
         "until it renews" in res,
         f"the reservation is in the candidate, and its row says the "
         f"device still holds another address ({res})")
  _confirm_network(b, c, url)
  _leases_page(b, url)
  b.wait("document.documentElement.dataset.leasesStream === 'open'",
         "the lease stream", seconds=10)
  c.that(_dhcp_client(box), "the client asks again")
  b.wait("(document.querySelector('#leases-rows tr[data-lease]') || {})"
         ".textContent.includes('10.9.0.50')",
         "the reserved address on the open page", seconds=6)
  lease = _dhcp_row(b, "#leases-rows tr[data-lease]")
  c.that("10.9.0.50" in lease and "static" in lease,
         f"applied, the device holds the reserved address and its lease "
         f"is marked static ({lease})")
  c.that(b.js("!document.querySelector('#leases-rows "
              "[data-lease-act=reserve]')"),
         "a lease that is static already offers no make static")
  # The terminal's button is there where the box has a terminal.
  acts = b.js("Array.from(document.querySelectorAll('#leases-rows "
              "[data-lease-act]')).map(e => e.dataset.leaseAct)")
  c.that([a for a in acts if a != "terminal"]
         == ["copy", "ping", "connections", "drops"],
         f"and copy, ping, its connections and its drops ({acts})")
  ping = b.js("document.querySelector('#leases-rows [data-lease-act=ping]')"
              ".getAttribute('href')")
  b.goto(url + ping)
  c.that(b.js("document.querySelector('[data-tool-form=\"ping\"]')"
              ".elements.target.value") == "10.9.0.50",
         "ping opens Diagnostics with the address in it")
  _leases_shots(b, c, url, shots, "leases")
  _dhcp_page(b, url)
  b.shot(shots / "dhcp-1440.png")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"DHCP at 1440: {problem}")
  b.js("document.documentElement.dataset.theme = 'light'")
  b.pump(0.3)
  b.shot(shots / "dhcp-1440-light.png")
  b.js("document.documentElement.dataset.theme = 'dark'")

  # ---- a reservation changed and removed, in the candidate only
  b.js(f"document.querySelector('tr[data-reservation=\"{mac}\"] "
       "[data-dhcp-reservation]').click()")
  b.wait("document.querySelector('#dhcp-reservation-sheet').open",
         "the reservation sheet, from its row")
  _dhcp_fill(b, "#dhcp-reservation-form",
             {"hostname": "bench-1", "address": "10.9.0.51"})
  _dhcp_save(b, "#dhcp-reservation-save")
  res = _dhcp_row(b, f'tr[data-reservation="{mac}"]')
  c.that("10.9.0.51" in res and "bench-1" in res,
         f"a reservation is changed in its sheet ({res})")
  b.js(f"document.querySelector('tr[data-reservation=\"{mac}\"] "
       "[data-post]').click()")
  facts = _dialog(b, c, "remove a reservation")
  c.that("no longer kept" in facts["effect"],
         "removing one says what it means for the device")
  b.js("document.documentElement.dataset.dhcpReady = ''")
  _dialog_press(b)
  b.wait("document.documentElement.dataset.dhcpReady === 'true'",
         "the page after the removal", seconds=20)
  c.that(_dhcp_row(b, f'tr[data-reservation="{mac}"]') is None,
         "and it is gone from the candidate")

  # ---- an existing server: its sheet holds what the file says
  b.js("document.querySelector('tr[data-server=\"lan\"] "
       "[data-dhcp-server]').click()")
  b.wait("document.querySelector('#dhcp-server-sheet').open",
         "the server sheet, from its row")
  held = b.js("(function () { var f = document.querySelector("
              "'#dhcp-server-form'); return {zone: f.elements.zone.value, "
              "ranges: f.elements.ranges.value, lease: "
              "f.elements.lease.value, gateway: f.elements.gateway.value, "
              "dns: f.elements.dns.value, codes: Array.from("
              "document.querySelectorAll('[data-option-code]')).map("
              "i => i.value), pick: document.querySelector("
              "'#dhcp-zone-pick').hidden}; })()")
  c.that(held["zone"] == "lan" and held["lease"] == "30m" and
         held["gateway"] == "" and held["dns"] == "" and
         held["codes"] == ["66", ""] and held["pick"],
         f"its fields are the document's: a default stays an empty field, "
         f"and the options are rows ({held})")
  _dhcp_fill(b, "#dhcp-server-form",
             {"gateway": "10.77.0.1", "static_only": "true"})
  _dhcp_save(b, "#dhcp-server-save")
  row = _dhcp_row(b, 'tr[data-server="lan"]')
  c.that("reserved only" in row and "gateway 10.77.0.1" in row and
         "candidate" in row,
         f"a changed server is marked on its row ({row})")
  b.goto(url + "/changes/pending")
  said = b.js("document.querySelector('#chg').textContent")
  c.that("SC033" in said and strip_state(b, "system") == "bad" and b.js(
      "document.querySelector('#chg-apply').disabled"),
         "a gateway off the segment is refused by the validator in "
         "Changes, and cannot be applied")
  b.js("window.Console.postJson('/network/discard', {})")
  b.pump(0.5)
  _dhcp_prefix_checks(b, c, url, shots)

  # ---- removing a server asks first
  _dhcp_page(b, url)
  b.js("document.querySelector('tr[data-server=\"lan\"] "
       "[data-dhcp-server]').click()")
  b.wait("document.querySelector('#dhcp-server-sheet').open",
         "the server sheet")
  b.js("document.querySelector('#dhcp-server-off').click()")
  facts = _dialog(b, c, "remove a DHCP server")
  c.that("on lan" in facts["title"] and "reservations go with it" in
         facts["effect"],
         f"removing a server names the zone and what goes with it "
         f"({facts['title']})")
  b.js("document.documentElement.dataset.dhcpReady = ''")
  _dialog_press(b)
  b.wait("document.documentElement.dataset.dhcpReady === 'true'",
         "the page after the removal", seconds=20)
  c.that(b.js("!document.querySelector('tr[data-server=\"lan\"]')") and
         "removes the DHCP server on lan" in b.js(
             "(document.querySelector('#dhcp-removed') || {}).textContent"
             " || ''") and
         _leases_has_rows(b, url),
         "the server is gone from the candidate, the page says it still "
         "answers, and the leases it gave are still listed")
  b.js("window.Console.postJson('/network/discard', {})")
  b.pump(0.5)

  # ---- a device lets its address go
  _lease_release_checks(b, c, url, box)
  _dhcp_page(b, url)

  # ---- a phone
  b.size(*PHONE)
  _dhcp_page(b, url)
  b.pump(0.5)
  b.shot(shots / "dhcp-390.png")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"DHCP at 390: {problem}")
  b.js("document.querySelector('tr[data-server=\"lan\"] "
       "[data-dhcp-server]').click()")
  b.wait("document.querySelector('#dhcp-server-sheet').open",
         "the server sheet on a phone")
  b.pump(0.4)
  wide = b.js("(function () { var r = document.querySelector("
              "'#dhcp-server-sheet').getBoundingClientRect(); return "
              "[r.left, r.right, innerWidth]; })()")
  c.that(wide[0] >= 0 and wide[1] <= wide[2] + 1,
         f"on a phone the sheet is the screen, not wider ({wide})")
  b.shot(shots / "dhcp-server-sheet-390.png")
  b.js("document.querySelector('#dhcp-server-sheet [data-sheet-close]')"
       ".click()")
  b.size(*DESKTOP)
  c.no_errors(b, "dhcp")

def dhcp_viewer_checks(c, args, url, password):
  """A viewer reads the DHCP page and changes nothing on it."""
  v = Browser(args.chromium)
  try:
    v.size(*DESKTOP)
    _login_as(v, url, args.viewer_user, password)
    _leases_page(v, url)
    c.that(v.js("!!document.querySelector('#leases-rows tr[data-lease]')")
           and v.js("!document.querySelector('[data-lease-act]')"),
           "a viewer sees every lease and is offered no action on it")
    _dhcp_page(v, url)
    c.that(v.js("!!document.querySelector('tr[data-server]')"),
           "a viewer sees the servers")
    c.that(v.js("!document.querySelector('[data-dhcp-server]') && "
                "!document.querySelector('[data-dhcp-reservation]') && "
                "!document.querySelector('[data-dhcp-reserve]') && "
                "!document.querySelector('#dhcp-page [data-post]') && "
                "!document.querySelector('#dhcp-server-sheet')"),
           "and is offered no change: no button, no sheet")
    c.has(v, "[data-readonly]", "and is told why")
    for body in ({"op": "dhcp", "zone": "lan",
                  "ranges": "10.9.0.100-10.9.0.200"},
                 {"op": "dhcp_off", "zone": "lan"},
                 {"op": "reservation", "mac": "52:54:00:f1:00:aa",
                  "address": "10.9.0.60"},
                 {"op": "reservation_off", "mac": "52:54:00:f1:00:aa"}):
      r = v.js(f"window.Console.postJson('/network/edit', "
               f"{json.dumps(body)})")
      c.that(r.get("ok") is False and "may" in r.get("error", ""),
             f"the server refuses a viewer's {body['op']}")
    # The refusals are what was asked for, not faults of the page.
    v.pump(0.3)
    v.errors.clear()
    v.shot(args.shots / "dhcp-viewer-1440.png")
    c.no_errors(v, "dhcp, a viewer")
  finally:
    v.close()

# What on a page cannot be read: every element that holds text of its
# own, its colour against the ground it is drawn on, by WCAG's formula
# (4.5, or 3 for large text). A ground is what the element and those
# around it paint, one over the other; an opacity dims the text. A
# column's heading is held to 4.5 like any other small text: the shared
# stylesheet draws it in --c-head, which was chosen to meet that.
LEGIBLE_JS = r"""
(() => {
  const parse = (s) => {
    const n = (s.match(/-?[\d.]+(e-?\d+)?/g) || []).map(Number);
    const k = s.startsWith('color(') ? 255 : 1;
    return [n[0] * k, n[1] * k, n[2] * k, n.length > 3 ? n[3] : 1];
  };
  const known = (s) => s.startsWith('rgb') || s.startsWith('color(srgb');
  const over = (top, under) => [0, 1, 2].map(
      i => top[i] * top[3] + under[i] * (1 - top[3])).concat([1]);
  const ground = (el) => {
    const layers = [];
    for (let e = el; e; e = e.parentElement) {
      const c = parse(getComputedStyle(e).backgroundColor);
      if (c[3] > 0) layers.push(c);
      if (c[3] >= 1) break;
    }
    let bg = [255, 255, 255, 1];
    for (const c of layers.reverse()) bg = over(c, bg);
    return bg;
  };
  const lum = (c) => {
    const [r, g, b] = c.slice(0, 3).map(v => v / 255)
        .map(v => v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const fields = ['INPUT', 'SELECT', 'TEXTAREA'];
  const words = (el) => fields.includes(el.tagName)
      ? (el.type === 'checkbox' ? '' : el.value.trim())
      : Array.from(el.childNodes).filter(n => n.nodeType === 3)
            .map(n => n.textContent.trim()).join(' ').trim();
  const out = {read: 0, bad: []};
  const told = new Set();
  for (const root of document.querySelectorAll(ROOTS)) {
    for (const el of [root, ...root.querySelectorAll('*')]) {
      const text = words(el);
      if (!text || el.tagName === 'OPTION' || el.closest(':disabled')) {
        continue;
      }
      if (!el.checkVisibility({visibilityProperty: true})) continue;
      const r = el.getBoundingClientRect();
      if (r.width <= 1 || r.height <= 1) continue;
      const cs = getComputedStyle(el);
      if (!known(cs.color)) {
        out.bad.push(text.slice(0, 30) + ': a colour not measured, ' +
                     cs.color);
        continue;
      }
      const fg = parse(cs.color);
      for (let e = el; e; e = e.parentElement) {
        fg[3] *= Number(getComputedStyle(e).opacity);
      }
      const bg = ground(el);
      const [x, y] = [lum(over(fg, bg)), lum(bg)].sort((p, q) => q - p);
      const ratio = (x + 0.05) / (y + 0.05);
      const px = parseFloat(cs.fontSize);
      const large = px >= 24 || (px >= 18.66 && Number(cs.fontWeight) >= 700);
      out.read += 1;
      if (ratio >= (large ? 3 : 4.5)) continue;
      const key = cs.color + bg.map(Math.round).join();
      if (told.has(key)) continue;
      told.add(key);
      out.bad.push(JSON.stringify(text.slice(0, 30)) + ' in ' +
                   el.tagName.toLowerCase() + '.' +
                   el.className.toString().split(' ')[0] + ' is ' +
                   cs.color + ' on rgb(' +
                   bg.slice(0, 3).map(Math.round).join(', ') +
                   '), a contrast of ' + ratio.toFixed(2));
    }
  }
  return out;
})()
"""

def _legible(b, c, where, roots, least):
  """Every text under `roots` can be read where it stands."""
  got = b.js(LEGIBLE_JS.replace("ROOTS", json.dumps(roots)))
  c.that(got["read"] >= least and not got["bad"],
         f"{where}: all {got['read']} texts can be read against their "
         f"ground ({'; '.join(got['bad'][:6])})")

def dhcp_look_checks(b, c, url, shots):
  """The DHCP page in the looks Settings offers: light and compact.

  Runs after dhcp_checks, on a page with a server, a reservation and a
  lease, as the account that made them; it leaves that account's
  preferences at their defaults.
  """
  page = ".c-toolbar, #dhcp-page"
  try:
    for theme, density, (w, h) in (
        ("dark", "comfortable", DESKTOP), ("light", "comfortable", DESKTOP),
        ("light", "compact", DESKTOP), ("dark", "compact", DESKTOP),
        ("light", "compact", PHONE)):
      look = f"DHCP, {theme} and {density} at {w}px"
      _set_pref(b, url, "theme", theme)
      _set_pref(b, url, "density", density)
      b.size(w, h)
      _dhcp_page(b, url)
      root = b.js("[document.documentElement.dataset.theme, "
                  "document.documentElement.dataset.density, "
                  "getComputedStyle(document.documentElement)"
                  ".getPropertyValue('--c-row-h').trim()]")
      c.that(root == [theme, density,
                      "32px" if density == "compact" else "40px"],
             f"{look}: the page is drawn that way ({root})")
      c.that(b.js("!!document.querySelector('tr[data-server]') && "
                  "!!document.querySelector('tr[data-reservation]')"),
             f"{look}: a server and a reservation are on it")
      _legible(b, c, look, page, 30)
      for problem in b.js(LAYOUT_AUDIT):
        c.that(False, f"{look}: {problem}")
      # A shorter row still holds what is written in it.
      cut = b.js("Array.from(document.querySelectorAll('#dhcp-page td'))"
                 ".filter(td => td.scrollHeight > td.clientHeight + 1 || "
                 "Array.from(td.children).some(e => "
                 "e.getBoundingClientRect().bottom > "
                 "td.getBoundingClientRect().bottom + 1))"
                 ".map(td => td.textContent.trim().slice(0, 30))")
      c.that(not cut, f"{look}: no cell cuts off what is in it ({cut})")
      b.pump(0.3)
      b.shot(shots / f"dhcp-{theme}-{density}-{w}.png")
      # The sheet a server is changed in, in the same look.
      b.js("document.querySelector('tr[data-server=\"lan\"] "
           "[data-dhcp-server]').click()")
      b.wait("document.querySelector('#dhcp-server-sheet').open",
             f"the server sheet ({look})")
      b.pump(0.4)
      _legible(b, c, f"{look}, the server sheet", "#dhcp-server-sheet", 10)
      lost = b.js(
          "Array.from(document.querySelectorAll('#dhcp-server-sheet input, "
          "#dhcp-server-sheet select, #dhcp-server-sheet "
          "button:not(.c-info)')).filter(e => e.checkVisibility())"
          ".filter(e => { const r = "
          "e.getBoundingClientRect(); return r.left < -1 || "
          "r.right > innerWidth + 1 || r.height < 20; })"
          ".map(e => e.name || e.id || e.textContent.trim())")
      c.that(not lost,
             f"{look}: every field and button of the sheet is inside the "
             f"window and tall enough to hit ({lost})")
      b.shot(shots / f"dhcp-server-sheet-{theme}-{density}-{w}.png")
      b.js("document.querySelector('#dhcp-server-sheet [data-sheet-close]')"
           ".click()")
      c.no_errors(b, look)
  finally:
    b.size(*DESKTOP)
    _set_pref(b, url, "theme", "dark")
    _set_pref(b, url, "density", "comfortable")

def _dhcp_lease_time(b, url, lease):
  """Put another lease time for the server on lan into the candidate,
  in its sheet; the text of its row afterwards."""
  _dhcp_page(b, url)
  b.js("document.querySelector('tr[data-server=\"lan\"] "
       "[data-dhcp-server]').click()")
  b.wait("document.querySelector('#dhcp-server-sheet').open",
         "the server sheet")
  _dhcp_fill(b, "#dhcp-server-form", {"lease": lease})
  _dhcp_save(b, "#dhcp-server-save")
  return _dhcp_row(b, 'tr[data-server="lan"]')

def _dhcp_served(box):
  """The lease times dnsmasq was last told to hand out, in seconds."""
  _, conf = _box(box, "cat", "/etc/f/generated/dnsmasq.conf")
  return sorted({line.rsplit(",", 1)[-1] for line in conf.splitlines()
                 if line.startswith("dhcp-range=")})

# The refusal of an apply in Changes: the apply's own error box, beside
# the button that was pressed.
NET_ERROR = "document.querySelector('#chg-apply-fields [data-error]')"
NET_PAGE_ERROR = "document.querySelector('#chg > [data-error]')"

def _net_refusal(b, c, rule, fill=None):
  """Press Apply in Changes' apply (opened, `fill` run on it) and wait
  to be refused by `rule`; what the page said."""
  if not b.js("!!document.querySelector('#chg-apply-sheet[open], "
              "#chg-foot[data-open=\"true\"]')"):
    _changes_open_apply(b, b.js("location.origin"))
  if fill:
    b.js(fill)
  b.js("document.querySelector('#chg-apply').click()")
  b.wait(f"!{NET_ERROR}.hidden && {NET_ERROR}.textContent.includes("
         f"{rule!r})", f"the apply to be refused by {rule}")
  _forget(b, "/changes/apply")
  box = b.js(f"(function () {{ var r = {NET_ERROR}.getBoundingClientRect();"
             " return [r.top, r.bottom, innerHeight]; })()")
  c.that(box[0] >= 0 and box[1] <= box[2] and box[1] > box[0],
         f"the refusal by {rule} is in view, not above or below the "
         f"window ({box})")
  c.that(b.js(f"{NET_PAGE_ERROR}.hidden"),
         f"the refusal by {rule} is beside Apply and nowhere else: the "
         "box at the top of the page stays empty")
  near = b.js(
      f"(function () {{ var e = {NET_ERROR}.getBoundingClientRect();"
      " var a = document.querySelector('#chg-apply')"
      ".getBoundingClientRect(); return a.top - e.bottom; })()")
  c.that(0 <= near <= 40,
         f"the refusal by {rule} stands directly above the Apply button "
         f"({near} px)")
  return b.js(f"{NET_ERROR}.textContent")

def dhcp_rules_checks(b, c, url, shots, box):
  """A change made on the DHCP page is a network change: the box's
  change rules hold it exactly as they hold an address.

  Runs after dhcp_checks, against the server on lan that it left live
  with leases of 30 minutes. Each rule is set with `einheit-f` in the
  box, as an admin would, and the box is left with no rule set.
  """
  def rule(key, value):
    _box(box, "einheit-f", "set", "change-rule", key, value, check=True)

  def cli(*argv):
    rc, out = _box(box, "einheit-f", *argv)
    return rc, " ".join(out.replace("│", " ").split())

  b.size(*DESKTOP)
  _box(box, "rm", "-f", "/etc/f/change-rules.yaml")
  _dhcp_page(b, url)
  if _net_pending(b) or _dhcp_served(box) != ["1800"]:
    c.that(False, "DHCP under change rules can be tested: the server on "
                  f"lan is live with 30 minute leases ({_dhcp_served(box)})")
    return
  try:
    _post(b, "/changes/discard", {"group": ""})
    # ---- review and comment: refused until both are said
    rule("review", "on")
    rule("comment", "on")
    row = _dhcp_lease_time(b, url, "45m")
    c.that("45m" in row and "candidate" in row,
           f"with rules set, a DHCP edit still goes into the candidate "
           f"({row})")
    # Straight from the DHCP page, claiming a tick: nobody ticked the
    # groups of this candidate viewed.
    got = _post(b, "/changes/apply", {"minutes": "1", "ack": "yes",
                                      "comment": "claimed"})
    c.that('"ok":false' in got[1] and "review" in got[1],
           "review: on refuses a DHCP change applied from the DHCP page "
           f"by a request that claims the tick ({got[1][:90]!r})")
    _forget(b, "/changes/apply")
    b.goto(url + "/changes/pending")
    c.has(b, "[data-chg-viewed=\"sys-dhcp\"]",
          "Changes asks that each group is ticked viewed")
    _changes_open_apply(b, url)
    c.has(b, "#chg-rule-review", "the apply says what review asks")
    c.has(b, "#chg-apply-fields input[name=comment][required]",
          "and for what the change is for")
    # The words name what changed: the lease, from what it was.
    words = _changes_words(b, "sys-dhcp")
    c.that("lease 30m → 45m" in words,
           f"and it is the DHCP edit that is under review ({words[:80]!r})")
    said = _net_refusal(b, c, "review")
    c.that("review" in said and "set change-rule review" in said and
           "/etc/f/change-rules.yaml" in said,
           f"untouched, the apply of a DHCP change is refused by the "
           f"review rule, which is named with where it is set ({said!r})")
    _changes_view_all(b, c, url, "dhcp")
    said = _net_refusal(b, c, "comment: on")
    c.that("change rule `comment: on`" in said,
           f"ticked and with no comment, by the comment rule "
           f"({said[:70]!r})")
    b.shot(shots / "dhcp-refused-by-rule.png")
    c.that(_dhcp_served(box) == ["1800"] and
           not _changes_state(b).get("live"),
           "and dnsmasq still hands out what it did: nothing was applied")
    # An edit after the groups were ticked: the tick no longer counts.
    mac = "52:54:00:f1:00:aa"
    _post(b, "/network/edit", {"op": "reservation", "mac": mac,
                               "address": "10.9.0.60"})
    got = _post(b, "/changes/apply", {"minutes": "1", "ack": "yes",
                                      "comment": "e2e: read before"})
    c.that('"ok":false' in got[1] and "review" in got[1],
           "a reservation added after the diff was read makes it unread "
           f"again ({got[1][:90]!r})")
    _forget(b, "/changes/apply")
    _post(b, "/network/edit", {"op": "reservation_off", "mac": mac})
    # The CLI is held by the same two rules, in the same words.
    rc, flat = cli("set", "dhcp", "lan", "10.9.0.100-10.9.0.120", "50m")
    c.that("change rule `review: on`" in flat and
           "Nothing was applied" in flat,
           f"`set dhcp` at the CLI is refused by the same rule "
           f"({flat[:110]!r})")
    # ---- both said: applied, and the record keeps what it was for
    state = _changes_apply(b, c, url, 1, comment="e2e: leases of 45 minutes",
                           what="the DHCP change")
    c.that(_dhcp_served(box) == ["2700"],
           f"read and commented, the DHCP change is applied: dnsmasq "
           f"hands out 45 minute leases ({_dhcp_served(box)})")
    _changes_end(b, c, url, "confirm", "the DHCP change")
    b.goto(url + f"/changes/history/{state['live']}")
    c.text(b, "e2e: leases of 45 minutes",
           "and the history says what it was for")
    rule("review", "off")
    rc, flat = cli("set", "dhcp", "lan", "10.9.0.100-10.9.0.120", "50m")
    c.that("change rule `comment: on`" in flat,
           f"with only comment: on, `set dhcp` is refused by that "
           f"({flat[:110]!r})")
    rule("comment", "off")

    # ---- the window: its longest, and no apply without one
    rule("confirm-max", "20")
    rule("confirm-required", "on")
    row = _dhcp_lease_time(b, url, "50m")
    c.that("50m" in row and "candidate" in row,
           f"a second DHCP edit is in the candidate ({row})")
    _changes_open_apply(b, url)
    offered = b.js("Array.from(document.querySelectorAll("
                   "'#chg-apply-fields select option')).map(o => "
                   "Number(o.value))")
    c.that(offered and max(offered) == 20 and
           b.js("!document.querySelector('#chg-rule-review')"),
           f"the apply offers windows up to the rule's 20 minutes, and "
           f"asks no tick when review is off ({offered})")
    got = _post(b, "/changes/apply", {"minutes": "45"})
    c.that('"ok":false' in got[1] and "confirm-max: 20" in got[1],
           f"a DHCP change with a longer window is refused "
           f"({got[1][:90]!r})")
    _forget(b, "/changes/apply")
    rc, flat = cli("apply", "system")
    c.that("change rule `confirm-required: on`" in flat,
           f"at the CLI an apply with no window is refused ({flat[:90]!r})")
    c.that(_dhcp_served(box) == ["2700"], "and neither was applied")
    # The console's apply always opens a window: the rule lets it by,
    # and the window does what a window does.
    _apply_network(b, c, url, 1)
    c.that(_dhcp_served(box) == ["3000"],
           "with confirm-required: on the console's apply, which always "
           f"has a window, goes through ({_dhcp_served(box)})")
    got = _post(b, "/changes/revert", {})
    c.that('"ok":true' in got[1] and _dhcp_served(box) == ["2700"],
           f"and reverted, the leases are 45 minutes again "
           f"({got[1][:60]!r}, {_dhcp_served(box)})")
    _dhcp_page(b, url)
    row = _dhcp_row(b, 'tr[data-server="lan"]')
    c.that("45m" in row and "candidate" not in row,
           f"which is what the DHCP page shows ({row})")
    c.no_errors(b, "dhcp under change rules")
  finally:
    _box(box, "rm", "-f", "/etc/f/change-rules.yaml")
    _post(b, "/changes/discard", {"group": ""})

def _visible_rows(b, table="#if-table"):
  return b.js("Array.from(document.querySelectorAll('" + table +
              " tr[data-row]')).filter(r => !r.hidden)"
              ".map(r => r.dataset.row)")

def _picked(b):
  return b.js("window.Select.rows(document.querySelector('#if-table'))"
              ".selected()")

def _pick_in(b, scope, text):
  """Open the picker in `scope`, type, and take the first match."""
  b.js(f"document.querySelector('{scope} .c-picker-btn').click()")
  b.wait("!!document.querySelector('.c-picker-pop')", "the picker's list")
  b.js("var s = document.querySelector('.c-picker-search');"
       f"s.value = {text!r};"
       "s.dispatchEvent(new Event('input', {bubbles: true}))")
  shown = b.js("Array.from(document.querySelectorAll('.c-picker-opt'))"
               ".map(o => o.dataset.value)")
  b.key("Enter")
  b.wait("!document.querySelector('.c-picker-pop')", "the picker to close")
  return shown

def _bulk_move(b, c, url, ports, zone):
  """Select ports by a range and move them to a zone, through the
  policy's review, a confirmed apply and a confirm."""
  b.goto(url + "/network/interfaces")
  b.wait("document.documentElement.dataset.networkReady === 'true'",
         "network.js")
  _type(b, "#if-range", ports)
  b.key("Enter")
  b.wait("!document.querySelector('#if-bulk').hidden", "the selection bar")
  _pick_in(b, "#bulk-zone", zone)
  b.js("document.querySelector('#bulk-assign').click()")
  b.wait("!!document.querySelector('#review-policy') || "
         "!document.querySelector('#if-error').hidden",
         "the policy candidate, or why there is none", seconds=20)
  if not b.js("!!document.querySelector('#review-policy')"):
    raise AssertionError(
        f"{ports} could not be moved to {zone}: " +
        b.js("document.querySelector('#if-error').textContent"))
  _apply(b, c, url, 1)
  b.js("document.querySelector('#confirm-button').click()")
  # The next page is asked of an fd that is still loading thirty zones:
  # between the two pages there is, for a moment, no bar to look at.
  b.wait("(function () { var bar = document.querySelector('.c-pending');"
         " return Boolean(bar) && bar.hidden && "
         "document.documentElement.dataset.consoleReady === 'true'; })()",
         "the confirm", seconds=60)

def scale_checks(b, c, url, shots, change=False):
  """A box with 48 ports, 30 zones and 300 VLAN sub-interfaces: every
  place a zone or a port is chosen still holds."""
  shots.mkdir(parents=True, exist_ok=True)
  b.size(*DESKTOP)
  # A box that has just been started says the policy cannot be changed
  # until fd has told the dashboard which file it is.
  deadline = bounded.Deadline(40, "the scale box to be ready")
  while True:
    b.goto(url + "/network/interfaces")
    b.wait("document.documentElement.dataset.networkReady === 'true'",
           "network.js")
    if b.js("!!document.querySelector('#if-range')") or deadline.passed():
      break
    b.pump(2)
  if not b.js("!!document.querySelector('#if-range')"):
    c.that(False, "the policy can be changed on the scale box: " + str(b.js(
        "(document.querySelector('[data-readonly]') || {}).textContent")))
    return
  total = b.js("document.querySelectorAll('#if-table tr[data-row]').length")
  c.that(total >= 340, f"the box has its few hundred interfaces ({total})")

  # ---- grouped: a VLAN is under its port, and starts folded away
  rows = _visible_rows(b)
  c.that(len(rows) == 49 and rows[:3] == ["eth0", "eth1", "eth2"] and
         rows[-1] == "eth48",
         f"the ports are listed in the order a person counts, their "
         f"VLANs folded away ({len(rows)} rows)")
  b.js("document.querySelector('[data-toggle-children=\"eth1\"]').click()")
  rows = _visible_rows(b)
  c.that(len(rows) == 99 and rows[2] == "eth1v100" and rows[51] ==
         "eth1v149" and rows[52] == "eth2",
         "unfolding a port shows its VLANs under it")
  c.that(b.js("document.querySelector('#if-pager').hidden"),
         "99 rows are one page")
  b.js("document.querySelector('[data-toggle-children=\"eth2\"]').click()")
  c.that(len(_visible_rows(b)) == 100 and not b.js(
      "document.querySelector('#if-pager').hidden") and
         "1 to 100 of 149" in b.js(
             "document.querySelector('#if-pager').textContent"),
         "more than a hundred are paged, and the pager says where it is")
  b.js("document.querySelector('#if-pager [data-page=\"next\"]').click()")
  rows = _visible_rows(b)
  c.that(len(rows) == 49 and "101 to 149 of 149" in b.js(
      "document.querySelector('#if-pager').textContent"),
         f"the next page holds the rest ({len(rows)})")
  b.shot(shots / "scale-interfaces-paged.png")

  # ---- filter: by name, VLAN id, address, zone
  for text, want, what in (
      ("vlan 317", ["eth3", "eth3v317"], "a VLAN id"),
      ("10.20.3.1", ["eth3"], "an address"),
      ("eth4v42", ["eth4"] + [f"eth4v{n}" for n in range(420, 430)],
       "part of a name"),
      ("02:f0:00:00:07:01", ["eth7"], "a MAC")):
    _type(b, "#if-filter", text)
    b.wait("/match/.test(document.querySelector('#if-count').textContent)",
           "the filter")
    b.pump(0.25)
    rows = _visible_rows(b)
    c.that(rows == want, f"the filter finds {what}: {text!r} gives {rows}")
  _type(b, "#if-filter", "storage")
  b.pump(0.4)
  c.that(_visible_rows(b) == ["eth9", "eth10", "eth11", "eth12"],
         "and a zone, by its ports")
  _type(b, "#if-filter", "no-such-thing")
  b.pump(0.4)
  c.that(not b.js("document.querySelector('#if-none').hidden") and
         "0 of" in b.js("document.querySelector('#if-count').textContent"),
         "a filter nothing matches says so")
  _type(b, "#if-filter", "")
  b.pump(0.4)

  # ---- sort by a column, and back to the grouped order
  b.js("document.querySelector('#if-table th[data-sort] button').click()")
  b.js("document.querySelector('#if-table th[data-sort] button').click()")
  rows = _visible_rows(b)
  c.that(b.js("document.querySelector('#if-table th[data-sort]')"
              ".getAttribute('aria-sort')") == "descending" and
         rows[0] == "eth48" and len(rows) == 100,
         f"a column sorts, every interface in it, a page at a time "
         f"({rows[:2]})")
  b.js("document.querySelector('#if-table th[data-sort] button').click()")
  c.that(_visible_rows(b)[:2] == ["eth0", "eth1"],
         "a third click gives the grouped order back")

  # ---- select: a range typed, shift-click, every row shown
  b.goto(url + "/network/interfaces")
  b.wait("document.documentElement.dataset.networkReady === 'true'",
         "network.js")
  _type(b, "#if-range", "eth1-eth24")
  b.key("Enter")
  b.wait("!document.querySelector('#if-bulk').hidden", "the selection bar")
  c.that(len(_picked(b)) == 24 and "24 selected" in b.js(
      "document.querySelector('#if-selected').textContent"),
         "eth1-eth24 selects twenty-four ports")
  b.shot(shots / "scale-interfaces-selected.png")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"interfaces at scale, selected: {problem}")
  b.js("document.querySelector('#bulk-clear').click()")
  c.that(_picked(b) == [] and b.js(
      "document.querySelector('#if-bulk').hidden"),
         "Clear empties the selection and puts the bar away")
  _type(b, "#if-range", "eth30, eth99, eth40-eth42")
  b.key("Enter")
  b.pump(0.3)
  c.that(_picked(b) == ["eth30", "eth40", "eth41", "eth42"] and
         "eth99" in b.js(
             "document.querySelector('#if-range-note').textContent"),
         "names and ranges mix, and a name the box does not have is said")
  b.js("document.querySelector('#bulk-clear').click()")
  # Shift-click: a real click on one box, a real shift-click on another.
  for name, shift in (("eth20", False), ("eth26", True)):
    at = b.js("(function () { var e = document.querySelector("
              f"'input[data-pick][value=\"{name}\"]');"
              " e.scrollIntoView({block: 'center'});"
              " var r = e.getBoundingClientRect();"
              " return [r.left + r.width / 2, r.top + r.height / 2]; })()")
    b.click(at[0], at[1], shift=shift)
  c.that(_picked(b) == [f"eth{n}" for n in range(20, 27)],
         f"shift-click selects the rows between ({_picked(b)})")
  b.js("document.querySelector('#bulk-clear').click()")
  _type(b, "#if-filter", "cameras")
  b.pump(0.4)
  b.js("document.querySelector('input[data-pick-all]').click()")
  c.that(_picked(b) == ["eth15", "eth16", "eth17", "eth18"],
         "the heading's box selects the rows the filter shows, no others")
  b.js("document.querySelector('#bulk-clear').click()")
  _type(b, "#if-filter", "")
  b.pump(0.4)
  c.that(b.js("!document.querySelector('input[data-pick][value="
              "\"eth1v100\"]')"),
         "a VLAN sub-interface cannot be ticked: it is not where the "
         "firewall filters")

  # ---- the picker: thirty zones, searched and driven from the keys
  _type(b, "#if-range", "eth10-eth11")
  b.key("Enter")
  b.wait("!document.querySelector('#if-bulk').hidden", "the selection bar")
  b.js("document.querySelector('#bulk-zone .c-picker-btn').focus()")
  b.key("ArrowDown")
  b.wait("!!document.querySelector('.c-picker-pop')", "the picker's list")
  c.that(b.js("document.activeElement === document.querySelector("
              "'.c-picker-search')") and
         b.js("document.querySelectorAll('.c-picker-opt').length") >= 30
         and "30 of 30" in b.js(
             "document.querySelector('.c-picker-count').textContent"),
         "the picker opens from the keyboard with all thirty zones")
  facts = b.js("(function () { var o = document.querySelector("
               "'.c-picker-opt[data-value=\"core\"]');"
               " var p = document.querySelector('.c-picker-pop')"
               ".getBoundingClientRect();"
               " return {text: o.textContent, inside: p.left >= 0 &&"
               " p.right <= innerWidth && p.top >= 0 &&"
               " p.bottom <= innerHeight}; })()")
  c.that("eth1" in facts["text"] and "4 ports" in facts["text"] and
         "rule" in facts["text"] and facts["inside"],
         f"an option says its ports, how many, and its rules, inside the "
         f"window ({facts})")
  b.shot(shots / "scale-picker.png")
  b.js("var s = document.querySelector('.c-picker-search');"
       "s.value = 'eth13';"
       "s.dispatchEvent(new Event('input', {bubbles: true}))")
  c.that(b.js("Array.from(document.querySelectorAll('.c-picker-opt'))"
              ".map(o => o.dataset.value)") == ["voice"],
         "typing a port finds the zone that holds it")
  b.js("var s = document.querySelector('.c-picker-search');"
       "s.value = 'lab1';"
       "s.dispatchEvent(new Event('input', {bubbles: true}))")
  labs = b.js("Array.from(document.querySelectorAll('.c-picker-opt'))"
              ".map(o => o.dataset.value)")
  b.key("ArrowDown")
  b.key("ArrowDown")
  active = b.js("document.querySelector('.c-picker-opt[aria-selected="
                "\"true\"]').dataset.value")
  c.that(len(labs) == 10 and active == labs[2] and b.js(
      "document.querySelector('.c-picker-search')"
      ".getAttribute('aria-activedescendant') === document.querySelector("
      "'.c-picker-opt[aria-selected=\"true\"]').id"),
         f"the arrows move through what matches ({labs}, at {active})")
  b.key("Escape")
  c.that(b.js("!document.querySelector('.c-picker-pop') && "
              "document.activeElement === document.querySelector("
              "'#bulk-zone .c-picker-btn')"),
         "Esc closes it and the focus goes back to its button")
  _pick_in(b, "#bulk-zone", "dmz")
  b.js("document.querySelector('#bulk-zone .c-picker-btn').click()")
  b.wait("!!document.querySelector('.c-picker-pop')", "the picker again")
  c.that(b.js("document.querySelector('.c-picker-group').textContent") ==
         "Recent" and b.js("document.querySelector('.c-picker-opt')"
                           ".dataset.value") == "dmz",
         "what was chosen last is listed first")
  b.key("Escape")

  # ---- the builder: one column, and the zone picker says what the
  # side list of zones said
  b.goto(url + "/policy/rules?zone=lab20")
  c.that(not b.js("!!document.querySelector('.c-side, #zones-list')"),
         "the builder has no column of zones")
  c.that("lab20" in b.js("document.querySelector('#zone-picker "
                         ".c-picker-value').textContent"),
         "the picker says which zone is shown")
  b.js("document.querySelector('#zone-picker .c-picker-btn').click()")
  b.wait("!!document.querySelector('.c-picker-pop')", "the zone picker")
  c.that("30" in b.js("document.querySelector('.c-picker-count')"
                      ".textContent"), "the picker offers all thirty zones")
  core = b.js("(function () { var o = document.querySelector("
              "'.c-picker-opt[data-value=\"core\"]');"
              " return o ? {text: o.textContent, note: !!o.querySelector("
              "'.c-picker-note'), n: o.querySelector('.c-picker-n')"
              ".textContent, cut: o.scrollWidth > o.clientWidth + 1}"
              " : null; })()")
  c.that(core and core["note"] and "/s" in core["text"] and
         "eth1" in core["text"] and "rule" in core["n"] and not core["cut"],
         f"a zone in the picker says its ports, its rules and what it "
         f"drops now ({core})")
  b.shot(shots / "scale-zone-picker.png")
  _type(b, ".c-picker-search", "eth13")
  b.pump(0.4)
  c.that(b.js("Array.from(document.querySelectorAll('.c-picker-opt'))"
              ".map(e => e.dataset.value)") == ["voice"],
         "the picker finds a zone by one of its ports")
  b.key("Escape")
  b.shot(shots / "scale-rules.png")
  for problem in b.js(RULES_AUDIT):
    c.that(False, f"rules at scale: {problem}")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"rules at scale: {problem}")
  b.js("document.activeElement.blur()")
  b.key("z")
  b.wait("!!document.querySelector('.c-picker-pop')",
         "the zone picker, opened with z")
  b.js("var s = document.querySelector('.c-picker-search');"
       "s.value = 'storage';"
       "s.dispatchEvent(new Event('input', {bubbles: true}))")
  b.key("Enter")
  b.wait("location.search.includes('zone=storage')",
         "the picker to go to the zone")
  c.that(True, "z, a few letters and Enter change the zone")

  # ---- the drops of one zone, chosen from the same kind of picker
  b.goto(url + "/traffic/drops")
  found = _pick_in(b, "#drops-zone", "eth9")
  b.wait("location.search.includes('zone=storage') && "
         "document.documentElement.dataset.consoleReady === 'true'",
         "the drops of the zone that was picked")
  c.that(found == ["storage"] and "zone = storage" in b.js(
      "document.querySelector('[data-chips]').textContent"),
         "Drops is narrowed to a zone picked by one of its ports, and the "
         "choice is a chip like any other")

  # ---- a live table keeps its sort across its refreshes
  b.goto(url + "/")
  b.wait("!!document.querySelector('#ov-bottom table[data-rows-keep="
         "\"ports\"][data-rows-ready]')", "the ports table")
  for _ in range(2):
    b.js("document.querySelector('#ov-bottom table[data-rows-keep="
         "\"ports\"] th[data-sort] button').click()")
  first = ("document.querySelector('#ov-bottom table[data-rows-keep="
           "\"ports\"] tbody tr').cells[0].textContent")
  c.that(b.js(first) == "eth48", "the ports table sorts by a column")
  b.pump(5)
  c.that(b.js(first) == "eth48" and b.js(
      "document.querySelector('#ov-bottom table[data-rows-keep=\"ports\"] "
      "th[data-sort]').getAttribute('aria-sort')") == "descending",
         "and is still sorted after it was re-fetched")

  # ---- a new zone for a selection, and ports taken out of the policy
  if change:
    b.js("window.Console.postJson('/policy/discard', {})")
    b.pump(0.5)
    b.goto(url + "/network/interfaces")
    b.wait("document.documentElement.dataset.networkReady === 'true'",
           "network.js")
    _type(b, "#if-range", "eth16-eth17")
    b.key("Enter")
    b.wait("!document.querySelector('#if-bulk').hidden",
           "the selection bar")
    b.js("document.querySelector('#bulk-new').click()")
    facts = _dialog(b, c, "new zone for the selection",
                    shots / "modal-new-zone")
    c.that("drops everything" in facts["effect"] and
           "policy candidate" in facts["effect"],
           "a new zone says it drops everything until it has rules, and "
           "that it is a policy change")
    _set_field(b, "zone", "core")
    b.key("Enter")
    c.that("already declares a zone core" in b.js(
        OPEN_DIALOG + ".querySelector('.c-dialog-note').textContent"),
           "a zone name that exists is refused in the dialog")
    _set_field(b, "zone", "e2ezone")
    _dialog_press(b)
    b.wait("!!document.querySelector('#review-policy')",
           "the new zone in the candidate", seconds=20)
    c.that(_iface_row(b, "eth16")["Filtered in"] == "e2ezone",
           "the selected ports are in the new zone, in the candidate")
    _type(b, "#if-range", "eth16")
    b.key("Enter")
    b.wait("!document.querySelector('#if-bulk').hidden",
           "the selection bar")
    b.js("document.querySelector('#bulk-unassign').click()")
    facts = _dialog(b, c, "take ports out of the policy")
    c.that("filters nothing" in facts["effect"],
           "taking a port out says the firewall then filters nothing on it")
    _dialog_press(b)
    b.wait("(function () { var r = document.querySelector("
           "'tr[data-row=\"eth16\"]'); return r && "
           "/not filtered/.test(r.textContent) && "
           "document.documentElement.dataset.networkReady === 'true'; })()",
           "the port out of every zone", seconds=20)
    b.goto(url + "/changes/pending")
    diff = _changes_diff(b)
    c.that("zone e2ezone = [eth17]" in diff and "@xdp(e2ezone)" in diff
           and "default drop" in diff and
           "zone cameras = [eth15, eth18]" in diff,
           "Changes shows the zone lines and the new block as FWL")
    c.that(strip_state(b, "compile") == "good",
           "and the compiler accepts the policy with the new zone")
    b.goto(url + "/policy/rules")
    _discard(b, c)
    b.pump(1.0)

  # ---- many ports to a zone at once, through the policy pipeline
  if change:
    if not b.js("document.querySelector('.c-pending').hidden"):
      c.that(False, "nothing is pending on the scale box (devbox.py scale)")
      return
    # A candidate an earlier run left is not this run's change.
    b.js("window.Console.postJson('/policy/discard', {})")
    b.pump(0.5)
    b.goto(url + "/network/interfaces")
    if _iface_row(b, "eth10")["Filtered in"] != "storage":
      c.that(False, "eth10 is in zone storage, as the scale box has it at "
                    "its base (devbox.py scale)")
      return
    _bulk_move(b, c, url, "eth10-eth11", "dmz")
    b.goto(url + "/network/interfaces")
    c.that(_iface_row(b, "eth10")["Filtered in"] == "dmz" and
           _iface_row(b, "eth11")["Filtered in"] == "dmz" and
           _iface_row(b, "eth9")["Filtered in"] == "storage",
           "two ports selected by a range are filtered in another zone, "
           "applied and confirmed")
    # Straight after a change of a thirty zone policy fd is still
    # loading and the console does not ask it again for a few seconds.
    # A dock drawn then says that fd is not answering, which is fd
    # being busy and not a port without its program: asked again until
    # fd has said.
    said = ""
    for _ in range(12):
      _open_iface(b, url, "eth10")
      said = b.js("Array.from(document.querySelectorAll('.c-detail "
                  ".c-kv')).map(e => e.textContent.trim()).filter(t => "
                  "t.startsWith('firewall')).join(' | ')")
      if said and "fd is not answering" not in said:
        break
      b.pump(2.0)
    c.that("native" in said,
           f"and fd has its program on them ({said!r})")
    _bulk_move(b, c, url, "eth10-eth11", "storage")
    b.goto(url + "/network/interfaces")
    c.that(_iface_row(b, "eth10")["Filtered in"] == "storage",
           "and they are back in the zone they came from")

SCALE_PAGES = [
    ("/network/interfaces", "interfaces"),
    ("/network/interfaces?iface=eth3", "interface"),
    ("/policy/rules?zone=cameras", "rules"),
    ("/", "overview"),
    ("/zones", "zones"),
]

SCALE_LAYOUTS = [(n, w, h, s) for n, w, h, s in LAYOUTS
                 if n in ("1920x1080", "1280x800", "1024x768", "390x844")]

def scale_layout(b, c, url, shots, tag=""):
  """The pages that list ports and zones, at the scale box's size, in
  large and small windows: measured, then photographed."""
  for name, w, h, scale in SCALE_LAYOUTS:
    b.size(w, h, scale)
    for path, slug in SCALE_PAGES:
      b.goto(url + path)
      if "iface=" in path:
        b.wait("!document.querySelector('[data-inspector]').hidden",
               "the dock")
      b.pump(1.5)
      b.shot(shots / f"scale-{slug}-{name}{tag}.png")
      for problem in b.js(LAYOUT_AUDIT):
        c.that(False, f"scale box, {slug} at {name}{tag}: {problem}")
      c.passed += 1
      if slug == "rules":
        # The picker is the way to a zone, at every size.
        c.that(b.js("(function () { var p = document.querySelector("
                    "'#zone-picker .c-picker-btn');"
                    " return !!p && p.getBoundingClientRect().width > 0 &&"
                    " p.getBoundingClientRect().right <= innerWidth; })()"),
               f"a zone can be chosen at {name}{tag}")
        for problem in b.js(RULES_AUDIT):
          c.that(False, f"scale box, rules at {name}{tag}: {problem}")
      b.errors.clear()
  b.size(*DESKTOP)

def run_scale(c, args, password):
  """The scale box, in Chromium and then in Firefox."""
  url = args.scale_url.rstrip("/")
  user, secret = _policy_account(args, password)
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, user, secret)
    if not b.js("!!document.querySelector('.c-app')"):
      c.that(False, f"{user} can log in to the scale box at {url}")
      return
    print(f"scale box, as {user}: grouping, paging, filter, sort, "
          "selection, the picker, the builder's zones")
    try:
      scale_checks(b, c, url, args.shots, change=args.policy)
    except Interfered as e:
      c.that(False, f"STOPPED, not a fault of the dashboard: {e}")
    c.no_errors(b, "scale box")
    print("scale box: layout in large and small windows")
    scale_layout(b, c, url, args.shots)
  finally:
    b.close()
  if not args.firefox:
    return
  f = Firefox(args.firefox)
  try:
    f.size(*DESKTOP)
    _login_as(f, url, user, secret)
    print("scale box: layout in Firefox")
    scale_layout(f, c, url, args.shots, "-firefox")
  finally:
    f.close()

def viewer_checks(c, args, url, password):
  """A viewer sees the policy and can change nothing, page or no page."""
  v = Browser(args.chromium)
  try:
    v.size(*DESKTOP)
    _login_as(v, url, args.viewer_user, password)
    v.goto(url + "/policy/rules")
    c.that(not v.js("!!document.querySelector('#rule-form')"),
           "a viewer has no form in the builder")
    c.has(v, "[data-readonly]", "and is told the page is read-only")
    c.has(v, "#rules-table tr[data-row]", "but sees the rules")
    for path, body in (("/policy/rules/edit",
                        {"op": "add", "zone": "lan", "action": "allow",
                         "proto": "tcp", "ports": "9"}),
                       ("/policy/editor/save", {"text": "x\n"}),
                       ("/policy/apply", {"minutes": 1}),
                       ("/policy/confirm", {}), ("/policy/revert", {}),
                       ("/policy/discard", {}),
                       ("/traffic/forget",
                        {"table": "banned", "addr": "192.0.2.1"}),
                       ("/policy/tables/declare",
                        {"op": "add", "name": "v", "kind": "ipv4",
                         "max": "4", "ttl": "9"}),
                       ("/policy/tables/entries",
                        {"op": "forget", "table": "banned",
                         "text": "192.0.2.1"}),
                       ("/network/zone",
                        {"op": "assign", "zone": "wan", "ifaces": ["g1"]}),
                       ("/network/edit",
                        {"op": "address", "iface": "lan0", "mode": "dhcp"}),
                       ("/network/apply", {"minutes": 1}),
                       ("/network/confirm", {}), ("/network/revert", {}),
                       ("/network/discard", {}),
                       ("/changes/apply", {"minutes": 1}),
                       ("/changes/confirm", {}), ("/changes/revert", {}),
                       ("/changes/discard", {"group": ""}),
                       ("/changes/viewed", {"group": "fw-rules",
                                            "digest": "x"})):
      r = v.js(f"window.Console.postJson({path!r}, {json.dumps(body)})")
      c.that(r.get("ok") is False and "may" in r.get("error", ""),
             f"the server refuses a viewer's POST to {path}")
    # And without the session's token, anybody's.
    code = v.js("fetch('/policy/discard', {method: 'POST', "
                "headers: {'Content-Type': 'application/json'}, "
                "body: '{}'}).then(r => r.status)")
    c.that(code == 403, "a POST without the CSRF token is refused")
    v.goto(url + "/policy/editor")
    v.wait("document.querySelector('#fwl-editor').dataset.ready === 'true'",
           "the editor, read-only")
    c.that(v.js("window.fwlEditor.view.state.readOnly"),
           "a viewer's editor is read-only")
    v.shot(args.shots / "phase2-viewer-rules.png")
    v.goto(url + "/network/interfaces?iface=lan0")
    v.wait("!document.querySelector('[data-inspector]').hidden",
           "the dock, for a viewer")
    c.that(v.js("!document.querySelector('[data-pick]') && "
                "!document.querySelector('.c-detail [data-post]') && "
                "!!document.querySelector('#if-table tr[data-row]')"),
           "a viewer sees the interfaces and is offered no change to them")
    c.has(v, "[data-readonly]", "and is told why")
    v.shot(args.shots / "phase3-viewer-interfaces.png")
  finally:
    v.close()

def logout(b, c, url):
  b.goto(url + "/")
  b.js("document.querySelector('form[action=\"/logout\"]').submit()")
  b.wait("location.pathname === '/login'", "logging out to end at /login")
  b.goto(url + "/", ready=False)
  c.that(b.js("location.pathname") == "/login",
         "after logging out the pages are gone")
  b.errors.clear()

# ---- Settings: my preferences, the box's change rules ---------------------

PREF_DEFAULTS = {
    "theme": "dark", "density": "comfortable", "time_style": "absolute",
    "time_zone": "browser", "start": "/", "editor_theme": "console",
    "editor_vim": "off", "editor_font": "14", "editor_wrap": "off",
    "editor_tab": "2", "editor_spell": "on", "num_style": "grouped",
    "num_group": "browser", "num_bytes": "binary", "terminal_height": "320",
    "terminal_open": "off",
}

# The contrast of two CSS colours as `rgb(r, g, b)`, by WCAG's formula.
CONTRAST_JS = r"""
(() => {
  const lum = (rgb) => {
    const [r, g, b] = rgb.match(/[\d.]+/g).slice(0, 3).map(Number)
        .map(v => v / 255)
        .map(v => v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const probe = document.createElement('span');
  document.body.appendChild(probe);
  const of = (name) => {
    probe.style.color = 'var(' + name + ')';
    return getComputedStyle(probe).color;
  };
  const ratio = (a, b) => {
    const [x, y] = [lum(of(a)), lum(of(b))].sort((p, q) => q - p);
    return (x + 0.05) / (y + 0.05);
  };
  const pairs = PAIRS;
  const out = {};
  for (const [fg, bg] of pairs) out[fg + ' on ' + bg] = ratio(fg, bg);
  probe.remove();
  return out;
})()
"""

# What must be readable in either theme: text, the two action colours a
# rule is known by, a state's word, and a solid button's label.
CONTRAST_PAIRS = [
    ["--c-text", "--c-bg"], ["--c-text", "--c-panel"],
    ["--c-muted", "--c-panel"],
    ["--c-act-allow", "--c-panel"], ["--c-act-drop", "--c-panel"],
    ["--c-act-allow", "--c-hover"], ["--c-act-drop", "--c-hover"],
    ["--c-green", "--c-panel"], ["--c-red-text", "--c-panel"],
    ["--c-amber", "--c-panel"], ["--c-solid-fg", "--c-solid-bg"],
]

def _contrast(b):
  return b.js(CONTRAST_JS.replace("PAIRS", json.dumps(CONTRAST_PAIRS)))

def _box(box, *argv, check=False):
  """Run a command in the box's container; (exit code, its output)."""
  r = subprocess.run(["docker", "exec", box] + list(argv),
                     capture_output=True, text=True, timeout=120,
                     check=False)
  if check and r.returncode != 0:
    raise AssertionError(f"{' '.join(argv)} failed in {box}: "
                         f"{r.stdout}{r.stderr}")
  return r.returncode, r.stdout + r.stderr

FD_RAW = """
import sys, zmq
ctx = zmq.Context()
s = ctx.socket(zmq.REQ)
s.setsockopt(zmq.LINGER, 0)
s.setsockopt(zmq.RCVTIMEO, 20000)
s.connect("ipc:///run/f/control.sock")
s.send(bytes([int(sys.argv[1])]) + sys.argv[2].encode())
print(s.recv().decode())
"""

def _fd_raw(box, opcode, payload):
  """One request to fd's control socket as no client of ours sends it:
  an opcode and a payload. Returns fd's answer."""
  rc, out = _box(box, "python3", "-c", FD_RAW, str(opcode), payload)
  try:
    return json.loads(out.strip().splitlines()[-1])
  except (ValueError, IndexError):
    return {"error": f"no answer from fd (exit {rc}): {out[-200:]}"}

def _choose(b, kind, key, value):
  """Press an option of a segmented setting, as a click would."""
  b.js(f"document.querySelector('[data-{kind}=\"{key}\"] "
       f"button[data-value=\"{value}\"]').click()")

def _saved(b, key, what, seconds=10):
  """Wait for the control of `key` to say it was saved."""
  b.wait(f"document.querySelector('[data-setting=\"{key}\"] "
         "[data-set-state]').dataset.state === 'good'", what, seconds)

def _state_text(b, key):
  return b.js(f"document.querySelector('[data-setting=\"{key}\"] "
              "[data-set-state]').textContent")

def _set_number(b, kind, key, value):
  """Type a number into a setting and leave the field."""
  b.js(f"var i = document.querySelector('input[data-{kind}=\"{key}\"]');"
       f"i.value = '{value}';"
       "i.dispatchEvent(new Event('change', {bubbles: true}))")

def _html_attr(b, url, path, attr):
  """An attribute of <html> as the server sent it: before any script."""
  return b.js(
      f"fetch({url + path!r}, {{credentials: 'same-origin'}})"
      ".then(r => r.text()).then(t => {"
      "const m = t.match(/<html[^>]*>/);"
      f"const a = m && m[0].match(/{attr}=\"([^\"]*)\"/);"
      "return a ? a[1] : ''; })")

def _reset_settings(b, url, box):
  """No preference set, no change rule set: where every check starts."""
  for key, value in PREF_DEFAULTS.items():
    _set_pref(b, url, key, value)
  if box:
    _box(box, "rm", "-f", "/etc/f/change-rules.yaml")

def settings_page_checks(b, c, url, shots):
  """Settings is the box's; My account is the user's own: the sections
  of each, what Settings kept, where the old addresses lead, the
  account menu, and how both pages hold."""
  b.size(*DESKTOP)
  b.goto(url + "/system")
  c.that(b.js("location.pathname") == "/settings",
         "the System page's address leads to Settings")
  for sel, what in (
      ("#change-rules", "a section Change rules"),
      ("#this-box", "and what the System page showed, under This box"),
      ("#rules-list [data-rule=review]", "the review rule, for an admin"),
      ("#features-profile", "the box's profile"),
      ("#settings-moved a[href='/account']", "a link to My account")):
    c.has(b, sel, f"Settings has {what}")
  for sel in ("#my-preferences", "[data-pref]", "#my-ssh", "#ssh",
              "#console-certificate"):
    c.that(not b.js(f"!!document.querySelector({sel!r})"),
           f"Settings has nothing of the user's own or of Access: no {sel}")
  kept = b.js("document.querySelector('#settings').innerText")
  for word in ("Firewall daemon", "This dashboard", "Sampling",
               "Autoreload"):
    c.that(word in kept, f"Settings still shows {word!r}")
  c.that(b.js("document.querySelector('.c-rail [aria-current=\"page\"]')"
              ".dataset.nav") == "Settings",
         "Settings is the marked entry of the rail")
  # My account: who, the password, the preferences, the sessions.
  b.goto(url + "/account")
  for sel, what in (
      ("#who-you-are", "who you are"),
      ("#password-form", "the password form"),
      ("#my-preferences", "a section My preferences"),
      ("#prefs-look [data-pref=theme]", "the theme, under Look"),
      ("#prefs-time [data-pref=time_zone]", "the time zone, under Time"),
      ("#prefs-editor [data-pref=editor_vim]", "Vim keys, under Editor"),
      ("#my-sessions", "the sessions")):
    c.has(b, sel, f"My account has {what}")
  c.that("Signed in" in b.js("document.querySelector('#account').innerText"),
         "My account shows who is signed in")
  c.that(not b.js("!!document.querySelector('.c-rail [aria-current]')"),
         "My account is no entry of the rail: it is the account menu's")
  # Icons first, short labels, and the long of it behind an i.
  labels = b.js("Array.from(document.querySelectorAll('#account "
                ".c-set-label > span:not(.c-pop)')).map(e => "
                "e.textContent.trim())")
  c.that(labels and max(len(t) for t in labels) <= 20,
         f"every setting's label is a few words ({labels})")
  c.that(b.js("Array.from(document.querySelectorAll('#account .c-set > li'))"
              ".every(li => li.querySelector('.c-set-label > svg.c-ic') && "
              "li.querySelector('.c-info[popovertarget]'))"),
         "every setting has its icon and an i for what it does")
  c.that(not b.js("document.querySelector('#about-theme')"
                  ".matches(':popover-open')"),
         "the explanation is not on the page until it is asked for")
  b.js("document.querySelector('[popovertarget=about-theme]').click()")
  b.wait("document.querySelector('#about-theme').matches(':popover-open')",
         "the i to open its popover")
  said = b.js("document.querySelector('#about-theme').textContent")
  c.that("every browser" in said, f"and it says what the setting does "
                                  f"({said[:60]!r})")
  b.key("Escape")
  b.wait("!document.querySelector('#about-theme').matches(':popover-open')",
         "Esc to close the popover")
  # The old addresses lead to where their part is now.
  for old, path, hash_ in (
      ("/settings/prefs", "/account", "#my-preferences"),
      ("/settings#my-preferences", "/account", "#my-preferences"),
      ("/settings#prefs-editor", "/account", "#my-preferences"),
      ("/settings#my-account", "/account", "#my-ssh"),
      ("/settings/ssh", "/settings/access", "#ssh"),
      ("/settings#console-certificate", "/settings/access",
       "#console-certificate"),
      ("/settings/certificate", "/settings/access",
       "#console-certificate")):
    b.goto(url + old)
    b.wait(f"location.pathname === {path!r} && "
           "document.readyState === 'complete'", f"{old} to lead on")
    c.that(b.js("location.hash") == hash_,
           f"{old} leads to {path}{hash_} ({b.js('location.hash')!r})")
  # The account menu: My account first, then Settings, the theme and
  # Log out; My account is found by "Go to a page".
  b.goto(url + "/")
  b.js("document.querySelector('.c-avatar').click()")
  items = b.js("Array.from(document.querySelectorAll('#c-user-menu "
               ".c-menu-item')).map(e => e.textContent.trim())")
  c.that(items[:2] == ["My account", "Settings"] and
         items[-1] == "Log out",
         f"the account menu leads with My account, then Settings ({items})")
  c.that(b.js("document.querySelector('#c-menu-account')"
              ".getAttribute('href')") == "/account" and
         b.js("document.querySelector('#c-menu-settings')"
              ".getAttribute('href')") == "/settings",
         "and links to both")
  b.js("document.querySelector('.c-avatar').click()")
  b.js("var i = document.querySelector('[data-cmd]'); i.focus(); "
       "i.value = 'my acc'; i.dispatchEvent(new Event('input', "
       "{bubbles: true}))")
  b.pump(0.3)
  found = b.js("Array.from(document.querySelectorAll('#c-cmd-menu a'))"
               ".map(a => a.getAttribute('href'))")
  c.that("/account" in found, f"Go to a page finds My account ({found})")
  b.js("var i = document.querySelector('[data-cmd]'); "
       "i.value = 'access'; i.dispatchEvent(new Event('input', "
       "{bubbles: true}))")
  b.pump(0.3)
  found = b.js("Array.from(document.querySelectorAll('#c-cmd-menu a'))"
               ".map(a => a.getAttribute('href'))")
  c.that("/settings/access" in found,
         f"and Settings, Access ({found})")
  b.key("Escape")
  # Both themes, a desktop and a phone: nothing clipped, nothing wider
  # than the window, and the screenshots.
  for theme in ("dark", "light"):
    _set_pref(b, url, "theme", theme)
    for name, (w, h) in (("1440", DESKTOP), ("390", PHONE)):
      b.size(w, h)
      for path, page, tag in (("/settings", "#settings", "settings"),
                              ("/account", "#account", "account"),
                              ("/settings/access", "#access", "access")):
        b.goto(url + path)
        c.that(b.js("document.documentElement.dataset.theme") == theme,
               f"{path} is in the {theme} theme at {w}px")
        for problem in b.js(LAYOUT_AUDIT):
          c.that(False, f"{path}, {theme}, {w}px: {problem}")
        c.that(b.js("document.documentElement.scrollWidth <= "
                    "window.innerWidth + 1"),
               f"{path} does not scroll sideways at {w}px ({theme})")
        # Every control can be reached: none is wider than the page.
        c.that(b.js(
            f"Array.from(document.querySelectorAll('{page} .c-set-control "
            "> *, " + page + " .c-fld')).every(e => { const r = "
            "e.getBoundingClientRect(); return r.width === 0 || "
            "(r.left >= 0 && r.right <= window.innerWidth + 1); })"),
               f"every control of {path} is inside the window at {w}px "
               f"({theme})")
        b.pump(0.6)
        b.shot(shots / f"{tag}-{theme}-{name}.png")
        c.no_errors(b, f"{path} ({theme}, {w}px)")
      b.goto(url + "/settings")
      b.js("document.querySelector('#change-rules').scrollIntoView()")
      b.pump(0.4)
      b.shot(shots / f"settings-rules-{theme}-{name}.png")
  b.size(*DESKTOP)
  _set_pref(b, url, "theme", "dark")

def theme_checks(b, c, args, url, password):
  """Dark, light and the system's, kept with the account, and readable."""
  b.size(*DESKTOP)
  b.goto(url + "/account")
  dark_bg = b.js("getComputedStyle(document.body).backgroundColor")
  _choose(b, "pref", "theme", "light")
  c.that(b.js("document.documentElement.dataset.theme") == "light",
         "choosing Light makes this page light at once")
  _saved(b, "theme", "the theme to be saved")
  c.that(_state_text(b, "theme") == "saved",
         "and the control says it was saved")
  light_bg = b.js("getComputedStyle(document.body).backgroundColor")
  c.that(light_bg != dark_bg,
         f"light is another ground than dark ({dark_bg} -> {light_bg})")
  # No flash: the theme is in the HTML the server sends, on <html>,
  # before any stylesheet or script.
  for path in ("/", "/settings", "/policy/rules"):
    c.that(_html_attr(b, url, path, "data-theme") == "light",
           f"the server writes the light theme into {path} itself")
  b.goto(url + "/policy/rules")
  c.that(b.js("document.documentElement.dataset.theme") == "light" and
         b.js("getComputedStyle(document.body).backgroundColor") == light_bg,
         "and another page is light")
  # Readable in both: text, both action colours, the solid button.
  for theme in ("light", "dark"):
    _set_pref(b, url, "theme", theme)
    b.goto(url + "/policy/rules")
    for pair, ratio in _contrast(b).items():
      c.that(ratio >= 4.5,
             f"{theme}: {pair} has a contrast of {ratio:.2f} (4.5 needed)")
    actions = b.js("Array.from(new Set(Array.from(document.querySelectorAll("
                   "'#rules-table [data-act]')).map(e => "
                   "getComputedStyle(e).getPropertyValue('--c-act')"
                   ".trim()))).length")
    c.that(actions >= 2,
           f"{theme}: allow and drop are told apart by colour ({actions})")
  # Follow the system: the browser's own choice, live.
  b.goto(url + "/account")
  b.call("Emulation.setEmulatedMedia",
         features=[{"name": "prefers-color-scheme", "value": "light"}])
  _choose(b, "pref", "theme", "system")
  _saved(b, "theme", "the system theme to be saved")
  c.that(b.js("document.documentElement.dataset.theme") == "light",
         "System is light where the browser's system is light")
  b.call("Emulation.setEmulatedMedia",
         features=[{"name": "prefers-color-scheme", "value": "dark"}])
  b.wait("document.documentElement.dataset.theme === 'dark'",
         "the page to follow the system to dark, without a reload")
  c.that(True, "and goes dark with the system, while the page is open")
  b.goto(url + "/")
  c.that(b.js("document.documentElement.dataset.theme") == "dark" and
         b.js("document.documentElement.dataset.themePref") == "system",
         "a page loaded under System is drawn in the system's theme")
  b.call("Emulation.setEmulatedMedia", features=[])
  # With the account, not the browser: a browser that has never been
  # here gets it at its first page.
  _set_pref(b, url, "theme", "light")
  _set_pref(b, url, "density", "compact")
  other = Browser(args.chromium)
  try:
    other.size(*DESKTOP)
    _login_as(other, url, args.user, password)
    c.that(other.js("document.documentElement.dataset.theme") == "light",
           "another browser, signed in as the same user, is light")
    c.that(other.js("document.documentElement.dataset.density") == "compact",
           "and compact")
    c.that(other.js("localStorage.getItem('einheit:theme')") is None,
           "with nothing kept in that browser's own storage")
    c.no_errors(other, "theme in another browser")
  finally:
    other.close()
  # Rows: compact is the density tokens, and nothing else.
  b.goto(url + "/traffic/connections")
  c.that(b.js("getComputedStyle(document.documentElement)"
              ".getPropertyValue('--c-row-h').trim()") == "32px",
         "compact rows are 32px")
  c.that(_html_attr(b, url, "/", "data-density") == "compact",
         "and the server writes the density into the page too")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"Connections, compact: {problem}")
  _set_pref(b, url, "density", "comfortable")
  b.goto(url + "/traffic/connections")
  c.that(b.js("getComputedStyle(document.documentElement)"
              ".getPropertyValue('--c-row-h').trim()") == "40px",
         "comfortable rows are 40px, as they were")
  _set_pref(b, url, "theme", "dark")
  # What is not a theme is refused by the server, whoever asks.
  got = _post(b, "/settings/prefs", {"theme": "blue"})
  c.that(got[0] == 400 and "dark, light, system" in got[1],
         f"a theme that is none is refused and told what there is ({got})")
  got = _post(b, "/settings/prefs", {"start": "//evil.example"})
  c.that(got[0] == 400, f"a start page off this site is refused ({got})")

def time_and_start_checks(b, c, args, url, password):
  """How a moment is written, and where the console starts."""
  # A change-rule set and unset: two lines in the record, with a time.
  for value in ("10", "5"):
    got = _post(b, "/settings/rules",
                {"key": "confirm-default", "value": value})
    c.that(got[0] == 200, f"an admin sets a rule by a request ({got})")
  b.goto(url + "/changes/log")
  first = "document.querySelector('.c-table time[data-ts]')"
  b.wait(f"!!{first}", "a change with its time")
  absolute = b.js(f"{first}.textContent")
  c.that(len(absolute) == 8 and absolute[2] == ":" and absolute[5] == ":",
         f"a time is a 24 hour clock by default ({absolute!r})")
  _set_pref(b, url, "time_style", "relative")
  b.goto(url + "/changes/log")
  relative = b.js(f"{first}.textContent")
  c.that(relative == "just now" or relative.endswith(" ago"),
         f"relative times say how long ago ({relative!r})")
  c.that(len(b.js(f"{first}.title")) >= 19,
         "with the exact moment in the tip")
  _set_pref(b, url, "time_style", "absolute")
  _set_pref(b, url, "time_zone", "utc")
  b.goto(url + "/changes/log")
  utc = b.js(f"{first}.textContent")
  c.that(utc.endswith(" UTC"), f"UTC times say they are UTC ({utc!r})")
  want = b.js(f"new Date(Number({first}.dataset.ts) * 1000)"
              ".toISOString().slice(11, 19)")
  c.that(utc.startswith(want), f"and are the UTC clock ({utc!r}, {want})")
  b.wait("document.querySelector('[data-clock]').textContent"
         ".endsWith('UTC')", "the status bar's clock to be UTC")
  c.that(True, "the clock in the status bar is in the same zone")
  _set_pref(b, url, "time_zone", "browser")
  # The start page: where a login lands, and only a login going nowhere.
  b.goto(url + "/account")
  options = b.js("Array.from(document.querySelector('select[data-pref="
                 "start]').options).map(o => o.value)")
  c.that("/policy/rules" in options and "/" in options,
         f"the start page is one of the console's pages ({options[:6]})")
  b.js("var s = document.querySelector('select[data-pref=start]');"
       "s.value = '/policy/rules';"
       "s.dispatchEvent(new Event('change', {bubbles: true}))")
  _saved(b, "start", "the start page to be saved")
  other = Browser(args.chromium)
  try:
    other.size(*DESKTOP)
    _login_as(other, url, args.user, password)
    c.that(other.js("location.pathname") == "/policy/rules",
           "a login lands on the user's start page "
           f"({other.js('location.pathname')})")
    other.js("document.querySelector('form[action=\"/logout\"]').submit()")
    other.wait("location.pathname === '/login'", "the logout")
    other.goto(url + "/counters", ready=False)
    other.js(f"document.querySelector('#user').value = {args.user!r};"
             f"document.querySelector('#password').value = {password!r};"
             "document.querySelector('form').submit()")
    other.wait("location.pathname !== '/login' && "
               "document.readyState === 'complete'", "the second login")
    c.that(other.js("location.pathname") == "/counters",
           "a login that was going to a page still goes to that page")
  finally:
    other.close()
  _set_pref(b, url, "start", "/")

def _editor_doc(b):
  return b.js("window.fwlEditor.view.state.doc.toString()")

def _focus_editor(b):
  b.js("window.fwlEditor.view.focus()")
  b.pump(0.2)

def editor_pref_checks(b, c, url, shots):
  """The editor's theme, Vim keys, font size, wrap and tab width."""
  b.size(*DESKTOP)
  b.goto(url + "/policy/editor")
  facts = b.js("({vim: window.fwlEditor.prefs.vim, size: getComputedStyle("
               "document.querySelector('.cm-scroller')).fontSize, wrap: "
               "document.querySelector('.cm-content').classList.contains("
               "'cm-lineWrapping'), tab: window.fwlEditor.view.state.tabSize,"
               " palette: document.querySelector('#fwl-editor').dataset"
               ".palette || '', mode: document.querySelector('#editor-mode')"
               ".hidden})")
  c.that(facts == {"vim": False, "size": "14px", "wrap": False, "tab": 2,
                   "palette": "", "mode": True},
         f"with nothing chosen the editor is as it was ({facts})")
  # Without Vim keys a letter is a letter.
  text = _editor_doc(b)
  _focus_editor(b)
  b.js("window.fwlEditor.view.dispatch({selection: {anchor: 0}})")
  b.key("d")
  b.key("d")
  c.that(_editor_doc(b) == "dd" + text,
         "without Vim keys, typing dd writes dd")
  b.js("window.fwlEditor.setText(" + json.dumps(text) + ")")

  # Vim keys, on My account, as a click.
  b.goto(url + "/account")
  _choose(b, "pref", "editor_vim", "on")
  _saved(b, "editor_vim", "Vim keys to be saved")
  _set_number(b, "pref", "editor_font", 18)
  _saved(b, "editor_font", "the font size to be saved")
  _choose(b, "pref", "editor_wrap", "on")
  _saved(b, "editor_wrap", "line wrap to be saved")
  _choose(b, "pref", "editor_tab", "4")
  _saved(b, "editor_tab", "the tab width to be saved")
  _choose(b, "pref", "editor_theme", "light")
  _saved(b, "editor_theme", "the editor theme to be saved")
  b.js("document.querySelector('#prefs-editor').scrollIntoView()")
  b.shot(shots / "settings-editor-chosen.png")
  # A font size that is none is put back, and said.
  _set_number(b, "pref", "editor_font", 99)
  b.wait("document.querySelector('[data-setting=editor_font] "
         "[data-set-state]').dataset.state === 'bad'",
         "a font size of 99 to be refused")
  c.that(b.js("document.querySelector('input[data-pref=editor_font]')"
              ".value") == "18",
         "a font size outside the range is refused and the field goes "
         "back to what is kept")
  _forget(b, "/settings/prefs")

  b.goto(url + "/policy/editor")
  facts = b.js("({vim: window.fwlEditor.prefs.vim, size: getComputedStyle("
               "document.querySelector('.cm-scroller')).fontSize, wrap: "
               "document.querySelector('.cm-content').classList.contains("
               "'cm-lineWrapping'), tab: window.fwlEditor.view.state.tabSize,"
               " palette: document.querySelector('#fwl-editor').dataset"
               ".palette || ''})")
  c.that(facts == {"vim": True, "size": "18px", "wrap": True, "tab": 4,
                   "palette": "light"},
         f"the editor is what was chosen ({facts})")
  # A light editor on a dark console: its own ground, readable.
  grounds = b.js("[getComputedStyle(document.body).backgroundColor, "
                 "getComputedStyle(document.querySelector('#fwl-editor "
                 ".cm-editor')).backgroundColor, getComputedStyle("
                 "document.querySelector('#fwl-editor .cm-content')).color]")
  c.that(grounds[0] != grounds[1],
         f"the editor keeps its own theme on a dark console ({grounds})")
  # Modal: in normal mode dd removes a line and u brings it back.
  text = _editor_doc(b)
  lines = text.split("\n")
  c.that(b.js("document.querySelector('#editor-mode').textContent") ==
         "NORMAL" and not b.js("document.querySelector('#editor-mode')"
                               ".hidden"),
         "with Vim keys the editor says it is in normal mode")
  _focus_editor(b)
  b.js("window.fwlEditor.view.dispatch({selection: {anchor: 0}})")
  b.key("d")
  b.key("d")
  c.that(_editor_doc(b) == "\n".join(lines[1:]),
         "dd deletes the first line and writes nothing")
  b.key("u")
  c.that(_editor_doc(b) == text, "u undoes it")
  # Insert mode types, Esc leaves it.
  b.key("i")
  b.wait("document.querySelector('#editor-mode').textContent === 'INSERT'",
         "insert mode to be said")
  b.key("#")
  b.key("x")
  c.that(_editor_doc(b) == "#x" + text, "in insert mode a letter is a letter")
  b.key("Escape", code="Escape")
  b.wait("document.querySelector('#editor-mode').textContent === 'NORMAL'",
         "Esc to leave insert mode")
  c.that(True, "Esc goes back to normal mode")
  b.key("u")
  c.that(_editor_doc(b) == text, "and the text is what it was")
  b.shot(shots / "editor-vim-light-on-dark.png")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"Editor with its own theme: {problem}")
  c.no_errors(b, "the editor with Vim keys")

  # Off again, and the editor is the plain one.
  for key, value in PREF_DEFAULTS.items():
    if key.startswith("editor_"):
      _set_pref(b, url, key, value)
  b.goto(url + "/policy/editor")
  c.that(not b.js("window.fwlEditor.prefs.vim") and
         b.js("document.querySelector('#editor-mode').hidden"),
         "Vim keys off: no mode, no modal keys")

def _candidate(b, c, url, port):
  """A candidate with one new rule, and nothing pending."""
  _post(b, "/policy/discard", {})
  b.goto(url + "/")
  if not b.js("document.querySelector('.c-pending').hidden"):
    raise Interfered("a change is live and unconfirmed on the box")
  return _add_rule(b, c, url, "lan", port, "e2e: held by a change rule")

def rules_checks(b, c, args, url, shots):
  """The box's change rules: set by an admin, binding the console and
  the CLI, and refused by the server whatever a page sends."""
  box = args.box
  b.size(*DESKTOP)
  _box(box, "rm", "-f", "/etc/f/change-rules.yaml")
  b.goto(url + "/settings")
  c.that(b.js("Array.from(document.querySelectorAll('#rules-list "
              "li[data-changed=\"true\"]')).length") == 0 and
         not b.js("Array.from(document.querySelectorAll('#rules-list "
                  ".c-set-changed')).some(e => e.offsetWidth > 0)"),
         "with no rules file every rule is at its default")
  rc, shown = _box(box, "einheit-f", "show", "change-rules")
  c.that(rc == 0 and "No rules file" in shown,
         f"and the CLI says the same ({shown[-160:]!r})")

  # ---- a rule set in the console is the CLI's rule too
  _choose(b, "rule", "comment", "on")
  _saved(b, "comment", "the comment rule to be saved")
  rc, text = _box(box, "cat", "/etc/f/change-rules.yaml")
  c.that(rc == 0 and "comment: on" in text,
         "fd wrote the rule into /etc/f/change-rules.yaml")
  c.that(b.js("document.querySelector('[data-setting=comment] "
              ".c-set-changed').offsetWidth > 0"),
         "a rule that is not at its default is marked as set, in a word")
  rc, shown = _box(box, "einheit-f", "show", "change-rules")
  c.that("comment" in shown and "Read from /etc/f/change-rules.yaml" in shown,
         "einheit-f show change-rules reads it")
  # ---- and one set at the CLI is the console's
  rc, out = _box(box, "einheit-f", "set", "change-rule", "review", "on")
  c.that(rc == 0 and "review is now on" in out,
         f"an admin sets a rule at the CLI ({out[:80]!r})")
  b.goto(url + "/settings")
  c.that(b.js("document.querySelector('[data-rule=review]').dataset.chosen")
         == "on" and b.js("document.querySelector('[data-setting=review]')"
                          ".dataset.changed") == "true",
         "the console shows the rule the CLI set, as not the default")
  b.js("document.querySelector('#change-rules').scrollIntoView()")
  b.shot(shots / "settings-rules-set.png")

  # ---- the console is refused: no comment, and nobody read the diff
  want = _candidate(b, c, url, 9461)
  b.goto(url + "/changes/pending")
  c.has(b, "[data-chg-viewed]",
        "Changes asks that each group is ticked viewed")
  _changes_open_apply(b, url)
  c.has(b, "#chg-rule-review", "the apply says what review asks")
  c.has(b, "#chg-apply-fields input[name=comment][required]",
        "and for what the change is for")
  said = _net_refusal(b, c, "review")
  c.that("review" in said and "set change-rule review" in said and
         "/etc/f/change-rules.yaml" in said,
         f"the console's refusal names the rule and where it is set "
         f"({said!r})")
  c.that(b.js("location.pathname") == "/changes/pending" and
         b.js("document.querySelector('.c-pending').hidden"),
         "and nothing was applied")
  b.shot(shots / "review-refused-by-rule.png")
  # Ticked, and still no comment: the other rule.
  _changes_view_all(b, c, url, "the rules' candidate")
  said = _net_refusal(b, c, "comment: on")
  c.that("change rule `comment: on`" in said,
         f"without a comment the comment rule refuses ({said[:70]!r})")
  # A request that only claims the tick, for a candidate edited since
  # its groups were ticked: the server knows it was not read.
  _post(b, "/policy/rules/edit", {"op": "add", "zone": "lan",
                                  "action": "allow", "proto": "tcp",
                                  "ports": "9462"})
  got = _post(b, "/changes/apply", {"minutes": "5", "ack": "yes",
                                    "comment": "claimed"})
  c.that('"ok":false' in got[1] and "review" in got[1],
         "a request that claims the tick for a diff nobody was shown is "
         f"refused by the server ({got[1][:90]!r})")
  _forget(b, "/changes/apply")
  rc, status = _box(box, "fctl", "status")
  c.that('"policy_unconfirmed":false' in status,
         "fd has no change waiting after three refusals")

  # The system configuration is held to the same rules, by the server.
  got = _post(b, "/network/apply", {"minutes": "5"})
  c.that('"ok":false' in got[1] and "change rule `review: on`" in got[1],
         f"a network apply is refused by the same rule ({got[1][:90]!r})")
  rc, out = _box(box, "einheit-f", "apply", "system", "confirmed", "5")
  flat = " ".join(out.replace("│", " ").split())
  c.that(rc != 0 and "change rule `review: on`" in flat and
         "show diff system" in flat,
         f"and so is `apply system confirmed` at the CLI ({flat[:90]!r})")
  # In the browser that refusal stands where the policy review puts
  # its own: in the apply form, beside the button that was pressed.
  got = _post(b, "/network/edit", {"op": "address", "iface": "lan0",
                                   "address": "10.9.0.5/24"})
  c.that('"ok":true' in got[1],
         f"a network candidate to be refused is made ({got[1][:90]!r})")
  b.goto(url + "/changes/pending")
  said = _net_refusal(b, c, "review")
  c.that("set change-rule review" in said and
         "/etc/f/change-rules.yaml" in said,
         f"the refusal of a network change names the rule and where it is "
         f"set ({said!r})")
  b.shot(shots / "network-review-refused-by-rule.png")
  _post(b, "/network/discard", {})

  # ---- the same rule refuses the same thing at the CLI
  rc, out = _box(box, "einheit-f", "reload", "firewall", "confirmed", "5")
  flat = " ".join(out.replace("│", " ").split())
  c.that(rc != 0 and "change rule `review: on`" in flat and
         "set change-rule review" in flat,
         f"the CLI is refused by the same rule, in the same words "
         f"({flat[:150]!r})")
  rc, out = _box(box, "einheit-f", "set", "rule", "lan", "allow", "tcp",
                 "9463")
  flat = " ".join(out.replace("│", " ").split())
  c.that(rc != 0 and "change rule `review: on`" in flat,
         f"and so is a single `set rule` outside configure ({flat[:90]!r})")
  rc, rules = _box(box, "cat", "/etc/f/rules.fw")
  c.that("9463" not in rules and "9461" not in rules,
         "the policy file holds none of the refused changes")

  # ---- with both said, it is applied, and fd keeps the comment
  _changes_apply(b, c, url, 5, comment="e2e: the proxy moves to 9461",
                 what="the rules' candidate")
  c.text(b, "e2e: the proxy moves to 9461",
         "the change's page shows what it is for")
  rc, status = _box(box, "fctl", "status")
  c.that('"policy_pending_comment":"e2e: the proxy moves to 9461"' in status,
         "and fd holds the comment with the window")
  rc, rules = _box(box, "cat", "/etc/f/rules.fw")
  c.that(want in rules, "the rule is in the policy file")
  got = _post(b, "/changes/revert", {})
  c.that('"ok":true' in got[1], f"the change is reverted ({got[1][:80]!r})")
  b.pump(1.0)

  # ---- the window: its range, its default, and no way without one
  for key, value in (("review", "off"), ("comment", "off")):
    _box(box, "einheit-f", "set", "change-rule", key, value, check=True)
  b.goto(url + "/settings")
  _set_number(b, "rule", "confirm-max", 20)
  _saved(b, "confirm-max", "the longest window to be saved")
  _set_number(b, "rule", "confirm-default", 10)
  _saved(b, "confirm-default", "the default window to be saved")
  # A default outside the range is refused and the field goes back.
  _set_number(b, "rule", "confirm-min", 15)
  b.wait("document.querySelector('[data-setting=confirm-min] "
         "[data-set-state]').dataset.state === 'bad'",
         "a shortest window above the default to be refused")
  said = _state_text(b, "confirm-min")
  c.that("confirm-default (10)" in said and
         b.js("document.querySelector('input[data-rule=confirm-min]')"
              ".value") == "1",
         f"a range that leaves the default outside is refused ({said!r})")
  _forget(b, "/settings/rules")
  _choose(b, "rule", "confirm-required", "on")
  _saved(b, "confirm-required", "the window to be required")
  _candidate(b, c, url, 9464)
  _changes_open_apply(b, url)
  offered = b.js("Array.from(document.querySelectorAll('#chg-apply-fields "
                 "select option')).map(o => [Number(o.value), o.selected])")
  c.that(offered and max(m for m, _ in offered) == 20 and
         [m for m, sel in offered if sel] == [10],
         f"the apply offers windows up to 20 with 10 chosen ({offered})")
  got = _post(b, "/changes/apply", {"minutes": "45"})
  _forget(b, "/changes/apply")
  c.that('"ok":false' in got[1] and "confirm-max: 20" in got[1],
         f"a longer window is refused by the server ({got[1][:90]!r})")
  rc, out = _box(box, "einheit-f", "reload", "firewall", "confirmed", "45")
  flat = " ".join(out.replace("│", " ").split())
  c.that(rc != 0 and "change rule `confirm-max: 20`" in flat,
         f"and by the CLI ({flat[:90]!r})")
  rc, out = _box(box, "einheit-f", "reload", "firewall")
  flat = " ".join(out.replace("│", " ").split())
  c.that(rc != 0 and "change rule `confirm-required: on`" in flat and
         "commit confirmed" in flat,
         "an apply with no window is refused at the CLI, which says what "
         f"to use instead ({flat[:120]!r})")
  # fd itself, asked by a client that is neither: the bare requests
  # every client before the rules sent.
  said = _fd_raw(box, 4, "")
  c.that(said.get("rule") == "confirm-required" and
         said.get("stage") == "rules",
         f"fd itself refuses a reload with no window, whoever asks ({said})")
  said = _fd_raw(box, 17, "45")
  c.that(said.get("rule") == "confirm-max",
         f"and a window longer than the rule allows ({said})")
  rc, status = _box(box, "fctl", "status")
  c.that('"policy_unconfirmed":false' in status,
         "and nothing was loaded by either")
  _post(b, "/policy/discard", {})

  # ---- failing tests: only where the rule says, and with a reason
  _box(box, "rm", "-f", "/etc/f/change-rules.yaml")
  b.goto(url + "/settings")
  c.that(b.js("document.querySelector('[data-rule=tests]').dataset.chosen")
         == "override", "with the file gone the tests rule is its default")
  _choose(b, "rule", "tests", "must-pass")
  _saved(b, "tests", "must-pass to be saved")
  rc, out = _box(box, "einheit-f", "reload", "firewall", "confirmed", "5")
  flat = " ".join(out.replace("│", " ").split())
  c.that(rc != 0 and "change rule `tests: must-pass`" in flat and
         "were not run" in flat,
         "with tests: must-pass the CLI's reload, which runs none, is "
         f"refused ({flat[:110]!r})")
  _box(box, "rm", "-f", "/etc/f/change-rules.yaml")

def roles_checks(c, args, url, shots):
  """Whoever is no admin reads the rules and sets their own preferences."""
  accounts = []
  if args.policy_user:
    accounts.append((args.policy_user, pathlib.Path(
        args.policy_password_file).read_text().strip(), "operator"))
  if args.viewer_user:
    accounts.append((args.viewer_user, pathlib.Path(
        args.viewer_password_file).read_text().strip(), "viewer"))
  for user, secret, role in accounts:
    v = Browser(args.chromium)
    try:
      v.size(*DESKTOP)
      _login_as(v, url, user, secret)
      v.goto(url + "/settings")
      c.that(v.js("document.querySelectorAll('#settings [data-rule]')"
                  ".length") == 0 and
             v.js("document.querySelectorAll('#settings [data-rule-value]')"
                  ".length") >= 6,
             f"{role}: the change rules are shown, with no control")
      c.text(v, "an admin sets these", f"{role}: and whose they are is said")
      got = _post(v, "/settings/rules", {"key": "review", "value": "on"})
      c.that(got[0] == 403 and "admin" in got[1],
             f"{role}: a request to set one is refused ({got})")
      # Their own preferences are theirs, on My account.
      v.goto(url + "/account")
      c.that(v.js("document.documentElement.dataset.theme") == "dark",
             f"{role}: the admin's theme is not this user's")
      _choose(v, "pref", "theme", "light")
      _saved(v, "theme", f"{role}: the theme to be saved")
      v.goto(url + "/")
      c.that(v.js("document.documentElement.dataset.theme") == "light",
             f"{role}: a {role} sets their own theme")
      if role == "viewer":
        # A theme this browser chose before the console kept any: it
        # is carried over to the account once, and the browser's own
        # copy is dropped.
        _set_pref(v, url, "theme", "dark")
        _box(args.box, "rm", "-f", f"/var/lib/f/ui/prefs/{user}.json")
        v.js("localStorage.setItem('einheit:theme', 'light')")
        v.goto(url + "/")
        v.wait("document.documentElement.dataset.theme === 'light'",
               "the browser's old theme to be taken over")
        v.pump(0.5)
        rc, kept = _box(args.box, "cat",
                        f"/var/lib/f/ui/prefs/{user}.json")
        c.that(rc == 0 and '"theme": "light"' in kept and
               v.js("localStorage.getItem('einheit:theme')") is None,
               f"{role}: a theme from before is now the account's "
               f"({kept[:60]!r})")
        v.goto(url + "/account")
        v.shot(shots / "account-viewer.png")
        starts = v.js("Array.from(document.querySelector('select[data-pref="
                      "start]').options).map(o => o.textContent)")
        c.that(len(starts) >= 5, f"{role}: and a start page ({starts[:4]})")
      _set_pref(v, url, "theme", "dark")
      c.no_errors(v, f"Settings as {role}")
    finally:
      v.close()
  rc, _ = _box(args.box, "test", "-e", "/etc/f/change-rules.yaml")
  c.that(rc != 0, "and no rule was set by any of it")

# Settings, Updates on a dev box. The box has no apt repository and no
# systemd, so the update itself is the VM's to prove
# (deploy/image/console_vm_scenarios.py update); here the page is shown
# each state f-update writes, through this tree's f-update and f-confd,
# and its buttons are held to what they ask of them. A systemctl shim
# leaves f-update.service unstarted, so a request stays as written.
UPDATE_STATES = {
    "idle": {"phase": "idle", "step": ""},
    "available": {
        "phase": "idle", "step": "",
        "last_check": {"at_s": 0, "ok": True, "error": ""},
        "available": {"version": "0.17.1-1", "size": 12345678,
                      "sha256": "",
                      "changes": "### Added\n\n- **Settings, Updates**: "
                                 "the box updates itself, with a confirm "
                                 "window and the way back.\n\n### Fixed"
                                 "\n\n- a fix worth having"},
        "security": {"unattended_installed": False, "automatic": False,
                     "pending": 3, "last_run": "", "f_excluded": True},
    },
    "progress": {"phase": "applying", "step": "installing 0.17.1-1"},
    "confirm": {"phase": "confirming", "step": ""},
    "rolled-back": {
        "phase": "idle", "step": "",
        "last": {"verb": "rollback", "outcome": "rolled-back", "by": "",
                 "message": "0.17.1-1 was rolled back to 0.17.0-1 (nobody "
                            "confirmed it within 10 minutes); 0 file(s) "
                            "of the configuration put back"}},
}

UPDATE_SYSTEMCTL = """#!/bin/sh
# devbox: f-update.service is not started here; anything else goes to
# the box's systemctl.
for a in "$@"; do
  [ "$a" = f-update.service ] && exit 0
done
# devbox.py puts its service shim (tests/cli/dhcpbox/systemctl, which
# runs f-dnsmasq) in /usr/local/bin: it goes there where it is, so
# that f-confd, which finds this one first, still applies DNS and DHCP.
for s in /usr/local/bin/systemctl /usr/bin/systemctl; do
  [ -x "$s" ] && exec "$s" "$@"
done
exit 1
"""

def _update_state(box, name, now):
  """Write one of UPDATE_STATES as f-update's state in the box."""
  st = json.loads(json.dumps(UPDATE_STATES[name]))
  if name in ("progress", "confirm", "rolled-back"):
    st.update({k: v for k, v in UPDATE_STATES["available"].items()
               if k not in ("phase", "step", "available")})
  if name in ("progress", "confirm"):
    st["available"] = UPDATE_STATES["available"]["available"]
  st = json.loads(json.dumps(st))
  if "last_check" in st:
    st["last_check"]["at_s"] = now - 120
  if "last" in st:
    st["last"]["at_s"] = now - 30
  if name == "confirm":
    st["pending"] = {"from": "0.17.0-1", "to": "0.17.1-1", "by": "demo",
                     "deadline_s": now + 512, "window_s": 600,
                     "installed": True, "checked_s": now - 88}
  text = json.dumps(st)
  r = subprocess.run(
      ["docker", "exec", "-i", box, "sh", "-c",
       "mkdir -p /var/lib/f/update && rm -f /var/lib/f/update/request.json"
       " && cat > /var/lib/f/update/state.json"],
      input=text, text=True, capture_output=True, check=False)
  if r.returncode != 0:
    raise AssertionError(f"state not written: {r.stderr}")

def _update_request(box):
  """What the box's f-update was asked for, or {}."""
  rc, out = _box(box, "cat", "/var/lib/f/update/request.json")
  return json.loads(out) if rc == 0 else {}

def _prepare_update_box(box):
  """This tree's f-update in the box, the systemctl shim, and the
  repository key f-update looks for."""
  tree = pathlib.Path(__file__).resolve().parents[2]
  subprocess.run(["docker", "cp", str(tree / "deploy" / "f_update.py"),
                  f"{box}:/usr/bin/f-update"], check=True,
                 capture_output=True)
  subprocess.run(["docker", "exec", "-i", box, "sh", "-c",
                  "mkdir -p /opt/devbox/bin && cat > /opt/devbox/bin/"
                  "systemctl && chmod 755 /opt/devbox/bin/systemctl "
                  "/usr/bin/f-update && mkdir -p /usr/share/keyrings && "
                  "echo test > /usr/share/keyrings/"
                  "einheit-archive-keyring.asc"],
                 input=UPDATE_SYSTEMCTL, text=True, check=True,
                 capture_output=True)

def run_updates(c, args, url, password):
  """`--only updates`: Settings, Updates in each state, both themes,
  1440 and 390 px; its buttons and the bar of every page."""
  if not args.box:
    c.that(False, "--only updates needs --box, the dev box's container")
    return
  _prepare_update_box(args.box)
  shots = args.shots
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, args.user, password)
    now = int(b.js("Math.floor(Date.now() / 1000)"))

    def look(name, theme):
      for (w, h), size in ((DESKTOP, "1440"), (PHONE, "390")):
        b.size(w, h)
        b.goto(url + "/settings/updates")
        b.wait("document.readyState === 'complete'", "the page")
        problems = b.js(LAYOUT_AUDIT)
        c.that(not problems, f"updates {name} {size} {theme}: the layout "
               f"holds ({problems[:3]})")
        b.shot(shots / f"updates-{name}-{size}-{theme}.png")
      b.size(*DESKTOP)

    for theme in ("dark", "light"):
      _set_pref(b, url, "theme", theme)
      for name in UPDATE_STATES:
        _update_state(args.box, name, now)
        look(name, theme)
    _set_pref(b, url, "theme", "dark")

    print("updates: idle")
    _update_state(args.box, "idle", now)
    b.goto(url + "/settings/updates")
    c.that(b.js("!!document.querySelector('a.c-rail-sub[href=\"/settings/"
                "updates\"]')"), "Updates is under Settings")
    c.that(b.js("document.querySelector('#upd-none').textContent")
           .startswith("Not checked yet"), "idle: not checked yet")
    c.that(b.js("document.querySelector('#upd-version').textContent") != "",
           "the installed version is shown")
    b.js("document.querySelector('#upd-check').click()")
    b.wait("document.querySelector('#upd-state').dataset.phase === "
           "'queued'", "the check to be asked for and shown")
    req = _update_request(args.box)
    c.that(req.get("verb") == "check" and req.get("by") == args.user,
           f"Check asks f-update, in the user's name ({req})")
    c.that(b.js("!!document.querySelector('#upd-progress')"),
           "and the page follows it")

    print("updates: available")
    _update_state(args.box, "available", now)
    b.goto(url + "/settings/updates")
    c.that("0.17.1-1" in b.js("document.querySelector('#upd-new')"
                              ".textContent"), "the new version and its size")
    c.that("Settings, Updates" in b.js(
        "document.querySelector('#upd-changes').textContent"),
        "with what it changes")
    c.that(b.js("document.querySelector('#upd-window').dataset.w") == "int",
           "the window is a typed field")
    b.js("var w = document.querySelector('#upd-window');"
         "w.value = '999'; w.dispatchEvent(new Event('input', "
         "{bubbles: true})); w.dispatchEvent(new Event('blur'));")
    b.js("document.querySelector('#upd-install').click()")
    time.sleep(0.5)
    c.that(b.js("document.querySelector('#upd-window')"
                ".getAttribute('aria-invalid')") == "true",
           "999 minutes is refused where it is typed")
    c.that(not b.js("!!" + OPEN_DIALOG), "before anything is asked")
    c.that(not _update_request(args.box), "and nothing is sent")
    b.js("var w = document.querySelector('#upd-window'); w.value = '15';"
         "w.dispatchEvent(new Event('input', {bubbles: true}));")
    b.js("document.querySelector('#upd-install').click()")
    _dialog(b, c, "Install 0.17.1-1?", shots / "updates-install-ask")
    b.js(OPEN_DIALOG + ".querySelector('[data-dialog=\"ok\"]').click()")
    b.wait("document.querySelector('#upd-state').dataset.phase === "
           "'queued'", "the install to be asked for")
    req = _update_request(args.box)
    c.that(req.get("verb") == "apply" and req.get("version") == "0.17.1-1"
           and req.get("window") == 15,
           f"Install asks for that version with a 15 minute window ({req})")

    print("updates: in progress")
    _update_state(args.box, "progress", now)
    b.goto(url + "/settings/updates")
    c.that(b.js("document.querySelector('[data-step=\"Install\"]')"
                ".dataset.state") == "wait", "the step in hand is Install")
    c.that(b.js("document.querySelector('[data-step=\"Backup\"]')"
                ".dataset.state") == "done", "Backup is done")
    c.that(b.js("document.querySelector('#upd-install').disabled"),
           "and nothing else can be started")

    print("updates: the confirm window")
    _update_state(args.box, "confirm", now)
    time.sleep(1.2)
    b.goto(url + "/")
    c.that("goes back to 0.17.0-1" in b.js(
        "document.querySelector('.c-pending-text').textContent") and
        not b.js("document.querySelector('.c-pending').hidden"),
        "every page's bar says an update waits")
    c.that(b.js("!!document.querySelector('.c-pending [data-post=\"/settings/"
                "updates/confirm\"]')"), "with its Confirm")
    b.goto(url + "/settings/updates")
    left = b.js("document.querySelector('#upd-left').textContent")
    time.sleep(2.2)
    c.that(left != b.js("document.querySelector('#upd-left').textContent"),
           f"the countdown counts ({left})")
    b.js("document.querySelector('#upd-confirm-btn').click()")
    time.sleep(1.5)
    req = _update_request(args.box)
    c.that(req.get("verb") == "confirm", f"Confirm asks f-update ({req})")
    _update_state(args.box, "confirm", now)
    b.goto(url + "/settings/updates")
    b.js("document.querySelector('#upd-rollback-btn').click()")
    _dialog(b, c, "Go back to 0.17.0-1 now?")
    b.js(OPEN_DIALOG + ".querySelector('[data-dialog=\"ok\"]').click()")
    time.sleep(1.5)
    c.that(_update_request(args.box).get("verb") == "rollback",
           "Roll back asks f-update")

    print("updates: rolled back")
    _update_state(args.box, "rolled-back", now)
    b.goto(url + "/settings/updates")
    c.that(b.js("document.querySelector('#upd-last').dataset.outcome") ==
           "rolled-back", "a rollback is said, with why")
    c.no_errors(b, "Settings, Updates")
  finally:
    b.close()
  _update_state(args.box, "idle", now)

# -- Settings: key/value grids and history tables --------------------------

# What a key/value grid and a table of rows may never do, measured on the
# page: every value of a grid starts on one column; no label wraps; no
# value runs out of its box; a token (a state word, a moment, a version)
# is never cut by its cell; and the rows of a history table are one line
# each, in the columns the header gives. Returns sentences, empty when
# it holds.
GRID_AUDIT = r"""
(() => {
  const bad = [];
  const shown = (el) => {
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const name = (el) => (el.closest('[id]') || {}).id || el.className;
  for (const dl of document.querySelectorAll('dl.c-kvs')) {
    if (!shown(dl)) continue;
    const lefts = new Set();
    for (const kv of dl.querySelectorAll(':scope > .c-kv')) {
      const dt = kv.querySelector('dt'), dd = kv.querySelector('dd');
      if (!dt || !dd) continue;
      // The room a value has: from where it starts to the row's end.
      const room = kv.getBoundingClientRect().right -
                   dd.getBoundingClientRect().left;
      if (shown(dt) && room < 48) {
        bad.push(name(dl) + ': the value of "' + dt.textContent +
                 '" has no room (' + Math.round(room) + 'px)');
        continue;
      }
      if (!shown(dd)) continue;
      lefts.add(Math.round(dd.getBoundingClientRect().left));
      const line = parseFloat(getComputedStyle(dt).lineHeight) || 16;
      if (dt.getBoundingClientRect().height > line * 1.6) {
        bad.push(name(dl) + ': the label "' + dt.textContent +
                 '" wraps');
      }
      if (dd.scrollWidth > dd.clientWidth + 1) {
        bad.push(name(dl) + ': the value of "' + dt.textContent +
                 '" runs out of its box (' + dd.scrollWidth + ' in ' +
                 dd.clientWidth + ')');
      }
      // A value is a value: one or two lines, never a paragraph.
      const ddLine = parseFloat(getComputedStyle(dd).lineHeight) || 18;
      if (dd.getBoundingClientRect().height > ddLine * 2.6) {
        bad.push(name(dl) + ': the value of "' + dt.textContent +
                 '" is ' + Math.round(dd.getBoundingClientRect().height) +
                 'px tall: a paragraph, not a value');
      }
    }
    if (lefts.size > 1) {
      bad.push(name(dl) + ': its values start at ' +
               [...lefts].join(', ') + ', not on one column');
    }
  }
  for (const td of document.querySelectorAll(
           '.c-table td .c-word, .c-table td time, .c-table td.c-mono, '
           + '.c-table td .c-ibtn')) {
    const cell = td.closest('td');
    // A clamped sentence ends in "more" on purpose; what it cuts is
    // in the popover.
    if (!shown(cell) || td.closest('.c-clamp1, .c-pop')) continue;
    const r = td.getBoundingClientRect(), c = cell.getBoundingClientRect();
    if (td.tagName === 'TD') {
      if (td.scrollWidth > td.clientWidth + 1) {
        bad.push(name(cell) + ': "' + td.textContent + '" is cut by its ' +
                 'cell');
      }
    } else if (r.right > c.right + 1) {
      bad.push(name(cell) + ': "' + td.textContent + '" runs out of its ' +
               'cell');
    }
  }
  for (const table of document.querySelectorAll(
           '#upd-history-table, #backup-table, #hist-table')) {
    if (!shown(table)) continue;
    const heads = [...table.querySelectorAll('thead th')].map(
        (th) => Math.round(th.getBoundingClientRect().left));
    if (!table.querySelector('colgroup')) {
      bad.push(table.id + ' has no fixed columns');
    }
    for (const tr of table.querySelectorAll('tbody tr')) {
      const cells = [...tr.children];
      if (cells.length !== heads.length) {
        bad.push(table.id + ': a row of ' + cells.length + ' cells under ' +
                 heads.length + ' headings');
        continue;
      }
      cells.forEach((td, i) => {
        if (Math.abs(td.getBoundingClientRect().left - heads[i]) > 1) {
          bad.push(table.id + ': a cell out of its column');
        }
      });
      const h = tr.getBoundingClientRect().height;
      const want = parseFloat(getComputedStyle(document.documentElement)
                              .getPropertyValue('--c-row-h')) || 40;
      // Rows of buttons are as tall as a finger needs; a row of text
      // is one line.
      if (!tr.querySelector('.c-ibtn') && h > want + 2) {
        bad.push(table.id + ': a row ' + Math.round(h) + 'px tall, not ' +
                 'one line of ' + want);
      }
    }
  }
  return bad;
})()
"""

def _settings_history(box, now):
  """f-update's history as a box that lived through updates has it:
  long apt errors, a refusal with code in it, a rollback with a moment
  in it, and a long user name."""
  rows = [
      (now - 86400 * 3, "check", "failed", "admin",
       "apt-get update of f's source failed: E: Failed to fetch "
       "https://einheit.dev/repo/dists/stable/InRelease  Could not "
       "resolve 'einheit.dev'\nE: Some index files failed to download.",
       ""),
      (now - 86400 * 2, "apply", "installed", "admin",
       "0.17.1-1 is installed and the box is healthy; it goes back to "
       "0.17.0-1 at 2026-12-06T14:15:00Z unless confirmed", "0.17.1-1"),
      (now - 86400 * 2 + 900, "rollback", "rolled-back", "",
       "0.17.1-1 was rolled back to 0.17.0-1 (nobody confirmed it within "
       "10 minutes); 3 file(s) of the configuration put back",
       "0.17.0~rc1+deb13u1-1"),
      (now - 86400, "apply", "refused", "administrator-with-a-long-name",
       "not now: a network change (revision 42) is waiting to be "
       "confirmed: confirm it or roll it back first (`einheit-f confirm "
       "system` or `einheit-f rollback system`)", ""),
      (now - 600, "check", "ok", "admin",
       "0.18.0~rc1-1 is available (0.17.1-1 is installed)", "0.18.0~rc1-1"),
  ]
  text = "".join(json.dumps({"at_s": at, "verb": v, "outcome": o, "by": by,
                             "message": m, "version": ver}) + "\n"
                 for at, v, o, by, m, ver in rows)
  subprocess.run(["docker", "exec", "-i", box, "sh", "-c",
                  "mkdir -p /var/lib/f/update && cat > "
                  "/var/lib/f/update/history.jsonl"],
                 input=text, text=True, check=True, capture_output=True)

def settings_look_checks(b, c, url, box, shots):
  """Settings, Settings, Updates and Settings, Backup at 1440 and 390,
  dark and light, both densities: the grids align, no value runs out,
  the history is a table of one-line rows."""
  now = int(b.js("Math.floor(Date.now() / 1000)"))
  _prepare_update_box(box)
  _update_state(box, "available", now)
  _settings_history(box, now)
  for theme in ("dark", "light"):
    for density in ("comfortable", "compact"):
      _set_pref(b, url, "theme", theme)
      _set_pref(b, url, "density", density)
      for (w, h), size in ((DESKTOP, "1440"), (PHONE, "390")):
        b.size(w, h)
        for path in ("/settings", "/settings/updates", "/settings/backup"):
          b.goto(url + path)
          b.wait("document.readyState === 'complete'", path)
          time.sleep(0.3)
          where = f"{path} {size} {theme} {density}"
          bad = b.js(GRID_AUDIT)
          c.that(not bad, f"{where}: grids and tables hold ({bad[:3]})")
          layout = b.js(LAYOUT_AUDIT)
          c.that(not layout, f"{where}: the layout holds ({layout[:3]})")
          b.shot(shots / (path.strip("/").replace("/", "-") +
                          f"-{size}-{theme}-{density}.png"))
  b.size(*DESKTOP)
  _set_pref(b, url, "theme", "dark")
  _set_pref(b, url, "density", "comfortable")
  b.goto(url + "/settings/updates")
  c.that(b.js("document.querySelectorAll('#upd-history-table tbody tr')"
              ".length") == 5, "the history has its five rows")
  c.that(b.js("!!document.querySelector('#upd-history-table time[data-ts]"
              "[data-ts=\"' + Date.parse('2026-12-06T14:15:00Z') / 1000 + "
              "'\"]')"), "a moment inside a message is written as a time")
  more = b.js("[...document.querySelectorAll('#upd-history-table "
              "[popovertarget]')].length")
  c.that(more >= 3, f"long details are behind more ({more})")
  b.js("[...document.querySelectorAll('#upd-history-table "
       "[popovertarget]')].pop().click()")
  c.that(b.js("!!document.querySelector('#upd-history-table .c-pop"
              ":popover-open')"), "more opens the whole message")
  c.that("Could not resolve" in b.js(
      "document.querySelector('#upd-history-table .c-pop:popover-open')"
      ".textContent"), "with all of it")
  c.no_errors(b, "Settings look")
  _update_state(box, "idle", now)

# -- Settings, Backup: the backups the box keeps -------------------------

BACKUP_SYSTEMCTL = """#!/bin/sh
# devbox: f-update's and f-backup's units are not started here; anything
# else goes to the box's systemctl.
for a in "$@"; do
  case "$a" in f-update.service|f-backup*) exit 0 ;; esac
done
# devbox.py puts its service shim (tests/cli/dhcpbox/systemctl, which
# runs f-dnsmasq) in /usr/local/bin: it goes there where it is, so
# that f-confd, which finds this one first, still applies DNS and DHCP.
for s in /usr/local/bin/systemctl /usr/bin/systemctl; do
  [ -x "$s" ] && exec "$s" "$@"
done
exit 1
"""

def _prepare_backup_box(box):
  """This tree's f-backup in the box with an empty store."""
  tree = pathlib.Path(__file__).resolve().parents[2]
  subprocess.run(["docker", "cp", str(tree / "deploy" / "f_backup.py"),
                  f"{box}:/usr/bin/f-backup"], check=True,
                 capture_output=True)
  subprocess.run(["docker", "exec", "-i", box, "sh", "-c",
                  "mkdir -p /opt/devbox/bin && cat > /opt/devbox/bin/"
                  "systemctl && chmod 755 /opt/devbox/bin/systemctl "
                  "/usr/bin/f-backup && rm -rf /var/lib/f/backups "
                  "/etc/f/backup.yaml"],
                 input=BACKUP_SYSTEMCTL, text=True, check=True,
                 capture_output=True)

def _stored(box):
  """What the box's store holds: f-backup's status."""
  r = subprocess.run(["docker", "exec", box, "f-backup", "status"],
                     capture_output=True, text=True, timeout=60,
                     check=False)
  return json.loads(r.stdout) if r.returncode == 0 else {}

def backups_checks(b, c, url, box, shots):
  """As the admin: back up now, the list, the schedule form and its
  refusals, a download, a restore into the candidates, a delete."""
  _prepare_backup_box(box)
  b.goto(url + "/settings/backup")
  c.that(b.js("!!document.querySelector('#backup-stored .c-empty')"),
         "an empty store says so")
  b.js("document.querySelector('#backup-now').click()")
  b.wait("document.querySelectorAll('#backup-table tbody tr').length === 1",
         "the backup to be listed", seconds=20)
  st = _stored(box)
  c.that(len(st.get("backups", [])) == 1 and
         st["backups"][0]["trigger"] == "manual" and
         st["backups"][0]["by"], f"Back up now took one, in the admin's "
         f"name ({st.get('backups')})")
  _, mode = _box(box, "stat", "-c", "%a %U", "/var/lib/f/backups")
  c.that(mode.strip() == "700 root", f"the store is root's alone ({mode})")
  ident = st["backups"][0]["id"]
  got = b.js("fetch('/settings/backup/stored/" + ident + "/download', "
             "{credentials: 'same-origin'}).then(r => r.text().then(t => "
             "[r.status, r.headers.get('Content-Disposition') || '', t]))")
  c.that(got[0] == 200 and got[1].endswith(f'-{ident}.f-backup"') and
         got[2].startswith("# f appliance configuration backup."),
         f"Download gives the document ({got[0]}, {got[1]})")
  b.goto(url + "/changes/log")
  c.that("backup downloaded" in b.js("document.body.textContent"),
         "the download is on the change record")
  # The schedule: a refusal where it is typed, then saved.
  b.goto(url + "/settings/backup")
  b.js("document.querySelector('#backup-mode [data-value=\"weekly\"]')"
       ".click()")
  c.that(not b.js("document.querySelector('[data-when=\"weekly\"]')"
                  ".hidden"), "weekly asks for a day")
  b.js("var k = document.querySelector('#backup-keep-last'); k.value = "
       "'5000'; k.dispatchEvent(new Event('input', {bubbles: true}));")
  b.js("document.querySelector('#backup-schedule-save').click()")
  time.sleep(0.5)
  c.that(b.js("document.querySelector('#backup-keep-last')"
              ".getAttribute('aria-invalid')") == "true",
         "5000 backups is refused where it is typed")
  c.that(_stored(box)["config"]["schedule"] == "off",
         "and nothing is sent")
  b.js("var k = document.querySelector('#backup-keep-last'); k.value = "
       "'7'; k.dispatchEvent(new Event('input', {bubbles: true}));"
       "document.querySelector('#backup-at').value = '04:45';"
       "document.querySelector('#backup-day').value = 'tue';")
  b.js("document.querySelector('#backup-schedule-save').click()")
  b.wait("document.querySelector('#backup-schedule-words') && "
         "document.querySelector('#backup-schedule-words').textContent"
         ".includes('Tuesday')", "the schedule to be saved", seconds=15)
  cfg = _stored(box)["config"]
  c.that((cfg["schedule"], cfg["at"], cfg["day"], cfg["keep_last"]) ==
         ("weekly", "04:45", "tue", 7), f"the schedule is kept ({cfg})")
  # A restore from the store: checked, staged into the candidates.
  b.js("document.querySelector('[data-restore=\"" + ident + "\"]').click()")
  b.wait("!document.querySelector('#restore-plan').hidden",
         "the stored backup to be checked", seconds=15)
  c.that(b.js("!document.querySelector('#restore-stage').disabled"),
         "it fits this box")
  b.shot(shots / "backup-restore-plan.png")
  b.js("document.querySelector('#restore-stage').click()")
  _dialog(b, c, "Stage this backup?")
  b.js(OPEN_DIALOG + ".querySelector('[data-dialog=\"ok\"]').click()")
  b.wait("!document.querySelector('#restore-staged').hidden",
         "the stage to be said", seconds=15)
  said = b.js("document.querySelector('#restore-staged').textContent")
  c.that("Nothing was applied" in said, f"staged, nothing applied ({said})")
  # A delete asks first.
  b.goto(url + "/settings/backup")
  b.js("document.querySelector('[data-post$=\"" + ident + "/delete\"]')"
       ".click()")
  _dialog(b, c, "Delete this backup?")
  b.js(OPEN_DIALOG + ".querySelector('[data-dialog=\"ok\"]').click()")
  b.wait("!document.querySelector('[data-backup=\"" + ident + "\"]')",
         "the backup to go", seconds=15)
  c.that(not _stored(box)["backups"], "the delete removed it")
  c.no_errors(b, "Settings, Backup")

def backups_role_checks(c, args, url, box):
  """An operator takes and downloads and nothing more; a viewer only
  reads the list. The server refuses what the page does not offer."""
  _box(box, "f-backup", "take")
  ident = _stored(box)["backups"][0]["id"]
  for user, pwfile, role in ((args.policy_user, args.policy_password_file,
                              "operator"),
                             (args.viewer_user, args.viewer_password_file,
                              "viewer")):
    if not user:
      continue
    b = Browser(args.chromium)
    try:
      b.size(*DESKTOP)
      _login_as(b, url, user, pathlib.Path(pwfile).read_text().strip())
      b.goto(url + "/settings/backup")
      offered = b.js("[!!document.querySelector('#backup-now'), "
                     "!!document.querySelector('[data-restore]'), "
                     "!!document.querySelector('#backup-schedule'), "
                     "!!document.querySelector('a[href$=\"/download\"]')]")
      want = [role == "operator", False, False, role == "operator"]
      c.that(offered == want, f"{role}: offered {offered}, want {want}")
      for path, body, code in (
          ("/settings/backup/schedule", {"mode": "off"}, 403),
          (f"/settings/backup/stored/{ident}/restore", {}, 403),
          (f"/settings/backup/stored/{ident}/delete", {}, 403),
          ("/settings/backup/now", {}, 200 if role == "operator" else 403)):
        got = _post(b, path, body)
        c.that(got[0] == code, f"{role}: {path} answers {got[0]}, want "
               f"{code}")
      got = b.js("fetch('/settings/backup/stored/" + ident + "/download', "
                 "{credentials: 'same-origin'}).then(r => r.status)")
      _forget(b, f"/settings/backup/stored/{ident}/download")
      c.that(got == (200 if role == "operator" else 403),
             f"{role}: a download answers {got}")
      c.no_errors(b, f"Settings, Backup as {role}")
    finally:
      b.close()

def run_backups(c, args, url, password):
  """`--only backups`: the stored backups as the admin, then the roles."""
  if not args.box:
    c.that(False, "--only backups needs --box, the dev box's container")
    return
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, args.user, password)
    backups_checks(b, c, url, args.box, args.shots)
  finally:
    b.close()
  backups_role_checks(c, args, url, args.box)

# -- Settings, History: the configuration in git -----------------------

def _prepare_history_box(box):
  """git and ssh in the box (the package recommends them), this tree's
  f-history, and a history of three commits by three authors."""
  tree = pathlib.Path(__file__).resolve().parents[2]
  r = subprocess.run(["docker", "exec", box, "sh", "-c",
                      "command -v git >/dev/null && command -v ssh-keygen "
                      ">/dev/null || (apt-get update -q >/dev/null && "
                      "DEBIAN_FRONTEND=noninteractive apt-get install -y -q "
                      "git openssh-client >/dev/null)"],
                     capture_output=True, text=True, timeout=600,
                     check=False)
  if r.returncode != 0:
    raise AssertionError(f"git could not be installed: {r.stderr[-300:]}")
  subprocess.run(["docker", "cp", str(tree / "deploy" / "f_history.py"),
                  f"{box}:/usr/bin/f-history"], check=True,
                 capture_output=True)
  script = """
set -e
export PATH=/opt/devbox/bin:$PATH
chmod 755 /usr/bin/f-history
rm -rf /var/lib/f/config.git /var/lib/f/history /etc/f/history.yaml
cp /etc/f/rules.fw /tmp/rules.keep
f-history record >/dev/null
printf '# for the history check\n' >> /etc/f/rules.fw
mkdir -p /var/lib/f/history
f-history record >/dev/null
cp /tmp/rules.keep /etc/f/rules.fw
f-history record >/dev/null
"""
  subprocess.run(["docker", "exec", "-i", box, "sh", "-c", script],
                 input="", text=True, check=True, capture_output=True,
                 timeout=120)

# A change long enough that its diff is taller than any window.
LONG_CHANGE_LINES = 84
# Where the box's f-history is, when it has one.
F_HISTORY = "/usr/bin/f-history"

def _apply_policy_text(b, c, url, text, comment, what):
  """Put `text` in the caller's policy candidate, apply it with a five
  minute window and confirm it; returns the change's number."""
  _post(b, "/changes/discard", {"group": ""})
  got = _post(b, "/policy/editor/save", {"text": text})
  c.that(got[0] == 200, f"{what}: the policy candidate took it ({got})")
  state = _changes_apply(b, c, url, 5, comment=comment,
                         reason="the e2e run checks the history's layout",
                         what=what)
  _changes_end(b, c, url, "confirm", what)
  return state.get("live", 0)

def long_change_checks(b, c, url, box, shots):
  """A change of more than eighty lines in History, at every window
  size: its diff scrolls in the panel and nothing is cut off, and the
  facts above it wrap as whole words. Measured with f-history put
  aside, so the Commit fact is its longest sentence (the box keeps no
  history in git), which once broke the word "change"."""
  _, before = _box(box, "cat", "/etc/f/rules.fw", check=True)
  _box(box, "sh", "-c", f"[ ! -e {F_HISTORY} ] || mv {F_HISTORY} "
       f"{F_HISTORY}.e2e-aside", check=True)
  extra = "".join(f"# a long change for the history's layout, line {i}\n"
                  for i in range(1, LONG_CHANGE_LINES + 1))
  n = _apply_policy_text(b, c, url, before.rstrip("\n") + "\n" + extra,
                         "a long change", "long change")
  c.that(n, f"long change: it has a number ({n!r})")
  try:
    for name, w, h, scale in LAYOUTS:
      b.size(w, h, scale)
      b.goto(url + f"/changes/history/{n}")
      b.wait("!!document.querySelector('.chg-commit .chg-cscroll')",
             "the long change's page")
      b.pump(0.6)
      rows = b.js("document.querySelectorAll('.chg-commit "
                  ".chg-view[data-v=\"inline\"] .c-diff-row"
                  "[data-kind=\"add\"]').length")
      c.that(rows >= LONG_CHANGE_LINES,
             f"long change at {name}: all its lines are there ({rows})")
      b.shot(shots / f"history-long-{name}.png")
      fact = b.js("document.querySelector('#chg-cmeta dd').textContent")
      c.that("keeps no history in git" in fact,
             f"long change at {name}: the Commit fact is its longest "
             f"({fact!r})")
      bad = b.js(LAYOUT_AUDIT)
      c.that(not bad, f"long change at {name}: the page holds ({bad[:3]})")
      bad = b.js(META_AUDIT)
      c.that(not bad, f"long change at {name}: its facts wrap as whole "
             f"words ({bad[:3]})")
      # The last line can be scrolled to and is then inside the panel.
      seen = b.js(
          "(() => { const s = document.querySelector('.chg-cscroll');"
          "s.scrollTop = s.scrollHeight; const rows = s.querySelectorAll("
          "'.chg-view[data-v=\"inline\"] .c-diff-row');"
          "const r = rows[rows.length - 1].getBoundingClientRect();"
          "const p = document.querySelector('.chg-commit')"
          ".getBoundingClientRect();"
          "return s.scrollHeight > s.clientHeight && r.bottom <= p.bottom + 1"
          " && r.top >= p.top - 1; })()")
      c.that(seen, f"long change at {name}: the diff scrolls to its last "
             f"line")
  finally:
    b.size(*DESKTOP)
    _apply_policy_text(b, c, url, before, "the policy as it was",
                       "long change undone")
    _box(box, "sh", "-c", f"[ ! -e {F_HISTORY}.e2e-aside ] || mv "
         f"{F_HISTORY}.e2e-aside {F_HISTORY}", check=True)
  c.that(_box(box, "cat", "/etc/f/rules.fw", check=True)[1] == before,
         "long change: the policy is as it was")
  c.no_errors(b, "long change")

def history_checks(b, c, url, box, shots):
  """As the admin: the log, a commit's diff, the remote with its key,
  a restore into the candidates; the page measured as Settings is."""
  _prepare_history_box(box)
  b.goto(url + "/settings/history")
  c.that(b.js("location.pathname") == "/changes/history",
         "Settings, History is the Changes area's History now")
  c.that(b.js("!!document.querySelector('a.c-rail-sub[href=\"/changes/"
              "history\"]')"), "History is under Changes")
  # A commit that records a change of the console's is listed as that
  # change, under its number and with its commit's short hash.
  c.that(b.js("document.querySelectorAll('.chg-hli .chg-sha').length")
         >= 3, "the commits are in the area's History")
  b.goto(url + "/changes/remote")
  rows = b.js("document.querySelectorAll('#hist-table tbody tr').length")
  c.that(rows == 3, f"three commits are listed ({rows})")
  for theme in ("dark", "light"):
    for (w, h), size in ((DESKTOP, "1440"), (PHONE, "390")):
      _set_pref(b, url, "theme", theme)
      b.size(w, h)
      b.goto(url + "/changes/remote")
      bad = b.js(GRID_AUDIT) + b.js(LAYOUT_AUDIT)
      c.that(not bad, f"history {size} {theme}: the page holds ({bad[:3]})")
      b.shot(shots / f"settings-history-{size}-{theme}.png")
  b.size(*DESKTOP)
  _set_pref(b, url, "theme", "dark")
  b.goto(url + "/changes/remote")
  b.js("document.querySelector('#hist-table a[href^=\"/settings/history/"
       "\"]').click()")
  b.wait("location.pathname.startsWith('/changes/history/') && "
         "!!document.querySelector('.chg-commit')", "the commit's page")
  c.that(b.js("!!document.querySelector('.chg-commit .c-diff-row"
              "[data-kind=\"del\"], .chg-commit .c-diff-row"
              "[data-kind=\"add\"]')"),
         "the commit shows its diff")
  b.shot(shots / "settings-history-commit.png")
  # The remote: refused where it is not SSH, then the key is shown.
  b.goto(url + "/changes/remote")
  got = _post(b, "/settings/history/remote",
              {"url": "https://example.com/c.git", "branch": "gw1"})
  c.that(got[0] != 200 and "HTTPS remote is not supported" in got[1],
         f"an HTTPS remote is refused, and says why ({got})")
  got = _post(b, "/settings/history/remote",
              {"url": "ssh://git@192.0.2.1:2222/srv/git/c.git",
               "branch": "gw1"})
  c.that(got[0] == 200, f"an SSH remote is kept ({got})")
  b.goto(url + "/changes/remote")
  c.that(b.js("document.querySelector('#hist-key').value")
         .startswith("ssh-ed25519 "), "the deploy key is shown to copy")
  # A restore of the oldest commit: staged, nothing applied.
  # The middle commit: the policy with the line the others have not.
  oldest = b.js("document.querySelectorAll('#hist-table tbody tr')[1]"
                ".dataset.commit")
  b.js("document.querySelector('[data-post=\"/settings/history/" + oldest +
       "/restore\"]').click()")
  _dialog(b, c, "Restore this version?", shots / "settings-history-restore")
  b.js(OPEN_DIALOG + ".querySelector('[data-dialog=\"ok\"]').click()")
  time.sleep(2)
  c.that(b.js("location.pathname") == "/changes/pending",
         "the restore leads to Changes, Pending, with what it staged")
  c.that("for the history check" not in _box(box, "cat",
                                             "/etc/f/rules.fw")[1],
         "and nothing is applied")
  b.goto(url + "/changes/pending")
  c.that("for the history check" in _changes_diff(b),
         "Changes shows the restored version")
  _post(b, "/settings/history/remote-clear", {})
  _post(b, "/changes/discard", {"group": ""})
  c.no_errors(b, "Settings, History")

def history_role_checks(c, args, url):
  """A viewer reads the history and is refused the rest."""
  if not args.viewer_user:
    return
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, args.viewer_user,
              pathlib.Path(args.viewer_password_file).read_text().strip())
    b.goto(url + "/changes/remote")
    c.that(b.js("!!document.querySelector('#hist-table')") and
           not b.js("!!document.querySelector('.c-main [data-post]')"),
           "a viewer reads the history and is offered nothing")
    commit = b.js("document.querySelector('#hist-table tbody tr')"
                  ".dataset.commit")
    b.goto(url + "/changes/history")
    c.that(not b.js("!!document.querySelector('#chg-restore')"),
           "and the area's History offers a viewer no restore")
    for path in ("/settings/history/push", "/settings/history/remote",
                 f"/settings/history/{commit}/restore"):
      got = _post(b, path, {"url": "ssh://git@h/x.git"})
      c.that(got[0] == 403, f"a viewer: {path} answers {got[0]}")
    c.no_errors(b, "Settings, History as a viewer")
  finally:
    b.close()

def run_history(c, args, url, password):
  """`--only history`."""
  if not args.box:
    c.that(False, "--only history needs --box")
    return
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, args.user, password)
    long_change_checks(b, c, url, args.box, args.shots)
    history_checks(b, c, url, args.box, args.shots)
  finally:
    b.close()
  history_role_checks(c, args, url)

def run_settings_look(c, args, url, password):
  """`--only settings-look`: the grids and tables of Settings."""
  if not args.box:
    c.that(False, "--only settings-look needs --box")
    return
  _prepare_backup_box(args.box)
  _box(args.box, "f-backup", "take")
  _box(args.box, "f-backup", "take", "--trigger", "schedule")
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, args.user, password)
    settings_look_checks(b, c, url, args.box, args.shots)
  finally:
    b.close()

def run_settings(c, args, url, password):
  """Settings, as the admin account, in a browser of its own."""
  if not args.box:
    c.that(False, "--only settings needs --box, the container the console "
                  "runs in: the CLI's half of the checks runs there")
    return
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, args.user, password)
    role = b.js("document.querySelector('#c-user-menu .c-muted')"
                ".textContent")
    if role != "admin":
      c.that(False, f"--user is an admin, for the change rules ({role})")
      return
    _reset_settings(b, url, args.box)
    try:
      steps = [
          ("settings: the page",
           lambda: settings_page_checks(b, c, url, args.shots)),
          ("settings: theme and rows",
           lambda: theme_checks(b, c, args, url, password)),
          ("settings: times and the start page",
           lambda: time_and_start_checks(b, c, args, url, password)),
          ("settings: the editor, with Vim keys",
           lambda: editor_pref_checks(b, c, url, args.shots)),
          ("settings: change rules, in the console and at the CLI",
           lambda: rules_checks(b, c, args, url, args.shots)),
      ]
      for name, step in steps:
        print(name)
        step()
        c.no_errors(b, name)
      print("settings: an operator and a viewer")
      roles_checks(c, args, url, args.shots)
    except Interfered as e:
      c.that(False, f"STOPPED, not a fault of the dashboard: {e}")
    finally:
      _reset_settings(b, url, args.box)
  finally:
    b.close()

# What a box's feature switches leave of the console: the navigation
# entries that are there and those that are not, pages that do not
# exist, POSTs that are refused, and ids no page may contain.
FEATURE_BOXES = {
    "host": {
        # A host firewall keeps the policy, the tables and its zones,
        # and with the zones a system document to review: what goes is
        # addressing a port, VLANs, and the hints for both.
        "nav": ["Rules", "Tables", "Editor", "Loaded", "Interfaces",
                "Zones", "Pending", "History"],
        # A host serves no DHCP: the page goes with the feature, and it
        # has no terminal (web-terminal is the appliance's).
        "no_nav": ["DHCP"],
        "gone": ["/network/dhcp", "/terminal", "/terminal/sessions"],
        "no_stream": ["/terminal/stream"],
        "served": ["/policy/rules", "/policy/tables", "/network/interfaces",
                   "/changes/pending"],
        "refused": [("/network/edit", {"op": "address", "iface": "lan0",
                                       "address": "10.9.0.1/24"}),
                    ("/network/edit", {"op": "vlan", "parent": "lan0",
                                       "id": "7"})],
        "detail_gone": ["#detail-address", "#detail-vlan",
                        "#detail-not-here"],
        "profile": "host",
    },
    "dhcp-off": {
        # DHCP alone turned off: the page, its routes and its edits go,
        # and nothing else does.
        "nav": ["Rules", "Tables", "Interfaces", "Zones", "Pending"],
        "no_nav": ["DHCP", "Leases"],
        "gone": ["/network/dhcp", "/traffic/leases", "/traffic/leases/rows",
                 "/traffic/leases/inspect", "/traffic/leases/history"],
        "no_stream": ["/traffic/leases/events"],
        "served": ["/network/interfaces", "/changes/pending"],
        "refused": [("/network/edit", {"op": "dhcp", "zone": "lan",
                                       "ranges": "10.9.0.100-10.9.0.200"}),
                    ("/network/edit", {"op": "dhcp_off", "zone": "lan"}),
                    ("/network/edit", {"op": "reservation",
                                       "mac": "52:54:00:f1:00:aa",
                                       "address": "10.9.0.60"}),
                    ("/network/edit", {"op": "reservation_off",
                                       "mac": "52:54:00:f1:00:aa"})],
        "detail_gone": [],
        "profile": "appliance",
    },
    "services-off": {
        # DNS, NTP, log forwarding and port forwards turned off, each a
        # page: every one of them goes, with its routes and its edits,
        # and what has no switch of its own (routes, the backup) stays.
        "nav": ["Rules", "Tables", "Interfaces", "DHCP", "Routes",
                "Pending", "Backup"],
        "no_nav": ["DNS", "NTP", "Logging", "Forwards"],
        "gone": ["/network/dns", "/network/ntp", "/network/ntp/clock",
                 "/network/logging", "/policy/forwards"],
        "served": ["/network/routes", "/network/dhcp", "/settings/backup",
                   "/policy/rules"],
        "refused": [("/network/edit", {"op": "dns", "zone": "lan",
                                       "upstreams": "9.9.9.9"}),
                    ("/network/edit", {"op": "dns_off", "zone": "lan"}),
                    ("/network/edit", {"op": "dns_host", "name": "nas",
                                       "address": "10.9.0.7"}),
                    ("/network/edit", {"op": "dns_host_off",
                                       "name": "nas"}),
                    ("/network/edit", {"op": "ntp", "zone": "lan",
                                       "upstreams": "pool.ntp.org"}),
                    ("/network/edit", {"op": "ntp_off", "zone": "lan"}),
                    ("/network/edit", {"op": "log_remote",
                                       "host": "192.0.2.5"}),
                    ("/network/edit", {"op": "log_remote_off",
                                       "host": "192.0.2.5"}),
                    ("/network/logging/test", {}),
                    ("/policy/forwards/edit",
                     {"op": "set", "zone": "wan", "proto": "tcp",
                      "port": "80", "target": "10.9.0.20"})],
        "detail_gone": [],
        "profile": "appliance",
    },
    "policy-edit-off": {
        # The Changes area stays for the system configuration's groups.
        "nav": ["Tables", "Loaded", "Counters", "Interfaces", "Pending"],
        "no_nav": ["Rules", "Forwards", "Editor"],
        "gone": ["/policy/rules", "/policy/forwards", "/policy/editor",
                 "/policy/review", "/policy/changes", "/policy/vocab.json"],
        "served": ["/policy", "/counters", "/policy/tables"],
        "refused": [("/policy/rules/edit", {"op": "add", "zone": "wan",
                                            "action": "allow"}),
                    ("/policy/forwards/edit",
                     {"op": "set", "zone": "wan", "proto": "tcp",
                      "port": "80", "target": "10.9.0.20"}),
                    ("/policy/apply", {"minutes": "1"}),
                    ("/policy/editor/save", {"text": "x"}),
                    ("/network/edit", {"op": "vlan", "parent": "lan0",
                                       "id": "7"})],
        "detail_gone": ["#detail-zone", "#detail-vlan"],
        "profile": "appliance",
    },
}

def features_checks(b, c, url, box, shots):
  """A box with features turned off: nothing of them is in the console,
  and the server refuses them whatever the page shows."""
  want = FEATURE_BOXES[box]
  b.size(*DESKTOP)
  b.goto(url + "/")
  nav = b.js("Array.from(document.querySelectorAll('.c-rail-sub'))"
             ".map(a => a.firstElementChild.textContent.trim())")
  for label in want["nav"]:
    c.that(label in nav, f"{box}: {label} is in the navigation ({nav})")
  for label in want["no_nav"]:
    c.that(label not in nav,
           f"{box}: {label} is not in the navigation ({nav})")
  # "Go to a page" offers what the navigation has, and nothing else.
  for label in want["no_nav"]:
    b.js("var i = document.querySelector('[data-cmd]'); i.focus();"
         f"i.value = {label!r};"
         "i.dispatchEvent(new Event('input', {bubbles: true}))")
    b.pump(0.3)
    offered = b.js("Array.from(document.querySelectorAll('#c-cmd-menu "
                   ".c-menu-item')).map(e => e.textContent.trim())")
    c.that(not any(o.endswith(label) for o in offered),
           f"{box}: Go to a page does not offer {label} ({offered})")
  b.key("Escape")
  b.shot(shots / f"nav-{box}-1440.png")
  for path in want["gone"]:
    b.goto(url + path, ready=False)
    facts = b.js("fetch(location.href, {credentials: 'same-origin'})"
                 ".then(r => r.status)")
    shell = b.js("!!document.querySelector('.c-app .c-rail')")
    c.that(facts == 404 and shell,
           f"{box}: {path} is a 404 inside the console ({facts}, "
           f"shell {shell})")
  # A stream is not a page: what is gone is that it can be opened.
  for path in want.get("no_stream", []):
    opened = b.js(
        "new Promise(done => { var ws = new WebSocket((location.protocol "
        "=== 'https:' ? 'wss://' : 'ws://') + location.host + "
        + json.dumps(path) + "); ws.onopen = () => { ws.close(); "
        "done('open'); }; ws.onerror = () => done('refused'); "
        "setTimeout(() => done('nothing'), 4000); })")
    c.that(opened == "refused",
           f"{box}: the stream {path} cannot be opened ({opened})")
  b.errors.clear()
  for path in want["served"]:
    b.goto(url + path)
    c.that(b.js("fetch(location.href, {credentials: 'same-origin'})"
                ".then(r => r.status)") == 200,
           f"{box}: {path} is served")
  for path, body in want["refused"]:
    got = b.js(
        "fetch(" + json.dumps(path) + ", {method: 'POST', credentials: "
        "'same-origin', headers: {'Content-Type': 'application/json', "
        "'X-CSRF-Token': document.querySelector('meta[name=csrf-token]')"
        ".content}, body: " + json.dumps(json.dumps(body)) + "})"
        ".then(r => r.text().then(t => [r.status, t]))")
    c.that(got[0] == 403 and "features.yaml" in got[1],
           f"{box}: POST {path} {body.get('op', '')} is refused by the "
           f"server ({got[0]}, {got[1][:90]!r})")
  b.errors.clear()
  b.goto(url + "/network/interfaces?iface=lan0")
  b.wait("!document.querySelector('[data-inspector]').hidden", "the dock")
  for sel in want["detail_gone"]:
    c.that(not b.js(f"!!document.querySelector({sel!r})"),
           f"{box}: the interface's detail has no {sel}")
  cli = b.js("document.querySelector('[data-inspector]').textContent")
  if "#detail-address" in want["detail_gone"]:
    c.that("einheit-f set address" not in cli and
           "einheit-f set mtu" not in cli,
           f"{box}: and no CLI line for what is off")
  b.goto(url + "/system")
  c.that(b.js("location.pathname") == "/settings",
         f"{box}: the System page's address leads to Settings here too")
  c.that(want["profile"] in b.js(
      "document.querySelector('#features-profile').textContent"),
         f"{box}: Settings says the profile")
  # No setting of something this box does not do: not on the page, and
  # not set by a request either.
  policy = "/policy/review" not in want["gone"]
  shown = b.js("Array.from(document.querySelectorAll('#settings "
               "[data-setting]')).map(e => e.dataset.setting)")
  for key in ("tests", "editor_vim", "editor_theme"):
    c.that((key in shown) == policy,
           f"{box}: the setting {key} is "
           f"{'there' if policy else 'not there'} ({shown})")
  c.that("theme" in shown and "confirm-required" in shown,
         f"{box}: what the box still does is still set here ({shown})")
  if not policy:
    # For an admin there is no such rule here; anybody else sets no
    # rule on any box, and is told that first.
    role = b.js("document.querySelector('#c-user-menu .c-muted')"
                ".textContent")
    got = _post(b, "/settings/rules", {"key": "tests", "value": "off"})
    c.that(got[0] == (404 if role == "admin" else 403),
           f"{box}: the tests rule is not set from a console that edits "
           f"no policy ({role}: {got})")
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"{box}, Settings: {problem}")
  c.no_errors(b, f"features: {box}")

def _policy_account(args, password):
  """The account the policy steps run as, and its password."""
  if args.policy_user:
    return args.policy_user, pathlib.Path(
        args.policy_password_file).read_text().strip()
  return args.user, password

def run_policy(c, args, url, password):
  """The write path in a browser of its own, as the policy account."""
  user, secret = _policy_account(args, password)
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, user, secret)
    if b.js("location.pathname") == "/login" or not b.js(
        "!!document.querySelector('.c-app')"):
      c.that(False, f"the policy account {user} can log in")
      return
    print(f"policy, as {user}: builder, review, apply, confirm, expire, "
          "editor, dialogs, drag, tables")
    try:
      policy_checks(b, c, url, args.shots)
      c.no_errors(b, "policy")
    except Interfered as e:
      c.that(False, f"STOPPED, not a fault of the dashboard: {e}")
  finally:
    b.close()

# ---- what the console learned from the CLI: reject, the gateway of a
#      static uplink, and conntrack by kind ---------------------------------

# How a rule's row is drawn: the colour of its action word, and its edge.
RULE_LOOK_JS = """
(function () {
  var out = {};
  document.querySelectorAll('#rules-table tr[data-row]').forEach(
      function (row) {
    var word = row.querySelector('.c-act');
    out[row.dataset.text] = {
      act: row.dataset.act, word: word.textContent,
      colour: getComputedStyle(word).color,
      edge: getComputedStyle(row).boxShadow,
      ground: getComputedStyle(row).backgroundColor,
    };
  });
  return out;
})()
"""

def _ratio(fg, bg):
  """The WCAG contrast of two opaque CSS colours as `rgb(r, g, b)`."""
  def lum(colour):
    parts = [float(v) / 255 for v in re.findall(r"[\d.]+", colour)[:3]]
    lin = [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4
           for v in parts]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]
  hi, lo = sorted((lum(fg), lum(bg)), reverse=True)
  return (hi + 0.05) / (lo + 0.05)

def reject_checks(b, c, url, shots):
  """`reject` is an action of the rule form, and a rule that rejects is
  drawn beside one that drops and never as it. Leaves no candidate."""
  reject = "reject if pkt.proto == tcp and pkt.dst_port == 9471"
  drop = "drop if pkt.proto == tcp and pkt.dst_port == 9472"
  _post(b, "/policy/discard", {})
  try:
    b.goto(url + "/policy/rules?zone=lan")
    offered = b.js("Array.from(document.querySelectorAll('#rule-form "
                   "select[name=action] option')).map(o => o.value)")
    c.that(offered == ["allow", "drop", "reject", "count"],
           f"the rule form offers allow, drop, reject and count ({offered})")
    b.js("document.querySelector('[data-rule-add]').click()")
    b.wait("document.querySelector('#rule-sheet').open", "the rule sheet")
    b.js("var f = document.querySelector('#rule-form');"
         "f.elements.action.value = 'reject';"
         "f.elements.proto.value = 'tcp';"
         "f.elements.ports.value = '9471';"
         "f.dispatchEvent(new Event('input', {bubbles: true}))")
    b.wait("document.querySelector('#rule-preview').textContent"
           f".includes({reject!r})", "the FWL a reject writes")
    c.that(b.js("!!document.querySelector('#rule-preview .e-tok-reject')"),
           "the preview draws the word reject in its own colour")
    b.js("document.querySelector('#rule-form button[type=submit]"
         ":not([hidden])').click()")
    b.wait("!!document.querySelector('#rules-table tr[data-act=reject]')",
           "the reject rule to be a row")
    got = _post(b, "/policy/rules/edit",
                {"op": "add", "zone": "lan", "action": "drop",
                 "proto": "tcp", "ports": "9472"})
    c.that('"ok":true' in got[1], f"a drop rule beside it ({got[1][:80]})")
    for theme in ("dark", "light"):
      _set_pref(b, url, "theme", theme)
      for w, h in (DESKTOP, PHONE):
        b.size(w, h)
        b.goto(url + "/policy/rules?zone=lan")
        b.pump(0.4)
        look = b.js(RULE_LOOK_JS)
        r, d = look.get(reject), look.get(drop)
        where = f"{theme}, {w}px"
        c.that(bool(r) and bool(d) and r["act"] == "reject" and
               r["word"] == "reject" and d["act"] == "drop",
               f"{where}: a reject and a drop are rows ({r}, {d})")
        if not r or not d:
          continue
        c.that(r["colour"] != d["colour"],
               f"{where}: the word reject is not drop's colour "
               f"({r['colour']} and {d['colour']})")
        c.that(r["edge"] != d["edge"] and r["edge"].count("inset") >= 3,
               f"{where}: a reject's edge is drawn twice, a drop's once "
               f"({r['edge']!r} and {d['edge']!r})")
        # Both are warm: more red than green, more green than blue is
        # not asked of drop, so only the red lead is.
        rgb = [int(v) for v in re.findall(r"\d+", r["colour"])[:3]]
        c.that(rgb[0] > rgb[1] > rgb[2],
               f"{where}: reject stays with drop in the warm colours "
               f"({r['colour']})")
        ratio = _ratio(r["colour"], r["ground"])
        c.that(ratio >= 4.5,
               f"{where}: the word reject can be read on its row "
               f"({ratio:.2f})")
        for problem in b.js(LAYOUT_AUDIT):
          c.that(False, f"rules with a reject, {where}: {problem}")
        b.shot(shots / f"reject-rules-{theme}-{w}.png")
    b.size(*DESKTOP)
    _set_pref(b, url, "theme", "dark")
    # The review names it, and the candidate compiles.
    b.goto(url + "/changes/pending")
    c.that(reject in _changes_diff(b),
           "the candidate's diff holds the reject")
    c.that(not b.js("document.querySelector('#chg-apply').disabled"),
           "a candidate with a reject compiles and may be applied")
    c.no_errors(b, "reject")
  finally:
    b.size(*DESKTOP)
    _set_pref(b, url, "theme", "dark")
    _post(b, "/policy/discard", {})

# ---- FWL pasted into the Rules builder -----------------------------------

PASTE_VALID = ("# e2e: X11 from the office only\n"
               "drop if pkt.proto == tcp and pkt.dst_port in 6000..6010\n"
               "       and not pkt.src_ip in 10.9.0.0/24\n"
               "log(sample=50) if pkt.proto == udp and pkt.dst_port == 69")
PASTE_FIRST = ("drop if pkt.proto == tcp and pkt.dst_port in 6000..6010 "
               "and not pkt.src_ip in 10.9.0.0/24")

def _rows_text(b):
  return b.js("Array.from(document.querySelectorAll('#rules-table "
              "tr[data-row]')).map(r => r.dataset.text)")

def _open_raw(b, opener_js):
  """Open the rule sheet with `opener_js` and wait for its FWL editor."""
  b.js(opener_js)
  b.wait("document.querySelector('#rule-sheet').open", "the rule sheet")
  b.js("var m = document.querySelector('#rule-mode [data-mode=fwl]');"
       "if (m.getAttribute('aria-pressed') !== 'true') m.click()")
  b.wait("!!document.querySelector('#rule-raw .cm-content') && "
         "!document.querySelector('#rule-raw-pane').hidden",
         "the FWL editor in the sheet")

def _raw_submit(b):
  b.js("document.querySelector('#rule-form button[type=submit]"
       ":not([hidden])').click()")

def paste_checks(b, c, url, shots):
  """FWL typed or pasted in the Rules builder: checked by the compiler
  first, put exactly where asked, read back as a row, edited in place.
  Leaves no candidate."""
  _post(b, "/policy/discard", {})
  try:
    b.size(*DESKTOP)
    b.goto(url + "/policy/rules?zone=lan")
    before = _rows_text(b)
    # ---- a valid statement over several lines, above rule 2
    _open_raw(b, "document.querySelector('[data-rule-add]').click()")
    b.js("document.querySelector('#rule-form').elements.raw_position"
         ".value = '2'")
    b.js(f"window.rulesRaw.set({PASTE_VALID!r})")
    b.pump(0.3)
    c.that(b.js("!!document.querySelector('#rule-raw .e-tok-drop')"),
           "the pasted FWL is highlighted as the editor highlights it")
    for w, h in (DESKTOP, PHONE):
      b.size(w, h)
      b.pump(0.4)
      box = b.js("(function () { var s = document.querySelector("
                 "'#rule-sheet').getBoundingClientRect(), e = document"
                 ".querySelector('#rule-raw .cm-editor')"
                 ".getBoundingClientRect(); return {right: s.right, "
                 "left: s.left, ed: e.height, edw: e.width, "
                 "vw: innerWidth}; })()")
      c.that(box["left"] >= 0 and box["right"] <= box["vw"] + 1 and
             box["ed"] >= 120 and box["edw"] >= 200,
             f"at {w}px the FWL sheet is in the window and its editor is "
             f"a few lines high ({box})")
      b.shot(shots / f"paste-mode-{w}.png")
    b.size(*DESKTOP)
    b.js("document.querySelector('#raw-check').click()")
    b.wait("document.querySelector('#rule-form').dataset.rawState === 'ok'",
           "the check of the pasted FWL")
    c.that(_rows_text(b) == before, "a check alone changes nothing")
    _raw_submit(b)
    b.wait("document.querySelectorAll('#rules-table tr[data-row]').length "
           f"=== {len(before) + 2}", "the two pasted statements as rows")
    rows = _rows_text(b)
    c.that(rows[0] == before[0] and rows[1] == PASTE_FIRST and
           rows[2].startswith("log(sample=50)") and rows[3] == before[1],
           f"the position was respected: above rule 2 ({rows[:4]})")
    c.that(b.js("document.querySelector('#rules-table tr[data-row=\"2\"]')"
                ".dataset.editable") == "false" and
           b.js("!!document.querySelector('#rules-table tr[data-row=\"2\"] "
                "code[data-fwl]')"),
           "a pasted statement the form does not hold is a read-only, "
           "highlighted row")
    c.that(b.js("document.querySelector('#rules-table tr[data-row=\"2\"]')"
                ".dataset.comment") == "e2e: X11 from the office only",
           "its comment came with it")
    # ---- an invalid one: the error on the line it is on, nothing saved
    _open_raw(b, "document.querySelector('[data-rule-add]').click()")
    b.js("window.rulesRaw.set('allow if pkt.proto == udp\\n"
         "allow if pkt.proto == tcp and pkt.dst_prot == 7')")
    _raw_submit(b)
    b.wait("document.querySelector('#rule-form').dataset.rawState === "
           "'bad'", "the compiler's refusal")
    where = b.js("Array.from(document.querySelectorAll('#rule-raw-diags "
                 "span')).map(s => [s.dataset.where, s.textContent])")
    c.that(any(w == "paste" and t.startswith("line 2:") for w, t in where),
           f"the problem is placed on line 2 of what was pasted ({where})")
    c.that(b.js("!!document.querySelector('#rule-raw .cm-lintRange-error, "
                "#rule-raw .cm-lint-marker-error')"),
           "and marked in the FWL editor")
    for w, h in (DESKTOP, PHONE):
      b.size(w, h)
      b.pump(0.4)
      b.shot(shots / f"paste-error-{w}.png")
    b.size(*DESKTOP)
    b.goto(url + "/policy/rules?zone=lan")
    c.that(len(_rows_text(b)) == len(before) + 2,
           "a refused paste is not in the candidate")
    # ---- edit a pasted row in place
    _open_raw(b, "document.querySelector('#rules-table tr[data-row=\"2\"] "
                 "[data-edit]').click()")
    text = b.js("window.rulesRaw.text()")
    c.that(text.startswith("# e2e: X11 from the office only\ndrop if") and
           "       and not pkt.src_ip" in text,
           f"the row opens with its FWL as written ({text!r})")
    b.js("window.rulesRaw.set(window.rulesRaw.text()"
         ".replace('6000..6010', '6000..6020'))")
    _raw_submit(b)
    b.wait("document.querySelector('#rules-table tr[data-row=\"2\"]')"
           ".dataset.text.includes('6000..6020')", "the edited row")
    c.that(len(_rows_text(b)) == len(before) + 2,
           "editing in place changes that statement and adds none")
    # ---- "insert FWL here" above rule 4
    _open_raw(b, "document.querySelector('#rules-table tr[data-row=\"4\"] "
                 "[data-insert]').click()")
    c.that(b.js("document.querySelector('#rule-form').elements.raw_position"
                ".value") == "4", "insert here asks for that place")
    b.js("window.rulesRaw.set('count e2e_here')")
    _raw_submit(b)
    b.wait("document.querySelectorAll('#rules-table tr[data-row]').length "
           f"=== {len(before) + 3}", "the inserted statement")
    c.that(_rows_text(b)[3] == "count e2e_here",
           f"it is rule 4 ({_rows_text(b)[2:5]})")
    # The candidate compiles and the review shows the pasted text.
    b.goto(url + "/changes/pending")
    c.that("6000..6020" in _changes_diff(b),
           "the candidate's diff holds the pasted text")
    c.that(not b.js("document.querySelector('#chg-apply').disabled"),
           "and the candidate may be applied")
    c.no_errors(b, "paste")
  finally:
    b.size(*DESKTOP)
    _post(b, "/policy/discard", {})

def paste_viewer_checks(c, args, url, password):
  """A viewer has no FWL mode and no "insert here", and the server
  refuses a paste from one."""
  v = Browser(args.chromium)
  try:
    v.size(*DESKTOP)
    _login_as(v, url, args.viewer_user, password)
    v.goto(url + "/policy/rules?zone=lan")
    for sel in ("#rule-mode", "#rule-raw", "[data-insert]"):
      c.that(not v.js(f"!!document.querySelector({sel!r})"),
             f"a viewer has no {sel}")
    got = _post(v, "/policy/rules/edit",
                {"op": "paste", "zone": "lan", "text": "count v"})
    c.that(got[0] == 403, f"and a paste of theirs is refused ({got})")
  finally:
    v.close()

# ---- the rule sheet's Form and FWL, and the row's tools -------------------

# Rows whose line number and tool buttons overlap, as "row:button".
RULE_TOOLS_OVERLAP = r"""
(() => {
  const out = [];
  for (const row of document.querySelectorAll('#rules-table tr[data-row]')) {
    const line = row.querySelector('.c-rule-line');
    if (!line || !line.textContent.trim()) continue;
    const r = document.createRange();
    r.selectNodeContents(line);
    const a = r.getBoundingClientRect();
    for (const btn of row.querySelectorAll('.c-rule-tools .c-ibtn')) {
      const b = btn.getBoundingClientRect();
      if (!b.width) continue;
      if (a.left < b.right && b.left < a.right && a.top < b.bottom &&
          b.top < a.bottom) {
        out.push(row.dataset.row + ':' + btn.getAttribute('aria-label'));
      }
    }
  }
  return out;
})()
"""

RULE_MODE = ("document.querySelector('#rule-mode [data-mode=fwl]')"
             ".getAttribute('aria-pressed') === 'true' ? 'fwl' : 'form'")

def _rule_field(b, name):
  return b.js(f"document.querySelector('#rule-form').elements[{name!r}]"
              ".value")

def _switch(b, mode):
  """Click the sheet's Form or FWL and let the server answer."""
  b.js(f"document.querySelector('#rule-mode [data-mode={mode}]').click()")
  b.pump(0.6)

def _open_rule(b, row_js):
  """Open the sheet on the row `row_js` finds, by its edit button."""
  b.js(f"({row_js}).querySelector('[data-edit]').click()")
  b.wait("document.querySelector('#rule-sheet').open", "the rule sheet")
  b.pump(0.4)

def _close_rule(b):
  b.js("document.querySelector('#rule-sheet [data-sheet-close]').click()")
  b.pump(0.3)

def rule_sheet_checks(b, c, url, shots):
  """The Rules page: a rule's line number clear of its tools at a
  desktop and a phone width, and the sheet's switch between Form and
  FWL in both directions, keeping what was written, remembering the
  last choice, and saying why when the form cannot hold a statement.
  Leaves no candidate."""
  _post(b, "/policy/discard", {})
  b.js("localStorage.removeItem('f:rules:mode')")
  try:
    for theme in ("dark", "light"):
      _set_pref(b, url, "theme", theme)
      for w, h in (DESKTOP, PHONE):
        b.size(w, h)
        for zone in ("wan", "lan"):
          b.goto(url + f"/policy/rules?zone={zone}")
          b.pump(0.4)
          bad = b.js(RULE_TOOLS_OVERLAP)
          c.that(not bad, f"rules of {zone} at {w}px, {theme}: no line "
                          f"number under a tool ({bad})")
          # The zone header's drop rate: a minus only before something
          # dropped, never "-0/s".
          facts = b.js("(document.querySelector('#zone-facts') || "
                       "{}).textContent || ''")
          c.that(not re.search("−[^1-9/]*/s", facts),
                 f"rules of {zone}: no minus before a zero rate "
                 f"({facts!r})")
          b.shot(shots / f"rules-tools-{zone}-{theme}-{w}.png")
    _set_pref(b, url, "theme", "dark")
    b.size(*DESKTOP)
    b.goto(url + "/policy/rules?zone=lan")
    simple = ("Array.from(document.querySelectorAll('#rules-table "
              "tr[data-editable=\"true\"][data-default=\"false\"]'))"
              ".find(r => r.dataset.text.includes('pkt.dst_port'))")
    c.that(b.js(f"!!({simple})"), "lan has a rule the form holds")
    # ---- a rule the form holds opens as the form
    _open_rule(b, simple)
    c.that(b.js(RULE_MODE) == "form", "a rule the form holds opens as Form")
    source = b.js(f"({simple}).dataset.source")
    _switch(b, "fwl")
    c.that(b.js("window.rulesRaw.text()") == source,
           "Form to FWL, nothing changed: the rule as written "
           f"({b.js('window.rulesRaw.text()')!r})")
    # ---- FWL written in the editor comes into the form
    b.js("window.rulesRaw.set('# e2e: two ports\\n"
         "allow if pkt.proto == tcp and pkt.dst_port in [80,8443]')")
    _switch(b, "form")
    c.that(b.js(RULE_MODE) == "form" and
           _rule_field(b, "ports") == "80, 8443" and
           _rule_field(b, "proto") == "tcp" and
           _rule_field(b, "comment") == "e2e: two ports",
           "FWL to Form: the ports, protocol and comment are in the form "
           f"({_rule_field(b, 'ports')!r}, {_rule_field(b, 'comment')!r})")
    b.shot(shots / "rules-fwl-to-form.png")
    # ---- and what the form changes goes back as FWL
    b.js("var f = document.querySelector('#rule-form').elements.limit;"
         "f.value = '50'; f.dispatchEvent(new Event('input', "
         "{bubbles: true}))")
    _switch(b, "fwl")
    text = b.js("window.rulesRaw.text()")
    c.that(b.js(RULE_MODE) == "fwl" and
           text.startswith("# e2e: two ports\n") and "[80, 8443]" in text and
           "rate_limit(50, per=src_ip)" in text,
           f"Form to FWL: the form's edit is in the FWL ({text!r})")
    _switch(b, "form")
    c.that(_rule_field(b, "limit") == "50" and
           _rule_field(b, "ports") == "80, 8443",
           "and back again the form keeps it")
    # ---- the last choice is what a rule opens in
    _switch(b, "fwl")
    _close_rule(b)
    _open_rule(b, simple)
    c.that(b.js(RULE_MODE) == "fwl" and
           b.js("window.rulesRaw.text()") == source,
           "after choosing FWL, a rule opens as FWL, as written")
    _switch(b, "form")
    _close_rule(b)
    _open_rule(b, simple)
    c.that(b.js(RULE_MODE) == "form", "and after Form, as Form")
    # ---- FWL the form cannot hold: the switch says why
    _switch(b, "fwl")
    b.js("window.rulesRaw.set('allow if pkt.proto == udp and "
         "pkt.src_port == 67')")
    _switch(b, "form")
    note = b.js("document.querySelector('#rule-mode-note').textContent")
    c.that(b.js(RULE_MODE) == "fwl" and "pkt.src_port == 67" in note and
           b.js("!document.querySelector('#rule-mode-note').hidden"),
           f"typed FWL the form cannot hold stays FWL, and says why ({note})")
    _close_rule(b)
    b.goto(url + "/policy/rules?zone=wan")
    odd = ("Array.from(document.querySelectorAll('#rules-table "
           "tr[data-row]')).find(r => r.dataset.text.startsWith("
           "'allow if conntrack'))")
    c.that("conntrack" in b.js(f"({odd}).dataset.formWhy"),
           "a conntrack rule says the form cannot hold it")
    _open_rule(b, odd)
    form_btn = "document.querySelector('#rule-mode [data-mode=form]')"
    tip = b.js(f"{form_btn}.dataset.tip") or ""
    c.that(b.js(RULE_MODE) == "fwl" and
           b.js(f"{form_btn}.getAttribute('aria-disabled')") == "true" and
           "conntrack" in tip,
           f"it opens as FWL, and Form is marked unavailable with why ({tip})")
    _switch(b, "form")
    note = b.js("document.querySelector('#rule-mode-note').textContent")
    c.that(b.js(RULE_MODE) == "fwl" and "conntrack" in note,
           f"clicking Form says why instead of nothing ({note})")
    b.shot(shots / "rules-form-refused.png")
    _close_rule(b)
    # FWL was the last choice: a new rule opens as FWL, and empty, not
    # with the statement last open.
    b.js("document.querySelector('[data-rule-add]').click()")
    b.wait("document.querySelector('#rule-sheet').open", "the new rule")
    b.pump(0.3)
    c.that(b.js(RULE_MODE) == "fwl" and
           b.js("window.rulesRaw.text()") == "",
           "a new rule opens as the last choice, FWL, with nothing in it "
           f"({b.js('window.rulesRaw.text()')!r})")
    _close_rule(b)
    # ---- a statement written another way: Form saves it the form's way
    b.goto(url + "/policy/rules?zone=lan")
    _open_raw(b, "document.querySelector('[data-rule-add]').click()")
    b.js("window.rulesRaw.set('allow if pkt.proto == tcp and "
         "pkt.dst_port in [9473,9474]')")
    _raw_submit(b)
    loose = ("Array.from(document.querySelectorAll('#rules-table "
             "tr[data-row]')).find(r => r.dataset.text.includes('9473'))")
    b.wait(f"!!({loose}) || document.querySelector('#rule-form')"
           ".dataset.rawState === 'bad'", "the rule written another way")
    diags = b.js("document.querySelector('#rule-raw-diags').textContent")
    if not b.js(f"!!({loose})"):
      c.that(False, f"the rule written another way is saved ({diags})")
      return
    c.that(b.js(f"({loose}).dataset.editable") == "false" and
           b.js(f"({loose}).dataset.formWhy") == "",
           "it is not the form's as written, but the form holds it")
    _open_rule(b, loose)
    c.that(b.js(RULE_MODE) == "fwl", "so it opens as FWL")
    _switch(b, "form")
    c.that(b.js(RULE_MODE) == "form" and
           _rule_field(b, "ports") == "9473, 9474",
           "and switches to Form with its ports")
    b.js("document.querySelector('#rule-form button[type=submit]"
         ":not([hidden])').click()")
    b.wait("Array.from(document.querySelectorAll('#rules-table "
           "tr[data-row]')).some(r => r.dataset.text === "
           "'allow if pkt.proto == tcp and pkt.dst_port in [9473, 9474]')",
           "the rule saved from the form")
    c.that(b.js(f"({loose}).dataset.editable") == "true",
           "saved from Form it is written the form's way, in its place")
    c.no_errors(b, "rules")
  finally:
    b.size(*DESKTOP)
    b.js("localStorage.removeItem('f:rules:mode')")
    _post(b, "/policy/discard", {})

# ---- a policy in several files ---------------------------------------------

def _tabs(b):
  return b.js("Array.from(document.querySelectorAll('#file-tabs .c-tab"
              "[data-kind=policy]')).map(t => t.dataset.file)")

def _confirm_change(b, c, url, what):
  """Review the candidate, apply it for 5 minutes and confirm it."""
  change = _apply(b, c, url, 5)
  got = _post(b, "/changes/confirm", {})
  c.that(got[0] == 200, f"{what}: confirmed ({got[1][:120]})")
  return change

def _editor_ready(b, url, what, path="/policy/editor"):
  b.goto(url + path)
  b.wait("document.querySelector('#fwl-editor').dataset.ready === 'true'",
         what)

def _main_text(b):
  return b.js("window.fwlEditor.files.filter(f => f.name === 'main.fw')"
              "[0].text")

def _file_action(b, c, button, what, fields=None):
  """Press one of the editor's file actions, fill its dialog and wait
  for the tabs to change."""
  before = _tabs(b)
  b.js(f"document.querySelector('{button}').click()")
  _dialog(b, c, what)
  for name, value in (fields or {}).items():
    _set_field(b, name, value)
  _dialog_press(b)
  b.wait(f"JSON.stringify(Array.from(document.querySelectorAll("
         f"'#file-tabs .c-tab[data-kind=policy]')).map(t => t.dataset.file))"
         f" !== {json.dumps(json.dumps(before, separators=(',', ':')))}",
         f"the tabs after: {what}", seconds=20)

def import_checks(b, c, url, shots):
  """A policy directory's main.fw imports its files: each import line
  is a link to its tab, by click and by Ctrl+Enter, and New file,
  Rename and Delete keep the import lines in step. Leaves the files in
  the candidate named main.fw, office.fw, servers/web.fw and
  zones/wan.fw for the screenshots; the caller discards it."""
  _editor_ready(b, url, "the editor on main.fw",
                "/policy/editor?file=main.fw")
  main = _main_text(b)
  c.that('import "zones/wan.fw"' in main and 'import "zones/lan.fw"' in main,
         f"split wrote main.fw's import lines ({main[-120:]!r})")
  links = b.js("Array.from(document.querySelectorAll('#fwl-editor "
               ".c-import-link')).map(l => l.dataset.import)")
  c.that(links == ["zones/wan.fw", "zones/lan.fw", "zones/guests.fw"],
         f"each import line of main.fw is a link ({links})")
  # A click on the name opens its tab.
  b.js("document.querySelector('#fwl-editor .c-import-link[data-import="
       "\"zones/lan.fw\"]').dispatchEvent(new MouseEvent('mousedown', "
       "{bubbles: true, cancelable: true, button: 0}))")
  c.that(b.js("window.fwlEditor.current()") == "zones/lan.fw",
         "a click on an import opens that file's tab")
  # Ctrl+Enter on the line does too.
  b.js("window.fwlEditor.open('main.fw')")
  b.js("(function () { var v = window.fwlEditor.view;"
       " var at = v.state.doc.toString().indexOf('import \"zones/guests');"
       " v.dispatch({selection: {anchor: at + 3}}); v.focus(); })()")
  b.key("Enter", ctrl=True)
  b.pump(0.3)
  c.that(b.js("window.fwlEditor.current()") == "zones/guests.fw",
         "Ctrl+Enter on an import line opens its file")
  # Rename and delete do not act on main.fw.
  b.js("window.fwlEditor.open('main.fw')")
  c.that(b.js("document.querySelector('#ed-rename-file').disabled && "
              "document.querySelector('#ed-delete-file').disabled"),
         "main.fw is not renamed or deleted")
  # ---- a new file, imported at the end of main.fw
  b.js("document.querySelector('#ed-new-file').click()")
  _dialog(b, c, "new file", shots / "modal-new-file")
  _set_field(b, "path", "../x.fw")
  b.js(OPEN_DIALOG + ".querySelector('[data-dialog=\"ok\"]').click()")
  b.pump(0.2)
  note = b.js(OPEN_DIALOG + ".querySelector('.c-dialog-note')"
              "?.textContent || ''")
  c.that(".." in note, f"a path out of the directory is refused ({note!r})")
  _dialog_press(b, "cancel")
  _file_action(b, c, "#ed-new-file", "new file",
               {"path": "servers/web.fw"})
  tabs = _tabs(b)
  c.that(tabs[-1] == "servers/web.fw" and
         _main_text(b).rstrip().endswith('import "servers/web.fw"'),
         f"the new file is a tab and main.fw imports it ({tabs})")
  # ---- rename: the file and its import line, in one edit
  b.js("window.fwlEditor.open('zones/lan.fw')")
  _file_action(b, c, "#ed-rename-file", "rename a file",
               {"to": "office.fw"})
  main = _main_text(b)
  c.that("office.fw" in _tabs(b) and 'import "office.fw"' in main and
         "zones/lan.fw" not in main,
         f"renamed, and main.fw says the new name ({_tabs(b)})")
  # ---- delete: the file and its import line
  b.js("window.fwlEditor.open('zones/guests.fw')")
  _file_action(b, c, "#ed-delete-file", "delete a file")
  main = _main_text(b)
  c.that("zones/guests.fw" not in _tabs(b) and "guests.fw" not in main,
         f"deleted, with its import line ({_tabs(b)})")
  # The empty servers/web.fw gets the lines guests had, so the layout
  # compiles: main.fw importing office.fw, servers/web.fw, zones/wan.fw.
  b.js("window.fwlEditor.open('servers/web.fw')")
  b.js("window.fwlEditor.setText('# the guests, now here\\n"
       "@tc_ingress(guests)\\ndefault allow\\n')")
  b.js("window.fwlEditor.open('main.fw')")
  head = "".join(line for line in _main_text(b).splitlines(True)
                 if not line.startswith("import "))
  layout = (head + 'import "office.fw"\n'
            'import "servers/web.fw"  # the guests\n'
            'import "zones/wan.fw"\n')
  b.js(f"window.fwlEditor.setText({json.dumps(layout)})")
  b.js("window.fwlEditor.save()")
  b.wait("document.querySelector('#editor-state').textContent === 'saved'",
         "the save", seconds=20)
  tabs = _tabs(b)
  c.that(tabs == ["main.fw", "office.fw", "servers/web.fw", "zones/wan.fw"],
         f"the tabs are in main.fw's import order ({tabs})")
  b.js("document.querySelector('#ed-check').click()")
  b.wait("document.querySelector('#check-state').textContent !== "
         "'checking'", "the check", seconds=20)
  b.pump(1.5)
  errors = b.js("window.fwlEditor.diagnostics().filter(d => "
                "d.severity === 'error').map(d => d.message)")
  c.that(not errors, f"the owner's layout compiles ({errors})")
  for w, h in (DESKTOP, PHONE):
    b.size(w, h)
    b.pump(0.5)
    b.shot(shots / f"editor-imports-main-{w}.png")
  b.size(*DESKTOP)
  b.js("window.fwlEditor.open('servers/web.fw')")
  b.pump(0.5)
  b.shot(shots / "editor-imports-servers-web-1440.png")
  c.no_errors(b, "imports")

def policy_dir_checks(b, c, url, shots, box):
  """The policy split into main.fw and a file per zone through review
  and confirm; the Editor's tabs; a builder rule in its zone's file;
  the review's diff file by file; the drop inspector's file and line;
  and joined back at the end, so the box is as it was."""
  _post(b, "/policy/discard", {})
  try:
    b.size(*DESKTOP)
    # ---- split, through review and confirm
    b.goto(url + "/policy/editor")
    b.wait("document.querySelector('#fwl-editor').dataset.ready === 'true'",
           "the editor")
    c.that(_tabs(b) == ["rules.fw"], f"one file to start with ({_tabs(b)})")
    b.js("document.querySelector('#ed-split').click()")
    _dialog(b, c, "split the policy")
    _dialog_press(b)
    b.wait("document.querySelectorAll('#file-tabs .c-tab[data-kind=policy]')"
           ".length > 1", "the editor with a tab per file", seconds=20)
    tabs = _tabs(b)
    c.that(tabs == ["main.fw", "zones/wan.fw", "zones/lan.fw",
                    "zones/guests.fw"],
           f"a tab for main.fw and one per zone, in their order ({tabs})")
    b.goto(url + "/changes/pending")
    ids = b.js("Array.from(document.querySelectorAll('.chg-li'))"
               ".map(a => a.dataset.pick)")
    c.that("fw-main" in ids and "fw-zones-lan" in ids and "fw-rules" in ids,
           f"Changes lists the new files and the one that goes ({ids})")
    _confirm_change(b, c, url, "the split")
    rc, ls = _box(box, "sh", "-c", "ls /etc/f/policy /etc/f/policy/zones; "
                  "test -e /etc/f/rules.fw && echo RULES || echo NORULES")
    c.that(rc == 0 and "main.fw" in ls and "lan.fw" in ls and
           "NORULES" in ls, f"fd wrote the directory and took the file "
           f"away ({ls.split()})")
    rc, st = _box(box, "fctl", "status")
    c.that('"policy_form":"directory"' in st.replace(" ", ""),
           "fd's source is the directory")
    # ---- the editor, file by file
    b.goto(url + "/policy/editor?file=zones/lan.fw")
    b.wait("document.querySelector('#fwl-editor').dataset.ready === 'true'",
           "the editor on a zone's file")
    c.that(b.js("window.fwlEditor.current()") == "zones/lan.fw",
           "?file= opens that file's tab")
    for w, h in (DESKTOP, PHONE):
      b.size(w, h)
      b.pump(0.5)
      b.shot(shots / f"editor-tabs-{w}.png")
    b.size(*DESKTOP)
    # A problem in one file is said in that file.
    b.js("window.fwlEditor.open('zones/wan.fw')")
    b.js("window.fwlEditor.setText(window.fwlEditor.view.state.doc"
         ".toString().replace('count wan_total', 'count wan_total\\n"
         "drop if pkt.dst_prot == 9'))")
    b.js("document.querySelector('#ed-check').click()")
    b.wait("Array.from(document.querySelectorAll('#diagnostics li'))"
           ".some(l => l.dataset.file === 'zones/wan.fw')",
           "the problem, in its file", seconds=20)
    first = b.js("document.querySelector('#diagnostics li span')"
                 ".textContent")
    c.that(first.startswith("zones/wan.fw:3:"),
           f"named by its file and the line in it ({first!r})")
    c.has(b, "#fwl-editor .cm-lintRange-error",
          "and marked on the open file")
    b.js("window.fwlEditor.setText(window.fwlEditor.view.state.doc"
         ".toString().replace('\\ndrop if pkt.dst_prot == 9', ''))")
    # ---- main.fw's imports: links, and files made, renamed and deleted
    import_checks(b, c, url, shots)
    _post(b, "/policy/discard", {})
    # ---- the builder writes into the zone's file
    b.goto(url + "/policy/rules?zone=lan")
    href = b.js("document.querySelector('.c-seg a[href*=\"editor\"]')"
                ".getAttribute('href')")
    c.that(href == "/policy/editor?file=zones/lan.fw",
           f"the Rules page's Editor opens zone lan's file ({href})")
    rule = _add_rule(b, c, url, "lan", 9481, "e2e: a zone file")
    b.goto(url + "/changes/pending")
    ids = b.js("Array.from(document.querySelectorAll('.chg-li'))"
               ".map(a => a.dataset.pick)")
    # A file the change does not touch is not a group (the old review
    # named the unchanged files in a line; the area lists what changes).
    c.that(ids == ["fw-zones-lan"],
           f"the candidate is one group: zones/lan.fw ({ids})")
    for w, h in (DESKTOP, PHONE):
      b.size(w, h)
      b.goto(url + "/changes/pending")
      b.pump(0.4)
      b.shot(shots / f"diff-per-file-{w}.png")
    b.size(*DESKTOP)
    rc, wan_before = _box(box, "cat", "/etc/f/policy/zones/wan.fw")
    _confirm_change(b, c, url, "the builder's rule")
    rc, lan = _box(box, "cat", "/etc/f/policy/zones/lan.fw")
    rc, wan = _box(box, "cat", "/etc/f/policy/zones/wan.fw")
    c.that(rule in lan and wan == wan_before,
           "fd wrote zones/lan.fw, and zones/wan.fw is as it was")
    # ---- the drop inspector names the file and the line
    seen = None
    for _ in range(30):
      b.goto(url + "/traffic/drops")
      rows = b.js("Array.from(document.querySelectorAll('[data-row]'))"
                  ".map(r => r.dataset.row)")
      for seq in rows[:20]:
        page = b.js("fetch('/traffic/drops/inspect?id=" + str(seq) + "', "
                    "{credentials: 'same-origin'}).then(r => r.text())")
        if "zones/" in page:
          seen = page
          break
      if seen:
        break
      b.pump(2)
    c.that(seen is not None and re.search(r"line \d+ of zones/\w+\.fw",
                                          seen or "") is not None,
           "the drop inspector names the deciding rule's file and line")
    if seen:
      b.goto(url + "/traffic/drops")
      b.js("document.querySelector('[data-row]').click()")
      b.pump(1.0)
      b.shot(shots / "drop-inspector-file-line-1440.png")
    c.no_errors(b, "policy directory")
  finally:
    b.size(*DESKTOP)
    # Back to one file, as the box was.
    _post(b, "/policy/discard", {})
    rc, st = _box(box, "fctl", "status")
    if '"policy_form":"directory"' in st.replace(" ", ""):
      got = _post(b, "/policy/join", {})
      c.that(got[0] == 200, f"joined into one file again ({got[1][:100]})")
      _confirm_change(b, c, url, "the join")
      rc, ls = _box(box, "sh", "-c", "test -e /etc/f/rules.fw && echo "
                    "RULES; test -e /etc/f/policy/main.fw && echo DIR")
      c.that("RULES" in ls and "DIR" not in ls,
             f"fd put rules.fw back and the directory away ({ls})")

def _iface_form(b, url, iface):
  """Open a port's panel on Network, Interfaces."""
  b.goto(url + f"/network/interfaces?iface={iface}")
  b.wait("!!document.querySelector('#detail-address')",
         f"the address form of {iface}")

def _iface_save(b, fields):
  """Fill the address form and press its Save; the form's refusal, or
  '' when the page went on."""
  for name, value in fields.items():
    b.js(f"var e = document.querySelector('#detail-address [name={name}]');"
         f"e.value = {value!r};"
         "e.dispatchEvent(new Event('change', {bubbles: true}))")
  b.js("document.querySelector('#detail-address-save').click()")
  b.pump(0.8)
  if not b.js("!!document.querySelector('#detail-address')"):
    return ""
  said = b.js(REFUSAL % "#detail-address")
  if said:
    _forget(b, "/network/edit")
  return said

def gateway_checks(b, c, url, shots):
  """A static port's default gateway is a field of its address form,
  an edit of the system candidate like the address, and is shown in the
  list. Nothing is applied; the candidate is discarded."""
  _post(b, "/network/discard", {})
  try:
    _iface_form(b, url, "lan0")
    c.that(b.js("!document.querySelector('#detail-address "
                "[name=gateway]').closest('label').hidden"),
           "a static port's form has a gateway field")
    # Not a neighbour on the port's own subnet: refused where it is typed.
    said = _iface_save(b, {"gateway": "198.51.100.1"})
    c.that("198.51.100.1" in said and "10.9.0.1/24" in said,
           f"a gateway off the port's subnet is refused in the form, "
           f"naming both ({said!r})")
    b.shot(shots / "gateway-refused.png")
    said = _iface_save(b, {"gateway": "not an address"})
    c.that(said != "", f"what is not an address is refused ({said!r})")
    # A neighbour: one edit of the candidate.
    said = _iface_save(b, {"gateway": "10.9.0.254"})
    c.that(said == "", f"a neighbour is taken ({said!r})")
    _iface_form(b, url, "lan0")
    c.that(b.js("document.querySelector('#detail-address [name=gateway]')"
                ".value") == "10.9.0.254",
           "the form opens with the gateway the candidate holds")
    row = b.js("Array.from(document.querySelectorAll('#if-table "
               "tr[data-row]')).filter(r => r.dataset.row === 'lan0')"
               ".map(r => r.textContent)[0] || ''")
    c.that("gateway 10.9.0.254" in row,
           f"the list says the gateway with the address ({row[:160]!r})")
    b.shot(shots / "gateway-interfaces-1440.png")
    b.size(*PHONE)
    _iface_form(b, url, "lan0")
    b.pump(0.4)
    c.that(b.js("document.documentElement.scrollWidth <= "
                "window.innerWidth + 1"),
           "the port's panel with its gateway does not scroll sideways "
           "on a phone")
    b.shot(shots / "gateway-interfaces-390.png")
    b.size(*DESKTOP)
    _review_lists(b, c, url, "sys-routes", "lan0: gateway 10.9.0.254")
    c.that("gateway: 10.9.0.254" in _changes_diff(b),
           "the diff is the line `set gateway` writes, in Routes")
    c.that(not b.js("document.querySelector('#chg-apply').disabled"),
           "the validator takes it: it may be applied")
    # Saved again as it is: said, not staged twice.
    _iface_form(b, url, "lan0")
    said = _iface_save(b, {})
    c.that("nothing to change" in said,
           f"a save that changes nothing says so ({said!r})")
    # The field emptied takes it away again.
    said = _iface_save(b, {"gateway": ""})
    c.that(said == "", f"an emptied field removes the gateway ({said!r})")
    _iface_form(b, url, "lan0")
    c.that(b.js("document.querySelector('#detail-address [name=gateway]')"
                ".value") == "",
           "and the form opens without one")
    # Only a static address has a gateway.
    b.js("var m = document.querySelector('#detail-address [name=mode]');"
         "m.value = 'dhcp';"
         "m.dispatchEvent(new Event('change', {bubbles: true}))")
    c.that(b.js("document.querySelector('#detail-address [name=gateway]')"
                ".closest('label').hidden && document.querySelector("
                "'#detail-address [name=address]').closest('label').hidden"),
           "a DHCP port is offered neither an address nor a gateway")
    c.no_errors(b, "gateway")
  finally:
    b.size(*DESKTOP)
    _post(b, "/network/discard", {})

def _ct_rows(b):
  """The flows the Connections page lists, as {id: cells}."""
  return b.js(
      "Object.fromEntries(Array.from(document.querySelectorAll("
      "'#rows tr[data-row]')).map(r => [r.dataset.row, "
      "Array.from(r.cells).map(e => e.textContent.trim())]))")

def _ct_tracked(b):
  """How many flows the table holds, from the page's foot."""
  foot = b.js("document.querySelector('#ct-foot').textContent")
  got = re.search(r"table: ([\d,]+) of ([\d,]+) flows", foot)
  return (int(got.group(1).replace(",", "")) if got else -1), foot

def conntrack_checks(b, c, url, shots, box):
  """Traffic, Connections: each flow's kind, idle time and timeout, the
  table's fill level, the eight idle timeouts in a sheet, one flow
  forgotten from its row and every flow behind a typed word. As an
  admin; the timeouts are left as they were found."""
  path = "/traffic/connections"
  b.goto(url + path)
  b.wait("document.documentElement.dataset.trafficReady === 'true'",
         "the Connections page to wire itself up")
  heads = b.js("Array.from(document.querySelectorAll('#rows th'))"
               ".map(e => e.textContent.trim())")
  c.that(heads[:9] == ["Proto", "Source", "Destination", "State", "Kind",
                       "Delivered", "Packets", "Idle", "Timeout"],
         f"the list has Kind, Idle and Timeout ({heads})")
  rows = _ct_rows(b)
  kinds = {cells[4] for cells in rows.values()}
  known = {"tcp-established", "tcp-opening", "tcp-closing", "tcp-closed",
           "udp", "udp-stream", "icmp", "other"}
  c.that(bool(rows) and kinds <= known,
         f"every flow names one of the eight kinds ({sorted(kinds)})")
  c.that(all(re.fullmatch(r"\d+[smhd]( \d+[smh])?", cells[7]) and
             re.fullmatch(r"\d+[smhd]( \d+[smh])?", cells[8])
             for cells in rows.values()),
         "and says how long it has been idle and when it times out")
  tracked, foot = _ct_tracked(b)
  c.that(tracked >= 0 and
         b.js("document.querySelector('#ct-foot').dataset.fill") == "good",
         f"the foot says how full the table is, and that it is not under "
         f"pressure ({foot!r})")
  if box:
    _, cli = _box(box, "einheit-f", "show", "conntrack", "settings")
    flat = " ".join(cli.replace("│", " ").split())
    c.that("65536 IPv4 flows tracked" in flat and "of 65,536" in foot,
           f"against the capacity the CLI names ({flat[-120:]!r})")
  for theme in ("dark", "light"):
    _set_pref(b, url, "theme", theme)
    for w, h in (DESKTOP, PHONE):
      b.size(w, h)
      b.goto(url + path)
      b.pump(0.5)
      where = f"connections, {theme} at {w}px"
      for problem in b.js(LAYOUT_AUDIT):
        c.that(False, f"{where}: {problem}")
      c.that(b.js("document.documentElement.scrollWidth <= "
                  "window.innerWidth + 1"),
             f"{where}: the page does not scroll sideways")
      _legible(b, c, where, ".c-toolbar, .c-content", 20)
      b.shot(shots / f"connections-{theme}-{w}.png")
      b.js("document.querySelector('#ct-settings-open').click()")
      b.wait("document.querySelector('#ct-settings-sheet').open",
             f"the timeouts sheet ({where})")
      b.pump(0.3)
      _legible(b, c, f"{where}, the timeouts sheet", "#ct-settings-sheet",
               10)
      lost = b.js(
          "Array.from(document.querySelectorAll('#ct-settings-sheet input, "
          "#ct-settings-sheet button:not(.c-info)'))"
          ".filter(e => e.checkVisibility()).filter(e => { const r = "
          "e.getBoundingClientRect(); return r.left < -1 || "
          "r.right > innerWidth + 1 || r.height < 20; })"
          ".map(e => e.name || e.id || e.textContent.trim())")
      c.that(not lost, f"{where}: every field and button of the sheet is "
                       f"inside the window ({lost})")
      b.shot(shots / f"connections-timeouts-{theme}-{w}.png")
      b.js("document.querySelector('#ct-settings-sheet [data-sheet-close]')"
           ".click()")
      c.no_errors(b, where)
  b.size(*DESKTOP)
  _set_pref(b, url, "theme", "dark")
  _set_pref(b, url, "density", "compact")
  b.goto(url + path)
  b.pump(0.4)
  for problem in b.js(LAYOUT_AUDIT):
    c.that(False, f"connections, compact: {problem}")
  b.shot(shots / "connections-dark-compact-1440.png")
  _set_pref(b, url, "density", "comfortable")

  # ---- the eight timeouts, in the sheet
  b.goto(url + path)
  b.wait("document.documentElement.dataset.trafficReady === 'true'",
         "the page")
  b.js("document.querySelector('#ct-settings-open').click()")
  b.wait("document.querySelector('#ct-settings-sheet').open", "the sheet")
  fields = b.js("Object.fromEntries(Array.from(document.querySelectorAll("
                "'#ct-kinds input')).map(e => [e.name, e.value]))")
  c.that(sorted(fields) == sorted(k.replace("-", "_") for k in known),
         f"the sheet has a field for each of the eight kinds ({fields})")
  was = fields.get("icmp", "30")
  error = ("document.querySelector('#ct-settings-sheet [data-error]')")
  # The sheet's refusal: the server's, or a typed field's.
  refusal = REFUSAL % "#ct-settings-sheet"

  def save(value):
    b.js("document.querySelector('#ct-kinds input[name=icmp]').value = "
         f"{value!r}")
    b.js("document.querySelector('#ct-settings-save').click()")

  save("0")
  b.wait(refusal, "a timeout of 0 to be refused")
  said = b.js(refusal)
  c.that("icmp" in said and "1 to 2592000" in said,
         f"a timeout of 0 is refused in the sheet, in plain words "
         f"({said!r})")
  _forget(b, "/traffic/conntrack/set")
  save("half a minute")
  b.wait(f"{refusal}.includes('whole number')", "words to be refused")
  _forget(b, "/traffic/conntrack/set")
  b.shot(shots / "connections-timeouts-refused.png")
  save(was)
  b.wait(f"{error}.textContent.includes('nothing to change')",
         "a save that changes nothing to say so")
  _forget(b, "/traffic/conntrack/set")
  want = "31" if was != "31" else "32"
  try:
    save(want)
    b.wait("!document.querySelector('#ct-settings-sheet').open && "
           "document.readyState === 'complete' && "
           "!!document.querySelector('#ct-kinds input[name=icmp]')",
           "the save to load the page again")
    c.that(b.js("document.querySelector('#ct-kinds input[name=icmp]')"
                ".value") == want,
           f"the sheet now opens with icmp at {want} s")
    if box:
      _, cli = _box(box, "einheit-f", "show", "conntrack", "settings")
      flat = " ".join(cli.replace("│", " ").split())
      c.that(re.search(rf"\bicmp {want}s\b", flat) is not None,
             f"einheit-f show conntrack settings says the same "
             f"({flat[:300]!r})")
      _, yaml = _box(box, "sh", "-c", "cat /etc/f/fd.yaml")
      c.that(f"icmp: {want}" in yaml,
             "and fd wrote it to fd.yaml")
    b.goto(url + "/changes/log")
    c.that(b.js("document.body.textContent.includes("
                f"'icmp {want}s (was {was}s)')"),
           "the change log says who set which timeout, and from what")
  finally:
    got = _post(b, "/traffic/conntrack/set", {"icmp": was})
    c.that('"ok":true' in got[1],
           f"icmp is put back to {was} s ({got[1][:90]})")

  # ---- one flow, forgotten from its row
  b.goto(url + path + "?proto=tcp")
  b.wait("!!document.querySelector('#rows [data-forget-flow]')",
         "a TCP flow with its forget button")
  b.js("document.querySelector('[data-pause]').click()")
  flow = b.js("document.querySelector('#rows tr[data-row]').dataset.row")
  b.js("document.querySelector('#rows [data-forget-flow]').click()")
  facts = _dialog(b, c, "forget one flow",
                  shots / "connections-forget-one")
  c.that("at once" in facts["effect"] and "nothing to revert" in
         facts["effect"] and facts["ok"].strip() == "Forget the flow",
         f"it says that it is immediate before it asks ({facts})")
  c.that(flow in b.js(OPEN_DIALOG + ".textContent"),
         f"and names the flow ({flow})")
  _dialog_press(b)
  b.wait("document.readyState === 'complete' && "
         "!!document.querySelector('#ct-foot')", "the page again")
  b.goto(url + "/changes/log")
  c.that(b.js(f"document.body.textContent.includes({flow!r})") and
         b.js("document.body.textContent.includes('conntrack forget')"),
         f"the change log says which flow was forgotten ({flow})")

  # ---- every flow, behind a word that has to be typed
  b.goto(url + path)
  b.wait("document.documentElement.dataset.trafficReady === 'true'",
         "the page")
  before, _ = _ct_tracked(b)
  b.js("document.querySelector('#ct-forget-all').click()")
  facts = _dialog(b, c, "forget every flow",
                  shots / "connections-forget-all")
  c.that("every open connection" in facts["effect"] and
         "at once" in facts["effect"],
         f"forgetting all says what it cuts ({facts['effect'][:90]!r})")
  b.js(OPEN_DIALOG + ".querySelector('[data-dialog=\"ok\"]').click()")
  b.pump(0.3)
  c.that(b.js(f"!!{OPEN_DIALOG}") and "forget all" in b.js(
      OPEN_DIALOG + ".querySelector('.c-dialog-note').textContent"),
         "with nothing typed the dialog stays and says what to type")
  b.js("var i = " + OPEN_DIALOG + ".querySelector('input[name=confirm]');"
       "i.value = 'yes';"
       "i.dispatchEvent(new Event('input', {bubbles: true}))")
  b.js(OPEN_DIALOG + ".querySelector('[data-dialog=\"ok\"]').click()")
  b.pump(0.3)
  c.that(b.js(f"!!{OPEN_DIALOG}"),
         "another word does not do it either")
  got = _post(b, "/traffic/conntrack/forget", {"all": True})
  c.that(got[0] == 400 and "type 'forget all'" in got[1],
         f"and the server refuses a request without the word "
         f"({got[1][:90]})")
  b.js("var i = " + OPEN_DIALOG + ".querySelector('input[name=confirm]');"
       "i.value = 'forget all';"
       "i.dispatchEvent(new Event('input', {bubbles: true}))")
  b.js(OPEN_DIALOG + ".querySelector('[data-dialog=\"ok\"]').click()")
  b.wait(f"!{OPEN_DIALOG}", "the typed word to be taken")
  b.pump(1.0)
  b.goto(url + "/changes/log")
  said = b.js("Array.from(document.querySelectorAll('.c-table tbody tr'))"
              ".map(r => r.textContent).filter(t => t.includes("
              "'every flow'))[0] || ''")
  got = re.search(r"every flow \((\d+) forgotten\)", said)
  c.that(got is not None and before > 0 and int(got.group(1)) > 0,
         f"every flow was forgotten, and the log says how many "
         f"({said[:120]!r}, {before} before)")
  c.no_errors(b, "connections")

# ---- Network: DNS, NTP, Routes, Logging; Settings: Backup -------------

def _sheet(b, opener, sheet):
  """Open a service sheet from `opener` (a selector)."""
  b.js(f"document.querySelector({opener!r}).click()")
  b.wait(f"document.querySelector('#{sheet}').open", f"the sheet {sheet}")

def _sheet_save(b, sheet, fields):
  """Fill a service sheet and press Save; the sheet's refusal, or ''
  when the page went on."""
  for name, value in fields.items():
    if isinstance(value, bool):
      b.js(f"document.querySelector('#{sheet} [name={name}]').checked = "
           f"{'true' if value else 'false'}")
    else:
      b.js(f"document.querySelector('#{sheet} [name={name}]').value = "
           f"{value!r}")
  b.js(f"document.querySelector('#{sheet} [data-save]').click()")
  b.pump(0.8)
  if not b.js(f"!!document.querySelector('#{sheet}') && "
              f"document.querySelector('#{sheet}').open"):
    return ""
  # The server's refusal, or a typed field's that held the save back.
  said = b.js(REFUSAL % f"#{sheet}")
  if said:
    _forget(b, "/network/edit")
  return said

def _rows(b, attr):
  """Rows that carry data-<attr>, as {its value: the row's text}."""
  return b.js(
      "Object.fromEntries(Array.from(document.querySelectorAll("
      f"'tr[data-{attr}]')).map(r => [r.getAttribute('data-{attr}'), "
      "r.textContent.replace(/\\s+/g, ' ').trim()]))")

def _service_page(b, url, path):
  b.goto(url + path)
  b.wait("document.documentElement.dataset.servicesReady === 'true'",
         f"{path} to wire itself up")

def _service_looks(b, c, url, shots, path, slug, sheet_opener, sheet):
  """A service page and its sheet in both themes at 1440 and 390 px,
  and compact: nothing overlaps or is cut, every text can be read."""
  try:
    for theme in ("dark", "light"):
      _set_pref(b, url, "theme", theme)
      for w, h in (DESKTOP, PHONE):
        b.size(w, h)
        _service_page(b, url, path)
        b.pump(0.4)
        where = f"{slug}, {theme} at {w}px"
        for problem in b.js(LAYOUT_AUDIT):
          c.that(False, f"{where}: {problem}")
        c.that(b.js("document.documentElement.scrollWidth <= "
                    "window.innerWidth + 1"),
               f"{where}: the page does not scroll sideways")
        _legible(b, c, where, ".c-toolbar, .c-content", 8)
        b.shot(shots / f"{slug}-{theme}-{w}.png")
        if sheet:
          _sheet(b, sheet_opener, sheet)
          b.pump(0.3)
          _legible(b, c, f"{where}, the sheet", f"#{sheet}", 4)
          lost = b.js(
              f"Array.from(document.querySelectorAll('#{sheet} input, "
              f"#{sheet} select, #{sheet} button:not(.c-info)'))"
              ".filter(e => e.checkVisibility()).filter(e => { const r = "
              "e.getBoundingClientRect(); return r.left < -1 || "
              "r.right > innerWidth + 1 || "
              "(e.type !== 'checkbox' && r.height < 20); })"
              ".map(e => e.name || e.id || e.textContent.trim())")
          c.that(not lost, f"{where}: every field and button of the "
                           f"sheet is inside the window ({lost})")
          b.shot(shots / f"{slug}-sheet-{theme}-{w}.png")
          b.js(f"document.querySelector('#{sheet} [data-sheet-close]')"
               ".click()")
        c.no_errors(b, where)
    b.size(*DESKTOP)
    _set_pref(b, url, "theme", "dark")
    _set_pref(b, url, "density", "compact")
    _service_page(b, url, path)
    b.pump(0.4)
    for problem in b.js(LAYOUT_AUDIT):
      c.that(False, f"{slug}, compact: {problem}")
    b.shot(shots / f"{slug}-dark-compact-1440.png")
  finally:
    b.size(*DESKTOP)
    _set_pref(b, url, "theme", "dark")
    _set_pref(b, url, "density", "comfortable")

def _review_lists(b, c, url, group, words):
  """Changes, Pending has the edit as group `group`, saying `words` in
  words; what the group says. (The CLI verb of each edit is no longer
  listed: the group's diff is the record of what it writes.)"""
  b.goto(url + "/changes/pending")
  said = _changes_words(b, group)
  c.that(words in said,
         f"Changes has {group} saying {words!r} ({said[:240]!r})")
  return said

def dns_checks(b, c, url, shots):
  """Network, DNS: a forwarder and a host record, in their sheets, as
  edits of the system candidate. Nothing is applied; no candidate is
  left."""
  path = "/network/dns"
  _post(b, "/network/discard", {})
  try:
    _service_page(b, url, path)
    c.that("No forwarder" in b.js(
        "document.querySelector('#dns-forwarders').textContent"),
           "a box that forwards for no zone says so")
    # ---- a forwarder: refused where it is wrong, then taken
    _sheet(b, "#dns-forwarder-new", "dns-forwarder-sheet")
    said = _sheet_save(b, "dns-forwarder-sheet",
                       {"zone": "lan", "upstreams": "dns.example"})
    c.that("is not an address" in said,
           f"a resolver that is a name is refused in the sheet ({said!r})")
    b.shot(shots / "dns-forwarder-refused.png")
    said = _sheet_save(b, "dns-forwarder-sheet",
                       {"upstreams": "9.9.9.9, 1.1.1.1"})
    c.that(said == "", f"a forwarder is taken ({said!r})")
    b.wait("!!document.querySelector('tr[data-forwarder=lan]')",
           "the forwarder to be a row")
    row = _rows(b, "forwarder").get("lan", "")
    c.that("10.9.0.1" in row and "9.9.9.9, 1.1.1.1" in row and
           "candidate" in row,
           f"its row says where it answers, whom it asks and that it is "
           f"the candidate's ({row!r})")
    # ---- a host record
    _sheet(b, "#dns-host-new", "dns-host-sheet")
    said = _sheet_save(b, "dns-host-sheet",
                       {"name": "nas lab", "address": "10.9.0.7"})
    c.that("is not a name" in said,
           f"a name with a space is refused ({said!r})")
    said = _sheet_save(b, "dns-host-sheet",
                       {"name": "nas.lab.example", "address": "the NAS"})
    c.that("is not an IPv4 or IPv6 address" in said,
           f"an address that is not one is refused ({said!r})")
    said = _sheet_save(b, "dns-host-sheet", {"address": "10.9.0.7"})
    c.that(said == "", f"a host record is taken ({said!r})")
    b.wait("!!document.querySelector('tr[data-host]')",
           "the record to be a row")
    c.that("nas.lab.example 10.9.0.7" in _rows(b, "host"),
           "the record is listed with its address")
    # Changed in the sheet: another name for the same address.
    _sheet(b, "tr[data-host] [data-sheet-fill]", "dns-host-sheet")
    c.that(b.js("document.querySelector('#dns-host-sheet [name=name]')"
                ".value") == "nas.lab.example",
           "the sheet opens with the record")
    said = _sheet_save(b, "dns-host-sheet", {"name": "store.lab.example"})
    c.that(said == "", f"a rename is taken ({said!r})")
    b.wait("document.readyState === 'complete' && "
           "!!document.querySelector('tr[data-host]')", "the page")
    hosts = _rows(b, "host")
    c.that(list(hosts) == ["store.lab.example 10.9.0.7"],
           f"one record, under the new name ({list(hosts)})")
    edits = _review_lists(b, c, url, "sys-dns",
                          "lan: upstream 9.9.9.9, 1.1.1.1")
    c.that("store.lab.example → 10.9.0.7" in edits,
           "and the host record in words")
    diff = _changes_diff(b)
    c.that("dns_hosts:" in diff and "name: store.lab.example" in diff and
           "upstream: [9.9.9.9, 1.1.1.1]" in diff,
           "the diff is the lines the verbs write")
    c.that(not b.js("document.querySelector('#chg-apply').disabled"),
           "the validator takes the candidate")
    _service_looks(b, c, url, shots, path, "dns", "#dns-host-new",
                   "dns-host-sheet")
    # ---- removed again, each after being told
    _service_page(b, url, path)
    b.js("document.querySelector('tr[data-host] [data-post]').click()")
    facts = _dialog(b, c, "remove a host record")
    c.that("candidate" in facts["effect"] and "asked upstream" in
           facts["effect"], "removing a record says what follows")
    _dialog_press(b)
    b.wait("document.readyState === 'complete' && "
           "!document.querySelector('tr[data-host]')", "the record to go")
    _sheet(b, "tr[data-forwarder=lan] [data-sheet-fill]",
           "dns-forwarder-sheet")
    c.that(b.js("document.querySelector('#dns-forwarder-sheet "
                "[name=zone]').disabled && document.querySelector("
                "'#dns-forwarder-sheet [name=upstreams]').value") ==
           "9.9.9.9 1.1.1.1",
           "a forwarder's sheet opens with its zone fixed and its "
           "resolvers")
    b.js("document.querySelector('#dns-forwarder-sheet [data-if-exists]')"
         ".click()")
    _dialog(b, c, "remove a forwarder")
    _dialog_press(b)
    b.wait("document.readyState === 'complete' && "
           "!document.querySelector('tr[data-forwarder]')",
           "the forwarder to go")
    c.no_errors(b, "dns")
  finally:
    _post(b, "/network/discard", {})

def ntp_checks(b, c, url, shots, box):
  """Network, NTP: the time service in its sheet, and the clock, which
  is read. Nothing is applied."""
  path = "/network/ntp"
  _post(b, "/network/discard", {})
  try:
    _service_page(b, url, path)
    trust = b.js("document.querySelector('#ntp-clock-facts').dataset.trust")
    words = b.js("document.querySelector('#ntp-clock-facts .c-word')"
                 ".textContent")
    c.that(trust in ("synchronised", "not-yet-synchronised",
                     "no-time-source", "unknown") and words != "",
           f"the page says what the clock is ({trust}: {words!r})")
    if box:
      _, cli = _box(box, "einheit-f", "show", "time")
      flat = " ".join(cli.replace("│", " ").split())
      c.that(trust.replace("-", " ") in flat.replace("-", " ") or
             words in flat,
             f"and it is what einheit-f show time says ({flat[:160]!r})")
    c.that(b.js("!document.querySelector('#ntp-clock [data-post]') && "
                "!document.querySelector('#ntp-clock input')"),
           "the clock is read and has no control")
    _sheet(b, "#ntp-new", "ntp-sheet")
    said = _sheet_save(b, "ntp-sheet",
                       {"zone": "lan", "upstreams": "pool.ntp.org; reboot"})
    c.that("is not a time server" in said,
           f"what is not a host name is refused in the sheet ({said!r})")
    said = _sheet_save(b, "ntp-sheet",
                       {"upstreams": "pool.ntp.org 192.0.2.123",
                        "serve": True})
    c.that(said == "", f"a time service is taken ({said!r})")
    b.wait("!!document.querySelector('tr[data-ntp=lan]')", "its row")
    row = _rows(b, "ntp").get("lan", "")
    c.that("pool.ntp.org, 192.0.2.123" in row and "yes, on 10.9.0.1" in row
           and "candidate" in row,
           f"its row says where the time comes from and that the zone is "
           f"served ({row!r})")
    _review_lists(b, c, url, "sys-ntp",
                  "serve lan · upstream pool.ntp.org, 192.0.2.123")
    c.that(not b.js("document.querySelector('#chg-apply').disabled"),
           "the validator takes the candidate")
    _service_looks(b, c, url, shots, path, "ntp",
                   "tr[data-ntp=lan] [data-sheet-fill]", "ntp-sheet")
    _service_page(b, url, path)
    _sheet(b, "tr[data-ntp=lan] [data-sheet-fill]", "ntp-sheet")
    c.that(b.js("document.querySelector('#ntp-sheet [name=serve]')"
                ".checked"), "the sheet opens with Serve ticked")
    said = _sheet_save(b, "ntp-sheet", {"serve": False})
    c.that(said == "", f"serving is taken back ({said!r})")
    b.wait("document.readyState === 'complete' && "
           "!!document.querySelector('tr[data-ntp=lan]')", "the page")
    c.that("yes, on" not in _rows(b, "ntp").get("lan", ""),
           "the row no longer says the zone is served")
    c.no_errors(b, "ntp")
  finally:
    _post(b, "/network/discard", {})

def logging_checks(b, c, url, shots):
  """Network, Logging: a collector in its sheet. Nothing is applied, so
  there is nothing to test a line against, and the page says so."""
  path = "/network/logging"
  _post(b, "/network/discard", {})
  try:
    _service_page(b, url, path)
    c.that("No collector" in b.js(
        "document.querySelector('#logging-targets').textContent"),
           "a box that copies its log nowhere says what that means")
    c.that(b.js("!document.querySelector('[data-log-test]')"),
           "with no collector applied there is no test to send")
    got = _post(b, "/network/logging/test", {})
    c.that('"ok":false' in got[1] and "apply a collector first" in got[1],
           f"and the server says the same ({got[1][:90]})")
    _sheet(b, "#log-new", "log-sheet")
    c.that(b.js("[document.querySelector('#log-sheet [name=port]').value, "
                "document.querySelector('#log-sheet [name=protocol]')"
                ".value]") == ["514", "udp"],
           "a new collector starts at 514 over udp")
    said = _sheet_save(b, "log-sheet", {"host": "log host"})
    c.that("is not a collector" in said,
           f"a host with a space is refused ({said!r})")
    said = _sheet_save(b, "log-sheet", {"host": "192.0.2.5",
                                        "port": "70000"})
    c.that("is not from 1 to 65535" in said,
           f"a port out of range is refused ({said!r})")
    b.shot(shots / "logging-refused.png")
    said = _sheet_save(b, "log-sheet", {"port": "6514", "protocol": "tcp"})
    c.that(said == "", f"a collector is taken ({said!r})")
    b.wait("!!document.querySelector('tr[data-log-target]')", "its row")
    row = _rows(b, "log-target").get("192.0.2.5", "")
    c.that("6514" in row and "tcp" in row and "once applied" in row and
           "candidate" in row,
           f"its row says the port, the transport and that it is not "
           f"applied yet ({row!r})")
    _review_lists(b, c, url, "sys-logging", "192.0.2.5:6514 · tcp")
    _service_looks(b, c, url, shots, path, "logging", "#log-new",
                   "log-sheet")
    _service_page(b, url, path)
    b.js("document.querySelector('tr[data-log-target] [data-post]')"
         ".click()")
    _dialog(b, c, "remove a collector")
    _dialog_press(b)
    b.wait("document.readyState === 'complete' && "
           "!document.querySelector('tr[data-log-target]')",
           "the collector to go")
    c.no_errors(b, "logging")
  finally:
    _post(b, "/network/discard", {})

def _apply_and_confirm(b, c, url, what, comment=""):
  """Apply the network candidate with a one minute window and confirm
  it, from Changes."""
  _changes_apply(b, c, url, 1, comment=comment, what=what)
  _changes_end(b, c, url, "confirm", what)

def _kernel_routes(b, url):
  """The kernel's table as the Routes page shows it."""
  _service_page(b, url, "/network/routes")
  return _rows(b, "kernel-route")

def _fetch_backup(b):
  """Download the backup as the page's link would; [status, the
  Content-Disposition, the text]."""
  return b.js("fetch('/settings/backup/download', {credentials: "
              "'same-origin'}).then(r => r.text().then(t => [r.status, "
              "r.headers.get('Content-Disposition') || '', t]))")

def routes_and_backup_checks(b, c, url, shots, box):
  """Network, Routes and Settings, Backup, together because a backup is
  only worth restoring when it differs from the box: a static route is
  added in the sheet, applied by f-confd and seen in the kernel's table;
  a backup is taken; the route is removed and that applied; and the
  backup is put back into the candidates, where the route is again, and
  nowhere else. With a change rule set the apply is refused. Leaves the
  box as it found it."""
  to, via = "10.77.0.0/16", "10.9.0.254"
  _post(b, "/network/discard", {})
  _post(b, "/policy/discard", {})
  backup = ""
  try:
    before = _kernel_routes(b, url)
    c.that("10.9.0.0/24" in before and "on the link" in
           before["10.9.0.0/24"] and "lan0" in before["10.9.0.0/24"],
           f"the kernel's table has the LAN's own network on lan0 "
           f"({list(before)})")
    c.that(to not in before, f"and no route to {to} yet")
    c.that(b.js("!document.querySelector('#routes-kernel [data-post]') && "
                "!document.querySelector('#routes-kernel button')"),
           "the kernel's table is read and has no control")
    # ---- a route: refused where it is wrong, then taken
    _sheet(b, "#route-new", "route-sheet")
    said = _sheet_save(b, "route-sheet", {"to": "10.77.0.0",
                                          "via": via})
    c.that("is not a destination" in said,
           f"a destination without its prefix length is refused "
           f"({said!r})")
    said = _sheet_save(b, "route-sheet", {"to": to, "via": "the router"})
    c.that("is not a next hop" in said,
           f"a next hop that is not an address is refused ({said!r})")
    b.shot(shots / "routes-refused.png")
    said = _sheet_save(b, "route-sheet", {"via": via})
    c.that(said == "", f"a route is taken ({said!r})")
    b.wait("!!document.querySelector('tr[data-route]')", "its row")
    row = _rows(b, "route").get(to, "")
    c.that(via in row and "lan0" in row and "worked out" in row and
           "candidate" in row,
           f"its row says the next hop and the port that was worked out "
           f"({row!r})")
    _review_lists(b, c, url, "sys-routes", f"{to} via {via}")
    _service_looks(b, c, url, shots, "/network/routes", "routes",
                   "#route-new", "route-sheet")
    # ---- a change rule refuses the apply, beside the button
    if box:
      _box(box, "einheit-f", "set", "change-rule", "comment", "on",
           check=True)
      try:
        b.goto(url + "/changes/pending")
        said = _net_refusal(b, c, "comment: on")
        c.that("change rule `comment: on`" in said,
               f"a route is held by the box's change rules ({said[:80]!r})")
        b.shot(shots / "routes-refused-by-rule.png")
      finally:
        _box(box, "sh", "-c", "rm -f /etc/f/change-rules.yaml")
        _box(box, "einheit-f", "show", "change-rules")
    # ---- applied by f-confd: the kernel has it
    _apply_and_confirm(b, c, url, "the route")
    after = _kernel_routes(b, url)
    c.that(to in after and via in after[to] and "lan0" in after[to],
           f"once applied the kernel's table has the route "
           f"({after.get(to)!r})")
    c.that("candidate" not in _rows(b, "route").get(to, ""),
           "and its row is the configuration's, not a candidate's")
    if box:
      _, cli = _box(box, "einheit-f", "show", "routes")
      c.that(to in cli and via in cli,
             "einheit-f show routes lists it")
    b.shot(shots / "routes-applied-1440.png")

    # ---- a backup, with the route in it
    b.goto(url + "/settings/backup")
    b.wait("document.documentElement.dataset.backupReady === 'true'",
           "the Backup page to wire itself up")
    c.has(b, "#backup-download", "an admin is offered the download")
    status, disposition, backup = _fetch_backup(b)
    c.that(status == 200 and re.search(
        r'attachment; filename="[A-Za-z0-9.-]+-\d{8}T\d{6}Z\.f-backup"',
        disposition) is not None,
           f"the download is a file named after the box and the time "
           f"({disposition!r})")
    c.that(to in backup and "default drop" in backup and
           "digest" in backup,
           "it holds the system configuration with the route, the "
           "policy, and a digest")
    if box:
      _, cli = _box(box, "einheit-f", "save", "config")
      same = [line for line in cli.splitlines() if to in line]
      c.that(bool(same) and all(line in backup for line in same),
             "and says of the route what einheit-f save config says")

    # ---- the route removed again, and that applied
    _service_page(b, url, "/network/routes")
    b.js("document.querySelector('tr[data-route] [data-post]').click()")
    facts = _dialog(b, c, "remove a route")
    c.that("candidate" in facts["effect"], "removing says it is the "
                                           "candidate that changes")
    _dialog_press(b)
    b.wait("document.readyState === 'complete' && "
           "!document.querySelector('tr[data-route]')", "the route to go")
    _apply_and_confirm(b, c, url, "the removal")
    c.that(to not in _kernel_routes(b, url),
           "once that is applied the kernel no longer has the route")

    # ---- what is not a backup is refused before anything is staged
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="f-backup-"))
    (tmp / "good.f-backup").write_text(backup)
    (tmp / "words.f-backup").write_text("these are just words\n")
    (tmp / "edited.f-backup").write_text(
        backup.replace(via, "10.9.0.253"))
    (tmp / "cut.f-backup").write_text(backup[:len(backup) // 2])
    (tmp / "binary.f-backup").write_bytes(b"\x00\x01\xff" * 100)
    (tmp / "big.f-backup").write_text("a" * (1024 * 1024 + 10))
    b.goto(url + "/settings/backup")
    b.wait("document.documentElement.dataset.backupReady === 'true'",
           "the page")
    error = "document.querySelector('#restore-error')"
    for name, why in (("words", "not a backup"), ("edited", "digest"),
                      ("cut", ""), ("binary", "not text"),
                      ("big", "at most")):
      b.set_files("#restore-file", [str(tmp / f"{name}.f-backup")])
      b.js("document.querySelector('#restore-file').dispatchEvent("
           "new Event('change', {bubbles: true}))")
      b.wait(f"!{error}.hidden", f"{name}: to be refused")
      said = b.js(f"{error}.textContent")
      c.that(why.lower() in said.lower() and
             b.js("document.querySelector('#restore-plan').hidden"),
             f"a file that is {name} is refused and nothing is offered "
             f"to stage ({said[:110]!r})")
      _forget(b, "/settings/backup/check")
      b.js(f"{error}.hidden = true")
    b.shot(shots / "backup-refused.png")
    got = _post(b, "/settings/backup/check",
                {"document": "a" * (2 * 1024 * 1024 + 8192)})
    c.that(got[0] == 413,
           f"an upload past the cap is refused by the server before it "
           f"is parsed ({got[0]})")
    got = _post(b, "/settings/backup/restore", {"document": "words"})
    c.that(got[0] == 400 and '"ok":false' in got[1],
           "a restore of what is not a backup stages nothing")

    # ---- the backup, read and put into the candidates
    b.set_files("#restore-file", [str(tmp / "good.f-backup")])
    b.js("document.querySelector('#restore-file').dispatchEvent("
         "new Event('change', {bubbles: true}))")
    b.wait("!document.querySelector('#restore-plan').hidden",
           "the box to say what the backup would mean here")
    facts = b.js("document.querySelector('#restore-facts').textContent")
    verdict = b.js("document.querySelector('#restore-verdict').textContent")
    c.that("the system configuration, the policy" in facts and
           "It fits this box" in verdict and
           not b.js("document.querySelector('#restore-stage').disabled"),
           f"the page says what it carries and that it fits "
           f"({verdict[:80]!r})")
    ports = b.js("document.querySelector('#restore-findings').textContent")
    c.that("lan0" in ports,
           f"and names the ports it was checked against ({ports[:120]!r})")
    b.shot(shots / "backup-plan-1440.png")
    b.js("document.querySelector('#restore-stage').click()")
    facts = _dialog(b, c, "put a backup into the candidates",
                    shots / "backup-stage")
    c.that("The box itself is not touched" in facts["effect"] and
           "replaced" in facts["effect"],
           f"it says what is replaced and that the box is not touched "
           f"({facts['effect'][:90]!r})")
    _dialog_press(b)
    b.wait("document.readyState === 'complete' && "
           "!!document.querySelector('#restore-staged') && "
           "!document.querySelector('#restore-staged').hidden",
           "the page to say what was staged")
    said = b.js("document.querySelector('#restore-staged').textContent")
    c.that("its system configuration is your network candidate" in said
           and "Nothing was applied" in said and
           "the policy is the one your candidate has already" in said,
           f"the system configuration was staged, the policy was the "
           f"same, and nothing was applied ({said!r})")
    c.has(b, "#review-network", "the way on is the network review")
    b.shot(shots / "backup-staged-1440.png")
    c.that(to not in _kernel_routes(b, url),
           "the box itself is as it was: the kernel has no such route")
    if box:
      _, text = _box(box, "cat", "/etc/f/system.yaml")
      c.that(to not in text, "and system.yaml on the box is untouched")
    c.that("candidate" in _rows(b, "route").get(to, ""),
           "the route is back, in the candidate")
    b.goto(url + "/changes/pending")
    diff = _changes_diff(b)
    # The edit's name (a restore) is in the change log, not on the page.
    c.that(to in diff and to in _changes_words(b, "sys-routes"),
           "Changes shows the backup's route as a diff, and in words")
    c.that(not b.js("document.querySelector('#chg-apply').disabled"),
           "and it goes on from there like any network change")
    for theme in ("dark", "light"):
      _set_pref(b, url, "theme", theme)
      for w, h in (DESKTOP, PHONE):
        b.size(w, h)
        b.goto(url + "/settings/backup")
        b.pump(0.4)
        where = f"backup, {theme} at {w}px"
        for problem in b.js(LAYOUT_AUDIT):
          c.that(False, f"{where}: {problem}")
        c.that(b.js("document.documentElement.scrollWidth <= "
                    "window.innerWidth + 1"),
               f"{where}: the page does not scroll sideways")
        _legible(b, c, where, ".c-toolbar, .c-content", 6)
        b.shot(shots / f"backup-{theme}-{w}.png")
        c.no_errors(b, where)
    b.size(*DESKTOP)
    _set_pref(b, url, "theme", "dark")
    c.no_errors(b, "routes and backup")
  finally:
    b.size(*DESKTOP)
    _set_pref(b, url, "theme", "dark")
    _post(b, "/network/discard", {})
    _post(b, "/policy/discard", {})
    if box:
      _, text = _box(box, "cat", "/etc/f/system.yaml")
      if to in text:
        _box(box, "einheit-f", "no", "route", to)
        _box(box, "einheit-f", "confirm", "system")

def services_lesser_checks(c, args, url, user, password):
  """What an operator and a viewer get of these pages."""
  v = Browser(args.chromium)
  try:
    v.size(*DESKTOP)
    _login_as(v, url, user, password)
    role = v.js("document.querySelector('#c-user-menu .c-muted')"
                ".textContent")
    v.goto(url + "/settings/backup")
    v.wait("!!document.querySelector('#backup-page')", "the Backup page")
    c.that(v.js("!document.querySelector('#restore-file') && "
                "!document.querySelector('#restore-stage')"),
           f"a {role} is offered no restore")
    got = _post(v, "/settings/backup/restore", {"document": "x"})
    c.that(got[0] == 403 and "admin" in got[1],
           f"and the server refuses a {role}'s restore ({got[1][:80]})")
    got = _post(v, "/settings/backup/check", {"document": "x"})
    c.that(got[0] == 403, f"and their check of one ({got[0]})")
    status, _, text = _fetch_backup(v)
    if role == "viewer":
      c.that(v.js("!document.querySelector('#backup-download')") and
             status == 403 and "system_yaml" not in text,
             f"a viewer is offered no download and gets none ({status})")
      for path in ("/network/dns", "/network/ntp", "/network/routes",
                   "/network/logging"):
        v.goto(url + path)
        v.wait("!!document.querySelector('[data-service-page]')", path)
        c.that(v.js("!document.querySelector('[data-service-page] "
                    "[data-post]') && !document.querySelector('dialog."
                    "c-sheet') && !document.querySelector("
                    "'[data-sheet-fill]') && !document.querySelector("
                    "'[data-log-test]')"),
               f"a viewer sees {path} and no control on it")
        c.has(v, "[data-readonly]", f"{path}: and is told why")
        v.shot(args.shots / f"{path.strip('/').replace('/', '-')}-viewer"
               ".png")
      for body in ({"op": "dns", "zone": "lan", "upstreams": "9.9.9.9"},
                   {"op": "dns_host", "name": "nas",
                    "address": "10.9.0.7"},
                   {"op": "ntp", "zone": "lan", "upstreams": "a.example"},
                   {"op": "route", "to": "10.77.0.0/16",
                    "via": "10.9.0.254"},
                   {"op": "log_remote", "host": "192.0.2.5"},
                   {"op": "restore", "document": "zones: {}\n"}):
        got = _post(v, "/network/edit", body)
        c.that('"ok":false' in got[1],
               f"the server refuses a viewer's {body['op']}")
      got = _post(v, "/network/logging/test", {})
      c.that(got[0] == 403, "and a viewer's log test")
    else:
      c.that(v.js("!!document.querySelector('#backup-download')") and
             status == 200 and "digest" in text,
             f"an {role} takes a backup ({status})")
    v.pump(0.3)
    v.errors.clear()
  finally:
    v.close()

# ---- Network: Diagnostics ---------------------------------------------

def _forward_sheet(b, opener):
  """Open the forward sheet from `opener` (a selector)."""
  b.js(f"document.querySelector({opener!r}).click()")
  b.wait("document.querySelector('#forward-sheet').open",
         "the forward sheet")

def _forward_save(b, fields):
  """Fill the forward sheet and press Save; the sheet's refusal, or ''
  when the page went on."""
  for name, value in fields.items():
    b.js(f"document.querySelector('#forward-form [name={name}]').value = "
         f"{value!r}")
  b.js("document.querySelector('#forward-save').click()")
  b.pump(0.8)
  if not b.js("!!document.querySelector('#forward-sheet') && "
              "document.querySelector('#forward-sheet').open"):
    return ""
  # The server's refusal, or a typed field's that held the save back.
  said = b.js(REFUSAL % "#forward-sheet")
  if said:
    _forget(b, "/policy/forwards/edit")
  return said

def _forward_rows(b):
  """The forwards the page lists, as {"zone proto/port": cells}."""
  return b.js(
      "Object.fromEntries(Array.from(document.querySelectorAll("
      "'[data-forward-row]')).map(r => [r.dataset.forwardRow, "
      "Array.from(r.cells).map(e => e.textContent.trim())]))")

def forwards_checks(b, c, url, shots, box):
  """Policy, Forwards: a forward added, changed and removed in the
  sheet, as edits of the policy candidate that write what `set forward`
  writes; what is not a forward refused where it is typed. With `box`,
  one is applied with a window, seen in the policy file and by the CLI,
  and removed again. Leaves no candidate and no forward."""
  path = "/policy/forwards"
  pair = ("dnat to 10.9.0.20:8080 if pkt.proto == tcp and pkt.dst_port "
          "== 9480")
  _post(b, "/policy/discard", {})
  try:
    b.goto(url + path)
    b.wait("document.documentElement.dataset.forwardsReady === 'true'",
           "the Forwards page to wire itself up")
    c.that(b.js("!!document.querySelector('.c-rail [aria-current=page]') "
                "&& document.querySelector('.c-rail [aria-current=page]')"
                ".textContent.includes('Forwards')"),
           "Forwards is an entry of Policy in the navigation")
    c.has(b, "#forwards-empty", "a policy with no forward says so")
    b.shot(shots / "forwards-empty-1440.png")

    # ---- what is not a forward is refused in the sheet
    _forward_sheet(b, "#forward-new")
    zones = b.js("Array.from(document.querySelectorAll('#forward-form "
                 "[name=zone] option')).map(o => o.value)")
    c.that("wan" in zones and "lan" in zones,
           f"the sheet offers the zones that have rules ({zones})")
    said = _forward_save(b, {"zone": "wan", "proto": "tcp",
                             "port": "9480-9490", "target": "10.9.0.20"})
    c.that("is not one port" in said and "single target port" in said,
           f"a range of ports is refused, with why FWL cannot forward "
           f"one ({said!r})")
    b.shot(shots / "forwards-range-refused.png")
    said = _forward_save(b, {"port": "9480", "target": "rig.example"})
    c.that("is not an IPv4 address" in said,
           f"a name is not a target ({said!r})")
    said = _forward_save(b, {"target": "192.0.2.77"})
    c.that("not in the subnet of any zone" in said,
           f"a target in no zone of the box is refused, saying so "
           f"({said!r})")
    said = _forward_save(b, {"target": "10.9.0.20", "from": "the office"})
    c.that("is not an IPv4 address or prefix" in said,
           f"a source that is not one is refused ({said!r})")
    # ---- a forward, as one edit of the candidate
    said = _forward_save(b, {"from": "", "target_port": "8080"})
    c.that(said == "", f"a forward is taken ({said!r})")
    b.wait("!!document.querySelector('[data-forward-row]')",
           "the forward to be a row")
    rows = _forward_rows(b)
    row = rows.get("wan tcp/9480", [])
    c.that(len(row) >= 5 and row[1] == "tcp/9480" and
           row[2] == "10.9.0.20:8080" and row[3] == "lan" and
           row[4] == "anyone" and "candidate" in row[0],
           f"its row says the port, the target, the zone the target is "
           f"in, and that it is the candidate's ({rows})")
    c.that("candidate: 1 edit" in b.js(
        "document.querySelector('#candidate-note').textContent"),
           "it is one edit of the policy candidate")
    b.goto(url + "/changes/pending")
    diff = _changes_diff(b)
    c.that(pair in diff and "redirect to lan if pkt.proto == tcp and "
           "pkt.dst_port == 9480" in diff,
           "the candidate's diff is the dnat and the redirect with one "
           "guard")
    c.that(not b.js("document.querySelector('#chg-apply').disabled"),
           "the candidate compiles and may be applied")
    if box:
      # What the CLI would have written for the same words.
      _, text = _box(box, "cat", "/etc/f/rules.fw")
      c.that("9480" not in text,
             "nothing is in the policy file before the apply")
    # ---- changed in the sheet: another target, a source
    b.goto(url + path)
    b.wait("document.documentElement.dataset.forwardsReady === 'true'",
           "the page")
    _forward_sheet(b, "[data-forward-row] [data-forward]")
    opened = b.js("(function () { var f = document.querySelector("
                  "'#forward-form'); return [f.elements.zone.value, "
                  "f.elements.zone.disabled, f.elements.proto.value, "
                  "f.elements.port.value, f.elements.target.value, "
                  "f.elements.target_port.value]; })()")
    c.that(opened == ["wan", True, "tcp", "9480", "10.9.0.20", "8080"],
           f"the sheet opens with what the policy says ({opened})")
    said = _forward_save(b, {})
    c.that("nothing to change" in said,
           f"a save that changes nothing says so ({said!r})")
    said = _forward_save(b, {"target": "10.9.0.21",
                             "from": "203.0.113.0/24"})
    c.that(said == "", f"a change is taken ({said!r})")
    b.wait("document.readyState === 'complete' && "
           "!!document.querySelector('[data-forward-row]')", "the page")
    rows = _forward_rows(b)
    row = rows.get("wan tcp/9480", [])
    c.that(len(rows) == 1 and len(row) >= 5 and
           row[2] == "10.9.0.21:8080" and row[4] == "203.0.113.0/24",
           f"the row is the changed forward, and there is one ({rows})")
    # A second one, so the list has two zones' worth to draw.
    got = _post(b, "/policy/forwards/edit",
                {"op": "set", "zone": "wan", "proto": "udp",
                 "port": "9481", "target": "10.9.0.22"})
    c.that('"ok":true' in got[1], f"a second forward ({got[1][:80]})")
    for theme in ("dark", "light"):
      _set_pref(b, url, "theme", theme)
      for w, h in (DESKTOP, PHONE):
        b.size(w, h)
        b.goto(url + path)
        b.pump(0.5)
        where = f"forwards, {theme} at {w}px"
        for problem in b.js(LAYOUT_AUDIT):
          c.that(False, f"{where}: {problem}")
        c.that(b.js("document.documentElement.scrollWidth <= "
                    "window.innerWidth + 1"),
               f"{where}: the page does not scroll sideways")
        _legible(b, c, where, ".c-toolbar, #forwards-page", 12)
        b.shot(shots / f"forwards-{theme}-{w}.png")
        _forward_sheet(b, "#forward-new")
        b.pump(0.3)
        _legible(b, c, f"{where}, the sheet", "#forward-sheet", 8)
        lost = b.js(
            "Array.from(document.querySelectorAll('#forward-sheet input, "
            "#forward-sheet select, #forward-sheet button:not(.c-info)'))"
            ".filter(e => e.checkVisibility()).filter(e => { const r = "
            "e.getBoundingClientRect(); return r.left < -1 || "
            "r.right > innerWidth + 1 || r.height < 20; })"
            ".map(e => e.name || e.id || e.textContent.trim())")
        c.that(not lost, f"{where}: every field and button of the sheet "
                         f"is inside the window ({lost})")
        b.shot(shots / f"forwards-sheet-{theme}-{w}.png")
        b.js("document.querySelector('#forward-sheet [data-sheet-close]')"
             ".click()")
        c.no_errors(b, where)
    b.size(*DESKTOP)
    _set_pref(b, url, "theme", "dark")
    _set_pref(b, url, "density", "compact")
    b.goto(url + path)
    b.pump(0.4)
    for problem in b.js(LAYOUT_AUDIT):
      c.that(False, f"forwards, compact: {problem}")
    b.shot(shots / "forwards-dark-compact-1440.png")
    _set_pref(b, url, "density", "comfortable")

    # ---- removed from its row, after being told what goes
    b.goto(url + path)
    b.wait("document.documentElement.dataset.forwardsReady === 'true'",
           "the page")
    b.js("document.querySelector('[data-forward-row=\"wan udp/9481\"] "
         "[data-forward-remove]').click()")
    facts = _dialog(b, c, "remove a forward", shots / "forwards-remove")
    c.that("Both of its rules" in facts["effect"] and
           "candidate" in facts["effect"] and
           facts["ok"].strip() == "Remove",
           f"removing says that both rules go, in the candidate "
           f"({facts['effect'][:80]!r})")
    _dialog_press(b)
    b.wait("document.readyState === 'complete' && "
           "document.querySelectorAll('[data-forward-row]').length === 1",
           "the forward to be gone from the list")

    # ---- a change rule refuses the apply, the page says which
    if box:
      _box(box, "einheit-f", "set", "change-rule", "comment", "on",
           check=True)
      try:
        b.goto(url + "/changes/pending")
        said = _net_refusal(b, c, "comment: on")
        c.that("change rule `comment: on`" in said,
               f"a forward is held by the box's change rules like any "
               f"policy change ({said[:90]!r})")
        b.shot(shots / "forwards-refused-by-rule.png")
      finally:
        _box(box, "sh", "-c", "rm -f /etc/f/change-rules.yaml")
        _box(box, "einheit-f", "show", "change-rules")
      # ---- applied with a window: the file, the CLI and fd agree
      _changes_apply(b, c, url, 1, what="the forward")
      _, text = _box(box, "cat", "/etc/f/rules.fw")
      c.that("dnat to 10.9.0.21:8080 if pkt.proto == tcp and pkt.dst_port "
             "== 9480 and pkt.src_ip in 203.0.113.0/24" in text and
             "redirect to lan if pkt.proto == tcp and pkt.dst_port == 9480 "
             "and pkt.src_ip in 203.0.113.0/24" in text,
             "the applied policy file holds the pair, with one guard")
      _, shown = _box(box, "einheit-f", "show", "policy")
      c.that("dnat to 10.9.0.21:8080" in shown,
             "einheit-f show policy lists it")
      _changes_end(b, c, url, "confirm", "the forward")
      b.goto(url + path)
      rows = _forward_rows(b)
      row = rows.get("wan tcp/9480", [])
      c.that(len(row) >= 1 and "candidate" not in row[0],
             f"once applied the row is the loaded policy's, not a "
             f"candidate's ({rows})")
      # The CLI takes it away again: what the console wrote is what
      # `no forward` looks for.
      rc, out = _box(box, "einheit-f", "no", "forward", "wan", "tcp",
                     "9480")
      flat = " ".join(out.replace("│", " ").split())
      c.that(rc == 0 and "remove forward" in flat,
             f"einheit-f no forward removes what the console wrote "
             f"({flat[:120]!r})")
      _box(box, "einheit-f", "confirm")
      b.goto(url + path)
      c.has(b, "#forwards-empty",
            "and the page has no forward once the CLI removed it")
    c.no_errors(b, "forwards")
  finally:
    b.size(*DESKTOP)
    _set_pref(b, url, "theme", "dark")
    _post(b, "/policy/discard", {})

def catchup_lesser_checks(c, args, url, user, password):
  """What somebody who is not an admin gets of the above: the lists,
  the timeouts to read, and no control; the server refuses the rest."""
  v = Browser(args.chromium)
  try:
    v.size(*DESKTOP)
    _login_as(v, url, user, password)
    role = v.js("document.querySelector('#c-user-menu .c-muted')"
                ".textContent")
    v.goto(url + "/traffic/connections")
    v.wait("!!document.querySelector('#ct-foot')", "the Connections page")
    c.that(v.js("!document.querySelector('[data-forget-flow]') && "
                "!document.querySelector('#ct-forget-all') && "
                "!document.querySelector('#ct-settings-sheet input') && "
                "!document.querySelector('#ct-settings-save')"),
           f"a {role} is offered no forget button and no field")
    v.js("document.querySelector('#ct-settings-open').click()")
    v.wait("document.querySelector('#ct-settings-sheet').open",
           f"the timeouts, for a {role}")
    c.that(v.js("document.querySelectorAll('#ct-kinds .c-kv').length") == 8
           and "An admin sets them" in v.js(
               "document.querySelector('#ct-settings-sheet').textContent"),
           f"a {role} reads the eight timeouts and is told whose they are")
    v.shot(args.shots / f"connections-timeouts-{role}.png")
    v.js("document.querySelector('#ct-settings-sheet [data-sheet-close]')"
         ".click()")
    for path, body in (
        ("/traffic/conntrack/set", {"icmp": "31"}),
        ("/traffic/conntrack/forget",
         {"all": True, "confirm": "forget all"}),
        ("/traffic/conntrack/forget",
         {"proto": "tcp", "src": "10.9.0.2", "src_port": 1,
          "dst": "10.9.0.1", "dst_port": 2})):
      got = _post(v, path, body)
      c.that(got[0] == 403 and "admin" in got[1],
             f"the server refuses a {role}'s {path} ({got[1][:80]})")
    if role == "viewer":
      v.goto(url + "/network/interfaces?iface=lan0")
      v.wait("!document.querySelector('[data-inspector]').hidden",
             "the port's panel, for a viewer")
      c.that(v.js("!document.querySelector('[name=gateway]')"),
             "a viewer has no gateway field")
      got = _post(v, "/network/edit", {"op": "address", "iface": "lan0",
                                       "mode": "static",
                                       "address": "10.9.0.1/24",
                                       "gateway": "10.9.0.254"})
      c.that('"ok":false' in got[1],
             f"and the server refuses a viewer's gateway ({got[1][:80]})")
      v.goto(url + "/policy/rules?zone=lan")
      c.that(v.js("!document.querySelector('#rule-form')"),
             "a viewer has no rule form to choose reject in")
      v.goto(url + "/policy/forwards")
      v.wait("!!document.querySelector('#forwards-list')",
             "the Forwards page, for a viewer")
      c.that(v.js("!document.querySelector('#forward-sheet') && "
                  "!document.querySelector('#forward-new') && "
                  "!document.querySelector('#forwards-page [data-post]')"),
             "a viewer sees the forwards and no sheet and no button")
      c.has(v, "[data-readonly]", "and is told why")
      got = _post(v, "/policy/forwards/edit",
                  {"op": "set", "zone": "wan", "proto": "tcp",
                   "port": "9480", "target": "10.9.0.20"})
      c.that(got[0] == 403 and '"ok":false' in got[1],
             f"the server refuses a viewer's forward ({got[1][:80]})")
      v.shot(args.shots / "forwards-viewer-1440.png")
    v.pump(0.3)
    v.errors.clear()
  finally:
    v.close()

def run_catchup(c, args, url, password, only):
  """`--only reject,gateway,conntrack,forwards`: as --user, who is an
  admin."""
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, args.user, password)
    role = b.js("document.querySelector('#c-user-menu .c-muted')"
                ".textContent")
    if role != "admin":
      c.that(False, f"--user is an admin, for the conntrack settings "
                    f"({role})")
      return
    if "reject" in only:
      print("reject: in the rule form and in the list")
      reject_checks(b, c, url, args.shots)
    if "gateway" in only:
      print("gateway: a static port's default route")
      gateway_checks(b, c, url, args.shots)
    if "conntrack" in only:
      print("conntrack: kinds, timeouts, fill level, forget")
      conntrack_checks(b, c, url, args.shots, args.box)
    if "forwards" in only:
      print("forwards: add, change, remove, apply")
      forwards_checks(b, c, url, args.shots, args.box)
    if "services" in only:
      print("dns: a forwarder and a host record")
      dns_checks(b, c, url, args.shots)
      print("ntp: the time service and the clock")
      ntp_checks(b, c, url, args.shots, args.box)
      print("logging: a collector")
      logging_checks(b, c, url, args.shots)
      print("routes and backup: applied, backed up, put back")
      routes_and_backup_checks(b, c, url, args.shots, args.box)
  finally:
    b.close()
  if "services" in only:
    for user, secret in ((args.policy_user, args.policy_password_file),
                         (args.viewer_user, args.viewer_password_file)):
      if user:
        print(f"services: as {user}")
        services_lesser_checks(c, args, url, user, pathlib.Path(
            secret).read_text().strip())
  if only & {"conntrack", "forwards"}:
    for user, secret in ((args.policy_user, args.policy_password_file),
                         (args.viewer_user, args.viewer_password_file)):
      if user:
        print(f"conntrack and the rest: as {user}")
        catchup_lesser_checks(c, args, url, user, pathlib.Path(
            secret).read_text().strip())

def run_policy_files(c, args, url, password, only):
  """`--only paste,policydir,rules`: FWL pasted in the builder, a policy
  in several files, and the rule sheet's Form and FWL, as the policy
  account."""
  user, secret = _policy_account(args, password)
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, user, secret)
    if "paste" in only:
      print("paste: FWL typed and pasted into the builder")
      paste_checks(b, c, url, args.shots)
    if "policydir" in only:
      print("policydir: split, file tabs, a zone file, review per file")
      policy_dir_checks(b, c, url, args.shots, args.box)
    if "rules" in only:
      print("rules: tools clear of the line, the sheet's Form and FWL")
      rule_sheet_checks(b, c, url, args.shots)
  finally:
    b.close()
  if "paste" in only and args.viewer_user:
    print("paste: a viewer")
    paste_viewer_checks(c, args, url, pathlib.Path(
        args.viewer_password_file).read_text().strip())

# What `--only polish` opens on a page before it measures: a path, and
# the control that opens a sheet or a dialog there ("" for the page as
# it is).
POLISH_PAGES = [(path, "") for path, _, _ in PAGES] + [
    ("/network/interfaces?iface=lan0", ""),
    ("/network/dns", "#dns-forwarder-new"),
    ("/network/dns", "#dns-host-new"),
    ("/network/ntp", "#ntp-new"),
    ("/network/logging", "#log-new"),
    ("/network/routes", "#route-new"),
    ("/network/dhcp", "#dhcp-server-new"),
    ("/policy/forwards", "#forward-new"),
    ("/policy/rules", "#rule-add"),
    ("/policy/tables", "#table-new"),
    ("/traffic/connections", "#ct-settings-open"),
]

def polish_checks(b, c, url, shots, tag):
  """Every page, sheet and dialog in both themes and both densities at
  1440 and 390 px: buttons centred, form rows on one line, title-bar
  buttons and sheet footers of one size on every page, action rows
  inset (POLISH_AUDIT)."""
  try:
    for theme in ("dark", "light"):
      for density in ("comfortable", "compact"):
        _set_pref(b, url, "theme", theme)
        _set_pref(b, url, "density", density)
        for w, h in (DESKTOP, PHONE):
          b.size(w, h)
          where = f"{tag}, {theme}, {density}, {w}px"
          heads, feet, problems = {}, {}, []
          for path, opener in POLISH_PAGES:
            b.goto(url + path)
            b.pump(0.5)
            if opener:
              if not b.js(f"!!document.querySelector({opener!r})"):
                c.that(False, f"{where}: {path} has {opener}")
                continue
              b.js(f"document.querySelector({opener!r}).click()")
              b.pump(0.6)
            got = b.js(POLISH_AUDIT)
            at = path + (" " + opener if opener else "")
            problems += [f"{at}: {p}" for p in got["bad"]]
            for face in got["heads"]:
              heads.setdefault(face, at)
            for face in got["feet"]:
              feet.setdefault(face, at)
          for problem in problems:
            c.that(False, f"{where}: {problem}")
          c.that(not problems,
                 f"{where}: every button is centred, every form row "
                 f"stands on one line, every action row is inset")
          c.that(len(heads) == 1,
                 f"{where}: the buttons in title bars have one size on "
                 f"every page ({heads})")
          c.that(len(feet) == 1,
                 f"{where}: sheets have one footer on every page ({feet})")
          if theme == "dark" and density == "comfortable":
            b.goto(url + "/network/dns")
            b.pump(0.4)
            b.shot(shots / f"polish-dns-{w}-{tag}.png")
          b.errors.clear()
  finally:
    b.size(*DESKTOP)
    _set_pref(b, url, "theme", "dark")
    _set_pref(b, url, "density", "comfortable")

def run_polish(c, args, url, password):
  """`--only polish`: the alignment audit in Chromium and in Firefox,
  as --user, who has to be an admin (the sheets are an admin's)."""
  for tag, make in (("chromium", lambda: Browser(args.chromium)),
                    ("firefox", lambda: Firefox(args.firefox))):
    if tag == "firefox" and not args.firefox:
      c.that(False, "polish: there is a Firefox to measure in")
      continue
    print(f"polish: buttons, form rows and action rows, in {tag}")
    b = make()
    try:
      b.size(*DESKTOP)
      _login_as(b, url, args.user, password)
      _post(b, "/network/discard", {})
      polish_checks(b, c, url, args.shots, tag)
    finally:
      b.close()

def _widget_vectors(args):
  """The vectors the framework's validators are tested with: the file
  of the einheit-ui tree this build used."""
  if args.widget_vectors:
    return pathlib.Path(args.widget_vectors)
  here = pathlib.Path(__file__).resolve().parents[2]
  for build in ("build", "build-ci"):
    stamp = here / build / "frameworks.json"
    if stamp.exists():
      ui = json.loads(stamp.read_text())["ui_dir"]
      return pathlib.Path(ui) / "tests" / "widget_vectors.json"
  return here.parent / "ui" / "tests" / "widget_vectors.json"

# One typed field of the gallery, by its type, its list and its state.
WIDGET_FIELD = ("document.querySelector('[data-widget=\"%s\"]"
                "[data-widget-list=\"%s\"] [data-state=\"%s\"] [data-w]')")

# Leave a field `e`, as Tab does. A window that has the focus fires
# focusout on blur(); a headless Firefox never has it (Firefox.own_focus),
# and there the event the window would fire is sent instead.
LEAVE = (" var was = document.activeElement === e && document.hasFocus();"
         " e.blur(); if (!was) e.dispatchEvent(new FocusEvent('focusout',"
         " {bubbles: true}));")

def widgets_checks(b, c, url, shots, vectors, tag):
  """The framework's typed fields, on the gallery of a development
  build (/dev/widgets): the script's validators against the vectors
  the C++ ones are tested with, every type in every state, what a
  refused field says and to whom, the keyboard, and the layout in both
  themes and densities at 1440 and 390 px."""
  b.size(*DESKTOP)
  b.own_focus()
  b.goto(url + "/dev/widgets")
  b.wait("document.documentElement.dataset.widgetsReady === 'true'",
         "widgets.js on the gallery")
  c.that(b.js("document.hasFocus()") or tag == "firefox",
         f"{tag}: the page has the focus a person's window has")
  # ---- the validators, against the shared vectors
  cases = json.loads(vectors.read_text())
  got = b.js(
      "(function (cases) { var w = window.ConsoleWidgets; var bad = [];"
      " cases.forEach(function (v) { var o = v.opts || {};"
      " var why = w.validate(v.type, v.value, o);"
      " if ((why === '') !== v.ok) bad.push([v.type, v.value, why]);"
      " if (v.why !== undefined && why !== v.why)"
      " bad.push([v.type, v.value, 'says: ' + why]);"
      " if (v.tidy !== undefined && w.tidy(v.type, v.value, o) !== v.tidy)"
      " bad.push([v.type, v.value, 'tidied: ' + w.tidy(v.type, v.value, o)]);"
      " }); return bad; })(" + json.dumps(cases) + ")")
  c.that(len(cases) > 100 and not got,
         f"{tag}: widgets.js takes and refuses what the {len(cases)} "
         f"vectors say, in the C++ validators' words ({got[:3]})")
  # ---- every type, in every state
  widgets = b.js(
      "Array.from(document.querySelectorAll('[data-widget]'))"
      ".filter(s => s.querySelector('[data-w]'))"
      ".map(s => [s.dataset.widget, s.dataset.widgetList])")
  types = b.js("Object.keys(window.ConsoleWidgets.TYPES)")
  shown = {w[0] for w in widgets}
  c.that(set(types) <= shown,
         f"{tag}: the gallery shows every type of widgets.js "
         f"({sorted(set(types) - shown)})")
  for kind, lst in widgets:
    what = f"{tag}: {kind}{' list' if lst else ''}"
    field = {s: WIDGET_FIELD % (kind, lst, s)
             for s in ("empty", "filled", "focused", "invalid", "disabled",
                       "read-only")}
    facts = b.js(
        "(function () { var out = {};"
        + "".join(
            f" (function (e) {{ if (!e) return; var d = "
            f"e.getAttribute('aria-describedby'); var err = d ? "
            f"document.getElementById(d.split(' ').pop()) : null;"
            f" var r = e.getBoundingClientRect();"
            f" out[{s!r}] = {{invalid: e.getAttribute('aria-invalid'),"
            f" err: err && !err.hidden ? err.textContent : '',"
            f" mode: e.getAttribute('inputmode'),"
            f" complete: e.getAttribute('autocomplete'),"
            f" disabled: e.disabled, readonly: e.readOnly,"
            f" named: !!(e.labels && e.labels.length && "
            f"e.labels[0].textContent.trim()),"
            f" h: Math.round(r.height), value: e.value}}; }})({sel});"
            for s, sel in field.items())
        + " return out; })()")
    c.that(len(facts) == 6, f"{what}: all six states are shown "
                            f"({sorted(facts)})")
    if len(facts) != 6:
      continue
    c.that(facts["invalid"]["invalid"] == "true" and
           facts["invalid"]["err"] != "",
           f"{what}: a refused value is marked aria-invalid and its "
           f"refusal is named by aria-describedby ({facts['invalid']})")
    c.that(facts["filled"]["invalid"] is None and
           facts["filled"]["err"] == "",
           f"{what}: a value that is taken is not marked")
    c.that(all(f["mode"] and f["complete"] == "off" and f["named"]
               for f in facts.values()),
           f"{what}: every field has an inputmode, no autocomplete and "
           f"a name")
    c.that(facts["disabled"]["disabled"] and facts["read-only"]["readonly"],
           f"{what}: the disabled and the read-only field are that")
    heights = {f["h"] for s, f in facts.items()}
    c.that(len(heights) == 1 or kind == "pem",
           f"{what}: every state has one height ({heights})")
    # ---- the keyboard: a refusal when the field is left, gone when
    # the value is taken.
    bad = facts["invalid"]["value"]
    good = facts["filled"]["value"]
    if kind == "secret":
      continue
    b.js(f"(function (e) {{ e.focus(); e.value = {bad!r};"
         " e.dispatchEvent(new Event('input', {bubbles: true}));" +
         LEAVE + f" }})({field['empty']})")
    b.pump(0.1)
    c.that(b.js(f"{field['empty']}.getAttribute('aria-invalid')") == "true",
           f"{what}: leaving the field with {bad!r} in it refuses it")
    b.js(f"(function (e) {{ e.focus(); e.value = {good!r};"
         " e.dispatchEvent(new Event('input', {bubbles: true}));" +
         LEAVE + f" }})({field['empty']})")
    b.pump(0.1)
    c.that(b.js(f"{field['empty']}.getAttribute('aria-invalid')") is None,
           f"{what}: and with {good!r} the refusal is gone")
    b.js("(function (e) { e.value = '';" + LEAVE +
         f" }})({field['empty']})")
  # ---- what is pasted is tidied, and the arrows step a number
  mac = WIDGET_FIELD % ("mac", "", "empty")
  b.js("(function (e) { e.focus(); e.value = ' 52-54-00-F1-00-AA ';" +
       LEAVE + f" }})({mac})")
  c.that(b.js(f"{mac}.value") == "52:54:00:f1:00:aa",
         f"{tag}: a MAC pasted with hyphens and capitals is written in "
         f"colons ({b.js(mac + '.value')!r})")
  ports = WIDGET_FIELD % ("port-range", "comma", "empty")
  # Pasted as a person pastes a column of a table: a paste event with
  # line breaks in it, which an <input> would otherwise drop. Firefox
  # gives a paste event a script made an empty clipboard, so this is
  # driven in Chromium; a real paste runs the same handler in both.
  if tag == "chromium":
    b.js("(function (e) { e.focus(); e.value = '';"
         " var dt = new DataTransfer();"
         " dt.setData('text/plain', '80;443\\r\\n8000-8010\\n');"
         " e.dispatchEvent(new ClipboardEvent('paste', {clipboardData: dt,"
         " bubbles: true, cancelable: true}));" +
         LEAVE + f" }})({ports})")
    c.that(b.js(f"{ports}.value") == "80, 443, 8000-8010",
           f"{tag}: a pasted list has its separators made one, line breaks "
           f"too ({b.js(ports + '.value')!r})")
  if hasattr(b, "set_files"):
    b.js(f"(function (e) {{ e.value = '120'; e.focus(); }})"
         f"({WIDGET_FIELD % ('int', '', 'empty')})")
    b.key("ArrowUp")
    b.key("ArrowUp")
    b.key("ArrowDown")
    vlan = WIDGET_FIELD % ("int", "", "empty")
    c.that(b.js(f"{vlan}.value") == "121",
           f"{tag}: the arrow keys step a number "
           f"({b.js(vlan + '.value')!r})")
  shown = WIDGET_FIELD % ("secret", "", "filled")
  b.js(f"{shown}.parentElement.querySelector('.c-fld-reveal').click()")
  c.that(b.js(f"{shown}.type") == "text" and
         b.js(f"{shown}.parentElement.querySelector('.c-fld-reveal')"
              ".getAttribute('aria-pressed')") == "true",
         f"{tag}: a secret can be shown while it is typed")
  # ---- the look
  try:
    for theme in ("dark", "light"):
      for density in ("comfortable", "compact"):
        _set_pref(b, url, "theme", theme)
        _set_pref(b, url, "density", density)
        for w, h in (DESKTOP, PHONE):
          b.size(w, h)
          b.goto(url + "/dev/widgets")
          b.wait("document.documentElement.dataset.widgetsReady === 'true'",
                 "widgets.js on the gallery")
          b.pump(0.4)
          where = f"{tag}: the gallery, {theme}, {density}, {w}px"
          problems = b.js(LAYOUT_AUDIT)
          for problem in problems:
            c.that(False, f"{where}: {problem}")
          c.that(not problems, f"{where}: nothing is cut, every row "
                               f"stands on one line")
          _legible(b, c, where, "#widget-gallery", 20)
          if density == "comfortable":
            b.shot(shots / f"widgets-{theme}-{w}-{tag}.png")
            b.js("document.querySelector('.c-content').scrollTo(0, 1e6)")
            b.pump(0.3)
            b.shot(shots / f"widgets-{theme}-{w}-{tag}-end.png")
    c.no_errors(b, f"{tag}: the gallery")
  finally:
    b.size(*DESKTOP)
    _set_pref(b, url, "theme", "dark")
    _set_pref(b, url, "density", "comfortable")

# ---- Numbers: how the console writes them, and reads them typed ----------

# The pages whose numbers follow the reader's choice, with a word for
# their screenshots.
NUMBER_PAGES = [
    ("/", "overview"), ("/policy/rules", "rules"),
    ("/counters", "counters"), ("/traffic/connections", "connections"),
    ("/traffic/drops", "drops"), ("/traffic/leases", "leases"),
    ("/policy/tables", "tables"), ("/zones", "zones"),
]

# (style, separator, bytes, the browser's languages, the separator that
# makes, what is said of it)
NUMBER_CHOICES = [
    ("grouped", "browser", "binary", "en-US,en;q=0.9", ",",
     "grouped, an English browser's commas (the default)"),
    ("grouped", "browser", "binary", "de-DE,de;q=0.9", ".",
     "grouped, a German browser's dots"),
    ("compact", "browser", "binary", "en-US,en;q=0.9", ",", "compact"),
    ("grouped", "space", "decimal", "de-DE,de;q=0.9", " ",
     "grouped with a narrow space, whatever the browser says"),
    ("compact", "dot", "decimal", "en-US,en;q=0.9", ".",
     "compact with dots chosen, so a decimal comma"),
]

# Every number of this page: as the page shows it now, and as the server
# sent it (the page fetched again, its HTML read before any script ran).
NUMBERS_JS = r"""
(async () => {
  const N = window.ConsoleNumbers;
  const of = (root) => Array.from(root.querySelectorAll('[data-n]'))
      .filter(e => N.isNumber(e.dataset.n))
      .map(e => [e.dataset.n, e.dataset.nk || 'count',
                 e.textContent.trim()]);
  const html = await fetch(location.href, {credentials: 'same-origin'})
      .then(r => r.text());
  const sent = new DOMParser().parseFromString(html, 'text/html');
  return {fmt: N.current(), live: of(document), sent: of(sent)};
})()
"""

def _languages(b, accept):
  """Make the browser ask pages in these languages (Accept-Language)."""
  ua = b.js("navigator.userAgent")
  b.call("Network.setUserAgentOverride", userAgent=ua,
         acceptLanguage=accept)

def _numbers_of(b):
  return b.js(NUMBERS_JS)

def _expect_numbers(b, c, where, want):
  """Every number of the page is written as `want` says, live and as
  the server sent it. Returns how many of them are 1000 or more."""
  got = _numbers_of(b)
  wrong_live = b.js(
      "(function (rows, f) { var N = window.ConsoleNumbers;"
      " return rows.filter(r => N.format(r[0], r[1], f) !== r[2]); })(" +
      json.dumps(got["live"]) + ", " + json.dumps(want) + ")")
  wrong_sent = b.js(
      "(function (rows, f) { var N = window.ConsoleNumbers;"
      " return rows.filter(r => N.format(r[0], r[1], f) !== r[2]); })(" +
      json.dumps(got["sent"]) + ", " + json.dumps(want) + ")")
  c.that(got["live"] and not wrong_live,
         f"{where}: its {len(got['live'])} numbers are written as chosen "
         f"({wrong_live[:3]})")
  c.that(not wrong_sent,
         f"{where}: the server wrote its {len(got['sent'])} numbers as "
         f"the script does ({wrong_sent[:3]})")
  return sum(1 for r in got["live"]
             if abs(float(r[0])) >= 1000 and r[1] != "bytes")

def _number_tip(b, c, where):
  """A number written short shows its exact value in a tip: on hover,
  and on a long press."""
  el = ("Array.from(document.querySelectorAll('.c-content [data-n]'))"
        ".find(e => { var N = window.ConsoleNumbers;"
        " var r = e.getBoundingClientRect();"
        " return N.isNumber(e.dataset.n) && r.width > 0 && r.top > 0 &&"
        " r.bottom < innerHeight &&"
        " N.exact(e.dataset.n, e.dataset.nk || 'count', N.current())"
        " !== e.textContent; })")
  facts = b.js(f"(function () {{ var e = {el}; if (!e) return null;"
               " var r = e.getBoundingClientRect(); var N ="
               " window.ConsoleNumbers; return {x: r.left + r.width / 2,"
               " y: r.top + r.height / 2, text: e.textContent,"
               " exact: N.exact(e.dataset.n, e.dataset.nk || 'count',"
               " N.current())}; })()")
  if not facts:
    c.that(False, f"{where}: a number written short to hover over")
    return
  b.mouse("move", facts["x"], facts["y"])
  b.pump(0.3)
  tip = b.js("(function () { var t = document.getElementById('c-tip');"
             " return t && !t.hidden ? t.textContent : ''; })()")
  c.that(tip == facts["exact"],
         f"{where}: hovering {facts['text']!r} shows {facts['exact']!r} "
         f"({tip!r})")
  b.mouse("move", 2, 2)
  b.js(f"(function () {{ var e = {el}; document.getElementById('c-tip')"
       ".hidden = true; e.dispatchEvent(new PointerEvent('pointerdown',"
       " {pointerType: 'touch', bubbles: true})); })()")
  b.pump(0.7)
  tip = b.js("(function () { var t = document.getElementById('c-tip');"
             " return t && !t.hidden ? t.textContent : ''; })()")
  b.js(f"(function () {{ var e = {el}; if (e) e.dispatchEvent("
       "new PointerEvent('pointerup', {pointerType: 'touch',"
       " bubbles: true})); })()")
  c.that(tip == facts["exact"],
         f"{where}: a long press on {facts['text']!r} shows "
         f"{facts['exact']!r} ({tip!r})")
  # A copy of the number, and of a stretch with numbers in it, gives
  # the exact values.
  copied = b.js(
      f"(function () {{ var e = {el}; var s = getSelection();"
      " s.removeAllRanges(); var r = document.createRange();"
      " r.selectNodeContents(e); s.addRange(r);"
      " var dt = new DataTransfer(); e.dispatchEvent(new ClipboardEvent("
      "'copy', {clipboardData: dt, bubbles: true, cancelable: true}));"
      " s.removeAllRanges(); return dt.getData('text/plain'); })()")
  c.that(copied == facts["exact"],
         f"{where}: copying {facts['text']!r} gives {facts['exact']!r} "
         f"({copied!r})")
  row = b.js(
      f"(function () {{ var e = {el}; var row = e.closest('tr') ||"
      " e.parentElement; var s = getSelection(); s.removeAllRanges();"
      " var r = document.createRange(); r.selectNodeContents(row);"
      " s.addRange(r); var dt = new DataTransfer();"
      " row.dispatchEvent(new ClipboardEvent('copy', {clipboardData: dt,"
      " bubbles: true, cancelable: true})); var t = s.toString();"
      " s.removeAllRanges(); return [t, dt.getData('text/plain')]; })()")
  c.that(facts["exact"] in row[1] and facts["text"] in row[0],
         f"{where}: copying the row around it gives the exact value in "
         f"its place ({row[1][:120]!r})")

def _number_sort(b, c, where):
  """A column of numbers sorts by their values, not by their text."""
  th = ("Array.from(document.querySelectorAll('[data-rows] "
        "th[data-sort=\"num\"]')).find(t => t.textContent.trim() === "
        "'Packets')")
  if not b.js(f"!!({th})"):
    c.that(False, f"{where}: a Packets column to sort")
    return
  b.js("var p = document.querySelector('[data-pause]');"
       " if (p && p.getAttribute('aria-pressed') !== 'true') p.click();")
  values = ("(function () { var th = " + th + "; var i = th.cellIndex;"
            " return Array.from(th.closest('table').tBodies[0].rows)"
            ".filter(r => !r.hidden).map(r => { var n = r.cells[i]"
            ".querySelector('[data-n]'); return n ? Number(n.dataset.n)"
            " : null; }); })()")
  for direction, ok in (("ascending", lambda a, b2: a <= b2),
                        ("descending", lambda a, b2: a >= b2)):
    b.js(f"{th}.querySelector('button').click()")
    b.pump(0.3)
    got = [v for v in b.js(values) if v is not None]
    c.that(len(got) >= 2 and all(ok(x, y) for x, y in zip(got, got[1:])),
           f"{where}: Packets sorts {direction} by the number "
           f"({got[:8]})")
  b.js(f"{th}.querySelector('button').click()")
  b.js("var p = document.querySelector('[data-pause]');"
       " if (p && p.getAttribute('aria-pressed') === 'true') p.click();")

# Type into a field `e` as a person does, and leave it.
TYPE_JS = ("(function (e, text) { e.focus(); e.value = text;"
           " e.dispatchEvent(new Event('input', {bubbles: true}));" + LEAVE +
           " var raw = Object.getOwnPropertyDescriptor("
           "HTMLInputElement.prototype, 'value').get.call(e);"
           " return {value: e.value, shown: raw,"
           " invalid: e.getAttribute('aria-invalid') === 'true'}; })")

def _typed(b, field, text):
  return b.js(f"{TYPE_JS}({field}, {text!r})")

# What a [data-post] or a page's script would send, caught before it
# leaves: fetch answers itself for one request.
CATCH_POST = ("window.__sent = null; window.__fetch = window.fetch;"
              " window.fetch = function (u, o) { window.__sent ="
              " {url: String(u), body: o && o.body}; window.fetch ="
              " window.__fetch; return Promise.resolve(new Response("
              "JSON.stringify({ok: false, error: 'held by the test'}),"
              " {status: 200, headers: {'Content-Type':"
              " 'application/json'}})); };")

def _number_fields(b, c, url, shots, fmt):
  """The number fields: what they take, show and send, and the fields
  that take digits alone."""
  where = f"fields, {fmt['style']} with {fmt['group']!r}"
  shown = lambda n, kind="count": b.js(  # noqa: E731
      f"window.ConsoleNumbers.format({n!r}, {kind!r}, "
      f"{json.dumps(fmt)})")
  # ---- the rate limit of a rule: SI letters
  b.goto(url + "/policy/rules")
  b.js("document.querySelector('[data-rule-add]').click()")
  b.wait("document.querySelector('#rule-sheet').open", "the rule sheet")
  b.js("var f = document.querySelector('#rule-form');"
       " f.querySelector('[name=action]').value = 'drop';"
       " f.querySelector('[name=action]').dispatchEvent(new Event("
       "'change', {bubbles: true}));")
  limit = "document.querySelector('#rule-form [name=limit]')"
  other = "." if fmt["group"] != "." else ","
  for text, want in (("1.5k" if fmt["group"] != "." else "1,5k", "1500"),
                     ("100" + other + "000", "100000"),
                     ("2M", "2000000"), (" 12345 ", "12345")):
    got = _typed(b, limit, text)
    c.that(got["value"] == want and not got["invalid"] and
           got["shown"] == shown(want),
           f"{where}: Rate limit takes {text!r} as {want}, shows "
           f"{shown(want)!r} ({got})")
  got = _typed(b, limit, "1.5k" if fmt["group"] != "." else "1,5k")
  b.js(f"{limit}.focus()")
  c.that(b.js(f"Object.getOwnPropertyDescriptor(HTMLInputElement"
              f".prototype, 'value').get.call({limit})") == "1500",
         f"{where}: Rate limit shows the plain 1500 while it is edited")
  b.js(f"{limit}.blur()")
  c.that(b.js("new FormData(document.querySelector('#rule-form'))"
              ".get('limit')") == "1500",
         f"{where}: the rule form's data holds 1500")
  for text in ("1.5x", "1.2345k", "64KiB"):
    got = _typed(b, limit, text)
    c.that(got["invalid"],
           f"{where}: Rate limit refuses {text!r} ({got})")
  _typed(b, limit, "1.5k" if fmt["group"] != "." else "1,5k")
  b.js("var f = document.querySelector('#rule-form');"
       " f.querySelector('[name=proto]').value = 'tcp';"
       " f.querySelector('[name=ports]').value = '2222';")
  b.js(CATCH_POST)
  b.js("document.querySelector('#rule-form [data-when=add]').click()")
  b.wait("window.__sent !== null", "the rule's request")
  sent = b.js("window.__sent")
  body = json.loads(sent["body"]) if sent and sent["body"] else {}
  c.that(body.get("limit") == "1500",
         f"{where}: the rule is sent with limit 1500 "
         f"({sent and sent['url']}, {body.get('limit')!r})")
  b.shot(shots / f"numbers-field-limit-{fmt['style']}.png")
  b.key("Escape")
  _forget(b, "/policy/rules")
  # ---- the idle timeouts: the thousands apart, no letter
  b.goto(url + "/traffic/connections")
  b.js("document.querySelector('[data-sheet-open=\"ct-settings-sheet\"]')"
       ".click()")
  b.wait("document.querySelector('#ct-settings-sheet').open",
         "the timeouts sheet")
  field = ("document.querySelector('#ct-settings-form "
           "input[data-w-units]')")
  name = b.js(f"{field}.name")
  sep = fmt["group"] or ","
  got = _typed(b, field, f"86{sep}400" if sep in ",." else "86 400")
  c.that(got["value"] == "86400" and not got["invalid"] and
         got["shown"] == b.js(
             "window.ConsoleNumbers.format('86400', 'count', "
             + json.dumps(dict(fmt, style="grouped")) + ")"),
         f"{where}: a timeout takes 86{sep}400 and shows it grouped, "
         f"whatever the style ({got})")
  got = _typed(b, field, "30k")
  c.that(got["invalid"], f"{where}: a timeout refuses 30k ({got})")
  _typed(b, field, "86,400")
  b.js(CATCH_POST)
  b.js("document.querySelector('#ct-settings-save').click()")
  b.wait("window.__sent !== null", "the timeouts' request")
  sent = b.js("window.__sent")
  body = json.loads(sent["body"]) if sent and sent["body"] else {}
  c.that(body.get(name) == "86400",
         f"{where}: the timeouts are sent with {name} 86400 "
         f"({body.get(name)!r})")
  b.key("Escape")
  _forget(b, "/traffic/conntrack/set")
  # ---- digits alone: a VLAN id, a count of probes, a port
  _open_iface(b, url, "lan0")
  vlan = "document.querySelector('#detail-vlan [name=id]')"
  if b.js(f"!!{vlan}"):
    for text in ("1k", "1,000", "1.000", "4 000"):
      got = _typed(b, vlan, text)
      c.that(got["invalid"], f"{where}: a VLAN ID refuses {text!r} "
                             f"({got})")
    got = _typed(b, vlan, "120")
    c.that(not got["invalid"] and got["shown"] == "120",
           f"{where}: a VLAN ID takes 120 and shows it as typed")
  else:
    c.that(False, f"{where}: lan0 has the New VLAN form")
  b.goto(url + "/network/diagnostics")
  count = "document.querySelector('input[name=count]')"
  for text in ("1k", "1,0"):
    got = _typed(b, count, text)
    c.that(got["invalid"], f"{where}: a count of probes refuses {text!r}")
  b.goto(url + "/policy/forwards")
  b.js("var o = document.querySelector('[data-sheet-open]');"
       " if (o) o.click();")
  port = "document.querySelector('input[name=port][data-w=port]')"
  if b.js(f"!!{port} && {port}.checkVisibility()"):
    for text in ("8k", "8,080"):
      got = _typed(b, port, text)
      c.that(got["invalid"], f"{where}: a port refuses {text!r}")
    b.key("Escape")
  # ---- the gallery's byte field (a development build)
  b.goto(url + "/dev/widgets")
  if b.js("!!document.querySelector('#widget-gallery')"):
    size = ("document.querySelector('[data-w-units=\"bytes\"]"
            ":not([disabled]):not([readonly])')")
    for text, want in (("64KiB", "65536"), ("64kB", "64000"),
                       ("1.5 MiB" if fmt["group"] != "." else "1,5 MiB",
                        "1572864")):
      got = _typed(b, size, text)
      c.that(got["value"] == want and not got["invalid"] and
             got["shown"] == shown(want, "bytes"),
             f"{where}: a byte field takes {text!r} as {want}, shows "
             f"{shown(want, 'bytes')!r} ({got})")
    got = _typed(b, size, "64k")
    c.that(got["value"] == ("65536" if fmt["bytes"] == "binary"
                            else "64000"),
           f"{where}: a bare 64k is {fmt['bytes']} ({got})")

def numbers_checks(b, c, url, shots, args):
  """`--only numbers`: every listed page writes its numbers the way the
  reader chose, the server and the script alike, in both themes at 1440
  and 390 px; live values keep it; a short number has its exact value
  in a tip and in a copy; a column of them sorts by value; the number
  fields take and send what they should."""
  user_shots = shots / "numbers"
  user_shots.mkdir(parents=True, exist_ok=True)
  for key, value in PREF_DEFAULTS.items():
    _set_pref(b, url, key, value)
  try:
    for style, sep, nbytes, accept, group, said in NUMBER_CHOICES:
      _languages(b, accept)
      _set_pref(b, url, "num_style", style)
      _set_pref(b, url, "num_group", sep)
      _set_pref(b, url, "num_bytes", nbytes)
      want = {"style": style, "group": group, "bytes": nbytes}
      print(f"numbers: {said}")
      big = 0
      for theme in ("dark", "light"):
        _set_pref(b, url, "theme", theme)
        for w, h in (DESKTOP, PHONE):
          b.size(w, h)
          for path, word in NUMBER_PAGES:
            b.goto(url + path)
            # The rail's counts come with the first live answer.
            b.wait("Array.from(document.querySelectorAll("
                   "'.c-rail [data-live]')).some(e => e.dataset.n)",
                   f"the rail's numbers on {path}")
            where = f"{word}, {said}, {theme}, {w}px"
            c.that(b.js("JSON.stringify(window.ConsoleNumbers.current())")
                   == json.dumps(want, separators=(",", ":"),
                                 ensure_ascii=False),
                   f"{where}: the page reads numbers as chosen "
                   f"({b.js('window.ConsoleNumbers.current()')})")
            big += _expect_numbers(b, c, where, want)
            if theme == "dark" and w == DESKTOP[0] and \
                sep == "browser" and accept.startswith("en"):
              b.shot(user_shots / f"{word}-{style}-1440.png")
            c.no_errors(b, where)
      c.that(big > 0, f"numbers, {said}: the pages had numbers of 1000 "
                      f"or more to write ({big})")
      # Live values keep the format: polled rows and pushed fragments.
      b.size(*DESKTOP)
      _set_pref(b, url, "theme", "dark")
      for path, word in (("/traffic/connections", "connections"),
                         ("/counters", "counters"), ("/", "overview")):
        b.goto(url + path)
        b.pump(6.5)
        _expect_numbers(b, c, f"{word}, {said}, after 6 s of updates",
                        want)
      if style == "compact":
        # On numbers that hold still while they are looked at: a table's
        # maximum, and a paused list of connections.
        b.goto(url + "/policy/tables")
        _number_tip(b, c, f"tables, {said}")
        b.goto(url + "/traffic/connections")
        b.js("var p = document.querySelector('[data-pause]');"
             " if (p) p.click();")
        b.pump(0.5)
        _number_tip(b, c, f"connections, paused, {said}")
      b.goto(url + "/traffic/connections")
      _number_sort(b, c, f"connections, {said}")
      _number_fields(b, c, url, user_shots, want)
      c.no_errors(b, f"numbers, {said}")
    # A choice made on Settings is seen at once and kept.
    _languages(b, "en-US,en;q=0.9")
    for key, value in PREF_DEFAULTS.items():
      _set_pref(b, url, key, value)
    for w, h, tag in ((1440, 900, "1440"), (390, 844, "390")):
      b.size(w, h)
      b.goto(url + "/account")
      c.has(b, "#prefs-time [data-setting=num_style]",
            f"Settings, {tag}px: Numbers beside Times")
      b.js("document.querySelector('#prefs-time').scrollIntoView()")
      b.pump(0.3)
      b.shot(user_shots / f"settings-{tag}.png")
    b.size(*DESKTOP)
    b.goto(url + "/account")
    _choose(b, "pref", "num_style", "compact")
    _saved(b, "num_style", "the Numbers style to be saved")
    b.js("var s = document.querySelector('select[data-pref=num_group]');"
         " s.value = 'dot'; s.dispatchEvent(new Event('change',"
         " {bubbles: true}));")
    _saved(b, "num_group", "the separator to be saved")
    c.that(b.js("window.ConsoleNumbers.current().style") == "compact" and
           b.js("window.ConsoleNumbers.current().group") == ".",
           "Settings: the choice is in force on the page at once")
    b.shot(user_shots / "settings-chosen-1440.png")
    b.goto(url + "/counters")
    _expect_numbers(b, c, "counters, after a choice on Settings",
                    {"style": "compact", "group": ".", "bytes": "binary"})
  finally:
    _languages(b, "en-US,en;q=0.9")
    b.size(*DESKTOP)
    for key, value in PREF_DEFAULTS.items():
      _set_pref(b, url, key, value)

def run_numbers(c, args, url, password):
  """`--only numbers`, as --user, in Chromium."""
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    b.own_focus()
    _login_as(b, url, args.user, password)
    numbers_checks(b, c, url, args.shots, args)
  finally:
    b.close()

def run_widgets(c, args, url, password):
  """`--only widgets`: the typed fields, in Chromium and in Firefox,
  against a development build (the gallery is not in a release)."""
  vectors = _widget_vectors(args)
  if not vectors.exists():
    c.that(False, f"widgets: the vectors are at {vectors}")
    return
  for tag, make in (("chromium", lambda: Browser(args.chromium)),
                    ("firefox", lambda: Firefox(args.firefox))):
    if tag == "firefox" and not args.firefox:
      c.that(False, "widgets: there is a Firefox to measure in")
      continue
    print(f"widgets: every typed field in every state, in {tag}")
    b = make()
    try:
      b.size(*DESKTOP)
      _login_as(b, url, args.user, password)
      widgets_checks(b, c, url, args.shots, vectors, tag)
    finally:
      b.close()

# ---- SSH: My account, SSH keys and Settings, SSH ---------------------------

SSH_OPERATOR = "ssh-op"
SSH_VIEWER = "ssh-view"

def _ssh_keys(where):
  """Public and private test keys, made with ssh-keygen in `where`."""
  where.mkdir(parents=True, exist_ok=True)
  out = {}
  for name, kind in (("ed", ["-t", "ed25519"]),
                     ("ec", ["-t", "ecdsa", "-b", "256"]),
                     ("rsa", ["-t", "rsa", "-b", "3072"]),
                     ("weak", ["-t", "rsa", "-b", "2048"])):
    path = where / f"e2e_{name}"
    if not path.exists():
      subprocess.run(["ssh-keygen", "-q", "-N", "", "-C", f"e2e-{name}@test",
                      "-f", str(path)] + kind, check=True)
    out[name] = path.with_suffix(".pub").read_text().strip()
    out[name + "_path"] = str(path.with_suffix(".pub"))
    out[name + "_private"] = str(path)
  return out

def _ssh_store(box):
  """The box's key store, as f-confd keeps it."""
  rc, out = _box(box, "cat", "/etc/f/ssh/keys.json")
  return json.loads(out) if rc == 0 else {"users": {}, "root": []}

def _ssh_fill(b, selector, text):
  b.js(f"var t = document.querySelector({selector!r}); t.value = "
       f"{text!r}; t.dispatchEvent(new Event('input', {{bubbles: true}}));"
       "t.dispatchEvent(new Event('blur'));")

def _ssh_prepare(box, keys, password):
  """An operator and a viewer beside --user, no key kept, and host keys
  for the box to show (public halves only)."""
  for user, role in ((SSH_OPERATOR, "operator"), (SSH_VIEWER, "viewer")):
    subprocess.run(["docker", "exec", "-i", box, "einheit-f", "set", "ui",
                    "user", user, "role", role], input=password + "\n",
                   capture_output=True, text=True, check=True, timeout=120)
  _box(box, "rm", "-f", "/etc/f/ssh/keys.json")
  _box(box, "mkdir", "-p", "/etc/ssh")
  for name, kind in (("ed", "ed25519"), ("ec", "ecdsa")):
    subprocess.run(["docker", "cp", keys[name + "_path"],
                    f"{box}:/etc/ssh/ssh_host_{kind}_key.pub"], check=True)

def _ssh_look(b, c, url, shots, who, anchor, path="/settings/access"):
  """`path` at #anchor, both themes, 1440 and 390 px."""
  for theme in ("dark", "light"):
    _set_pref(b, url, "theme", theme)
    for (w, h), size in ((DESKTOP, "1440"), (PHONE, "390")):
      b.size(w, h)
      b.goto(url + path)
      b.wait("document.readyState === 'complete'", "the page")
      b.js(f"document.getElementById({anchor!r}).scrollIntoView()")
      b.pump(0.3)
      problems = b.js(LAYOUT_AUDIT)
      c.that(not problems, f"ssh {who} {anchor} {size} {theme}: the layout "
             f"holds ({problems[:3]})")
      b.shot(shots / f"ssh-{who}-{anchor}-{size}-{theme}.png")
  b.size(*DESKTOP)
  _set_pref(b, url, "theme", "dark")

def run_ssh(c, args, url, password):
  """`--only ssh`: My account, SSH keys for an admin, an operator and a
  viewer; Settings, SSH; everybody's keys and root's list; a private
  key, options and a short RSA key refused where they are pasted and
  never sent; screenshots in both themes at 1440 and 390 px."""
  if not args.box:
    c.that(False, "--only ssh needs --box, the dev box's container")
    return
  shots = args.shots
  keys = _ssh_keys(pathlib.Path(args.ssh_keys or shots / "ssh-keys"))
  _ssh_prepare(args.box, keys, password)
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, args.user, password)
    print(f"ssh: {args.user}, an admin")
    b.goto(url + "/settings/access")
    for sel in ("#ssh", "#ssh-service", "#ssh-form", "#ssh-zones",
                "#ssh-host-keys", "#ssh-everyone", "#ssh-root"):
      c.has(b, sel, f"admin: {sel} is on Settings, Access")
    c.that(not b.js("!!document.querySelector('#ssh-key-form')"),
           "admin: their own key form is not on Settings, Access")
    c.that("SHA256:" in b.js(
        "document.querySelector('#ssh-host-key-list').textContent"),
        "the host keys' fingerprints are shown")
    b.goto(url + "/account")
    for sel in ("#my-ssh", "#ssh-key-form", "#ssh-reach"):
      c.has(b, sel, f"admin: {sel} is on My account")
    for sel in ("#ssh-form", "#ssh-everyone", "#ssh-root"):
      c.that(not b.js(f"!!document.querySelector({sel!r})"),
             f"admin: the box's {sel} is not on My account")
    c.that(b.js("document.querySelector('#ssh-key-text').dataset.w")
           == "ssh-pubkey", "the key is a typed field, ssh-pubkey")

    # Refused where it is pasted, and nothing is sent.
    for what, text, words in (
        ("a private key",
         pathlib.Path(keys["ed_private"]).read_text(), "private key"),
        ("options", 'command="/bin/sh" ' + keys["ed"], "Options before"),
        ("a 2048-bit RSA key", keys["weak"], "2048 bits")):
      _ssh_fill(b, "#ssh-key-text", text)
      b.js("document.querySelector('#ssh-key-add').click()")
      time.sleep(0.4)
      c.that(b.js("document.querySelector('#ssh-key-text')"
                  ".getAttribute('aria-invalid')") == "true",
             f"{what} is refused where it is pasted")
      said = b.js("(function () { var t = document.querySelector("
                  "'#ssh-key-text'); var id = t.getAttribute("
                  "'aria-describedby'); var e = id && document."
                  "getElementById(id); return e ? e.textContent : ''; })()")
      c.that(words in said, f"{what}: it says why ({said!r})")
      c.that(not _ssh_store(args.box)["users"], f"{what}: nothing was kept")
    _ssh_fill(b, "#ssh-key-text", "")

    # A private key chosen as a file is never read into the page.
    b.set_files("#ssh-key-file", [keys["ed_private"]])
    b.wait("!document.querySelector('#ssh-key-said').hidden",
           "the page to say what the file was")
    c.that("private key" in b.js(
        "document.querySelector('#ssh-key-said').textContent"),
        "a private key file is named as one")
    c.that(b.js("document.querySelector('#ssh-key-text').value") == "",
           "and its text is not in the field")

    # The admin's own key, from its .pub file.
    b.set_files("#ssh-key-file", [keys["ed_path"]])
    b.wait("document.querySelector('#ssh-key-text').value !== ''",
           "the key file to be read into the field")
    b.js("document.querySelector('#ssh-key-add').click()")
    b.wait("location.pathname === '/account' && "
           "location.hash === '#my-ssh' && "
           "location.search.startsWith('?ssh=') && "
           "document.readyState === 'complete' && "
           "!!document.querySelector('#ssh-my-keys')", "the key to be listed")
    store = _ssh_store(args.box)
    mine = store["users"].get(args.user, [])
    c.that(len(mine) == 1 and mine[0]["added_by"] == args.user and
           mine[0]["comment"] == "e2e-ed@test",
           f"the key is kept, with who added it ({mine})")
    fp = mine[0]["fingerprint"] if mine else ""
    c.that(b.js(f"!!document.querySelector('[data-ssh-key=\"{fp}\"]')"),
           "and listed under My account with its fingerprint")
    b.goto(url + "/settings/access")

    # root's break-glass list.
    _ssh_fill(b, "#ssh-root-text", keys["ec"])
    b.js("document.querySelector('#ssh-root-add').click()")
    b.wait("!!document.querySelector('#ssh-root-keys')",
           "root's key to be listed")
    c.that(len(_ssh_store(args.box)["root"]) == 1,
           "root's break-glass key is kept apart")
    c.no_errors(b, "ssh as an admin")
  finally:
    b.close()

  print(f"ssh: {SSH_OPERATOR}, an operator")
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, SSH_OPERATOR, password)
    b.goto(url + "/settings/access")
    for sel in ("#ssh-service", "#ssh-host-keys", "#console-certificate"):
      c.has(b, sel, f"operator: {sel} is on Settings, Access")
    for sel in ("#ssh-form", "#ssh-everyone", "#ssh-root", "#console-users",
                "#cert-form"):
      c.that(not b.js(f"!!document.querySelector({sel!r})"),
             f"operator: no {sel}")
    b.goto(url + "/account")
    for sel in ("#my-ssh", "#ssh-key-form", "#ssh-reach"):
      c.has(b, sel, f"operator: {sel} is on My account")
    for sel in ("#ssh-form", "#ssh-service", "#rules-list"):
      c.that(not b.js(f"!!document.querySelector({sel!r})"),
             f"operator: no system control {sel} on My account")
    _ssh_fill(b, "#ssh-key-text", keys["rsa"])
    b.js("document.querySelector('#ssh-key-add').click()")
    b.wait("!!document.querySelector('#ssh-my-keys')", "the key listed")
    op = _ssh_store(args.box)["users"].get(SSH_OPERATOR, [])
    c.that(len(op) == 1 and op[0]["bits"] == 3072,
           f"an operator adds their own key ({op})")
    got = _post(b, "/settings/ssh/keys",
                {"op": "add", "who": args.user, "keys": keys["rsa"]})
    c.that(got[0] == 403, f"but not an admin's ({got})")
    got = _post(b, "/settings/ssh/keys",
                {"op": "delete", "who": args.user, "fingerprint": fp})
    c.that(got[0] == 403, f"nor takes an admin's away ({got})")
    got = _post(b, "/settings/ssh", {"port": "2222"})
    c.that(got[0] == 403, f"nor changes the server ({got})")
    _ssh_look(b, c, url, shots, "operator", "my-ssh", "/account")
    c.no_errors(b, "ssh as an operator")
  finally:
    b.close()

  print(f"ssh: {SSH_VIEWER}, a viewer")
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, SSH_VIEWER, password)
    for path in ("/account", "/settings/access"):
      b.goto(url + path)
      for sel in ("#my-ssh", "#ssh", "#ssh-key-form", "#console-users"):
        c.that(not b.js(f"!!document.querySelector({sel!r})"),
               f"viewer: no {sel} on {path}")
    got = _post(b, "/settings/ssh/keys",
                {"op": "add", "keys": keys["ec"]})
    c.that(got[0] == 403, f"a viewer adds no key ({got})")
    c.no_errors(b, "ssh as a viewer")
  finally:
    b.close()

  print("ssh: an admin takes a key away, and stages the server")
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, args.user, password)
    b.goto(url + "/settings/access")
    c.has(b, f"#ssh-everyone [data-ssh-user=\"{SSH_OPERATOR}\"]",
          "the operator's key is under everybody's")
    b.js(f"document.querySelector('#ssh-everyone [data-ssh-user="
         f"\"{SSH_OPERATOR}\"] button[data-post]').click()")
    _dialog(b, c, "take the operator's key away",
            shots / "ssh-remove-ask")
    _dialog_press(b)
    b.wait("document.readyState === 'complete'", "the page")
    b.pump(1.0)
    c.that(not _ssh_store(args.box)["users"].get(SSH_OPERATOR),
           "the operator's key is gone")
    _ssh_look(b, c, url, shots, "admin", "my-ssh", "/account")
    _ssh_look(b, c, url, shots, "admin", "ssh")
    # Handing sshd to f is a change of the admin's network candidate,
    # reviewed and applied from Network, Change: here only staged.
    b.goto(url + "/settings/access")
    b.js("document.querySelector('#ssh-stage').click()")
    b.wait("location.pathname.startsWith('/changes/pending') && "
           "document.readyState === 'complete'", "Changes, Pending")
    c.that("ssh:" in _changes_diff(b),
           "Changes shows the ssh: section")
    b.shot(shots / "ssh-staged-review.png")
    got = _post(b, "/network/discard", {})
    c.that(got[0] == 200, f"the candidate is discarded again ({got})")
    c.no_errors(b, "ssh as an admin, again")
  finally:
    b.close()
  for user in (SSH_OPERATOR, SSH_VIEWER):
    _box(args.box, "einheit-f", "no", "ui", "user", user)
  _box(args.box, "rm", "-f", "/etc/f/ssh/keys.json")

# ---- My account and Settings, Access ----------------------------------------

ACCT_OPERATOR = "acct-op"
ACCT_VIEWER = "acct-view"
ACCT_MADE = "acct-new"

def _acct_users(box, password, users):
  """Console accounts made at the CLI, as `set ui user` makes them."""
  for user, role in users:
    subprocess.run(["docker", "exec", "-i", box, "einheit-f", "set", "ui",
                    "user", user, "role", role], input=password + "\n",
                   capture_output=True, text=True, check=True, timeout=120)

def _acct_roles(box):
  """`show ui users`, as {name: role}: what the CLI says the box has."""
  rc, out = _box(box, "einheit-f", "--format", "json", "show", "ui",
                 "users")
  try:
    rows = json.loads(out) if rc == 0 else []
  except ValueError:
    rows = []
  return {r.get("USER", ""): r.get("ROLE", "") for r in rows}

def _fill(b, form, values):
  """Set named fields of `form` and submit it as a person would."""
  for name, value in values.items():
    b.js(f"var f = document.querySelector({form!r}).elements[{name!r}];"
         f"f.value = {value!r}; f.dispatchEvent(new Event('input', "
         "{bubbles: true})); f.dispatchEvent(new Event('change', "
         "{bubbles: true}));")
  b.js(f"document.querySelector({form!r}).requestSubmit()")

def _form_error(b, form):
  return b.js(f"(function () {{ var e = document.querySelector({form!r})"
              ".querySelector('[data-error]'); return e && !e.hidden ? "
              "e.textContent : ''; })()")

def _layout_shots(b, c, url, shots, path, tag):
  """`path` in both themes at 1440 and 390 px, audited and shot."""
  for theme in ("dark", "light"):
    _set_pref(b, url, "theme", theme)
    for (w, h), size in ((DESKTOP, "1440"), (PHONE, "390")):
      b.size(w, h)
      b.goto(url + path)
      b.wait("document.readyState === 'complete'", path)
      b.pump(0.4)
      problems = b.js(LAYOUT_AUDIT)
      c.that(not problems, f"{tag} {size} {theme}: the layout holds "
             f"({problems[:3]})")
      c.that(b.js("document.documentElement.scrollWidth <= "
                  "window.innerWidth + 1"),
             f"{tag} {size} {theme}: nothing scrolls sideways")
      b.shot(shots / f"{tag}-{size}-{theme}.png")
  b.size(*DESKTOP)
  _set_pref(b, url, "theme", "dark")

def run_account(c, args, url, password):
  """`--only account`: My account for an operator and a viewer: who
  they are, their keys (an operator's) and no control of the box's,
  their preferences, a new password (refused when the current one is
  wrong or the two do not match, and every session ended when it is
  taken), the account menu, both themes at 1440 and 390 px."""
  if not args.box:
    c.that(False, "--only account needs --box, the dev box's container")
    return
  shots = args.shots
  _acct_users(args.box, password,
              ((ACCT_OPERATOR, "operator"), (ACCT_VIEWER, "viewer")))
  new_password = password + "-new"
  print(f"account: {ACCT_OPERATOR}, an operator")
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, ACCT_OPERATOR, password)
    b.js("document.querySelector('.c-avatar').click()")
    b.js("document.querySelector('#c-menu-account').click()")
    b.wait("location.pathname === '/account' && "
           "document.readyState === 'complete'", "the menu's My account")
    who = b.js("document.querySelector('#account-who').innerText")
    c.that(ACCT_OPERATOR in who and "operator" in who,
           f"My account says who the operator is ({who[:60]!r})")
    for sel in ("#password-form", "#my-ssh", "#ssh-key-form", "#ssh-reach",
                "#my-preferences", "[data-pref=theme]", "#my-sessions"):
      c.has(b, sel, f"operator: My account has {sel}")
    if _has_terminal(b):
      c.has(b, "#session-terminals", "operator: and their terminals")
    for sel in ("#ssh-form", "#ssh-service", "#ssh-everyone", "#ssh-root",
                "#console-users", "#cert-form", "[data-rule]"):
      c.that(not b.js(f"!!document.querySelector({sel!r})"),
             f"operator: nothing of the box's on My account ({sel})")
    reach = b.js("document.querySelector('#ssh-reach').innerText")
    c.that(ACCT_OPERATOR in reach and "Settings, Access" in reach,
           f"where the keys reach is said, and where it is set "
           f"({reach[:80]!r})")
    _layout_shots(b, c, url, shots, "/account", "account-operator")

    # A new password: refused before anything is asked of the box,
    # then refused for a wrong current one, then taken.
    b.goto(url + "/account")
    _fill(b, "#password-form", {"current": password,
                                "password": new_password,
                                "again": new_password + "x"})
    _dialog(b, c, "change the password", shots / "account-password-ask")
    _dialog_press(b)
    b.wait("!!document.querySelector('#password-said:not([hidden])')",
           "the mismatch to be said")
    c.that("not the same" in _form_error(b, "#password-form"),
           "two passwords that differ are refused")
    _fill(b, "#password-form", {"current": "wrong " + password,
                                "password": new_password,
                                "again": new_password})
    _dialog_press(b)
    b.wait("document.querySelector('#password-said').textContent"
           ".indexOf('current') >= 0", "a wrong current password refused")
    c.that(b.js("location.pathname") == "/account",
           "and the operator is still signed in")
    _forget(b, "/account/password")
    _fill(b, "#password-form", {"current": password,
                                "password": new_password,
                                "again": new_password})
    _dialog_press(b)
    b.wait("location.pathname === '/login'",
           "the new password to end this session")
    c.that(True, "a new password ends this session: the login is next")
    # The page's own live refresh, asked once more by the session that
    # ended, is refused, as it must be.
    _forget(b, "/shell/live")
    _login_as(b, url, ACCT_OPERATOR, new_password)
    c.that(b.js("location.pathname") != "/login",
           "the new password signs in")
    got = _post(b, "/settings/access/users",
                {"op": "role", "name": ACCT_OPERATOR, "role": "admin"})
    c.that(got[0] == 403, f"an operator makes themselves no admin ({got})")
    c.no_errors(b, "account as an operator")
  finally:
    b.close()
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    b.goto(url + "/login", ready=False)
    b.js(f"document.querySelector('#user').value = {ACCT_OPERATOR!r};"
         f"document.querySelector('#password').value = {password!r};"
         "document.querySelector('form').submit()")
    b.pump(2)
    c.that(b.js("location.pathname") == "/login",
           "the old password signs in no more")
  finally:
    b.close()

  print(f"account: {ACCT_VIEWER}, a viewer")
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, ACCT_VIEWER, password)
    b.goto(url + "/account")
    for sel in ("#account-who", "#password-form", "#my-preferences",
                "#session-browser"):
      c.has(b, sel, f"viewer: My account has {sel}")
    for sel in ("#my-ssh", "#ssh-key-form", "#session-terminals"):
      c.that(not b.js(f"!!document.querySelector({sel!r})"),
             f"viewer: no {sel}")
    _layout_shots(b, c, url, shots, "/account", "account-viewer")
    c.no_errors(b, "account as a viewer")
  finally:
    b.close()
  for user in (ACCT_OPERATOR, ACCT_VIEWER):
    _box(args.box, "einheit-f", "no", "ui", "user", user)

def _has_terminal(b):
  """Whether this console offers its terminal to the signed-in user."""
  return b.js("!!document.querySelector('#c-term-button')")

def run_access(c, args, url, password):
  """`--only access`: Settings, Access. An admin makes a console
  account, gives it another role, a new password, and removes it, and
  `show ui users` says each; refusals said where they were asked; the
  admin's own row cannot be removed; everybody's SSH keys. An operator
  and a viewer read it and change none of it. Both themes, 1440 and
  390 px."""
  if not args.box:
    c.that(False, "--only access needs --box, the dev box's container")
    return
  shots = args.shots
  _acct_users(args.box, password,
              ((ACCT_OPERATOR, "operator"), (ACCT_VIEWER, "viewer")))
  _box(args.box, "einheit-f", "no", "ui", "user", ACCT_MADE)
  print(f"access: {args.user}, an admin")
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    _login_as(b, url, args.user, password)
    b.goto(url + "/settings")
    b.js("document.querySelector('.c-rail a[href=\"/settings/access\"]')"
         ".click()")
    b.wait("location.pathname === '/settings/access' && "
           "document.readyState === 'complete'", "the rail's Access")
    for sel in ("#console-users", "#users-table", "#user-add-form",
                "#user-password-form", "#console-certificate",
                "#console-listen", "#ssh"):
      c.has(b, sel, f"admin: Settings, Access has {sel}")
    c.that(b.js(f"!!document.querySelector('#users-table tr[data-user="
                f"\"{args.user}\"]')") and
           not b.js(f"!!document.querySelector('#users-table tr[data-user="
                    f"\"{args.user}\"] [data-post]')"),
           "the admin's own row is there, with nothing to change it")
    c.that(not b.js("!!document.querySelector('[data-pref]')"),
           "nothing of the admin's own preferences is here")

    # Refused where it is asked, and nothing made.
    _fill(b, "#user-add-form", {"name": ACCT_MADE, "role": "viewer",
                                "password": "short", "again": "short"})
    b.wait("!!document.querySelector('#user-add-said:not([hidden])') || "
           "!!document.querySelector('#user-add-form [aria-invalid=true]')",
           "a short password refused")
    c.that(ACCT_MADE not in _acct_roles(args.box),
           "a short password makes no account")
    _fill(b, "#user-add-form", {"name": ACCT_OPERATOR, "role": "viewer",
                                "password": password, "again": password})
    b.wait("document.querySelector('#user-add-said').textContent"
           ".indexOf('already') >= 0", "a name that is taken refused")
    c.that(_acct_roles(args.box).get(ACCT_OPERATOR) == "operator",
           "and the account that has it is untouched")

    # Made, as the CLI would make it.
    _fill(b, "#user-add-form", {"name": ACCT_MADE, "role": "viewer",
                                "password": password, "again": password})
    b.wait(f"!!document.querySelector('#users-table tr[data-user="
           f"\"{ACCT_MADE}\"]')", "the new account to be listed")
    c.that(_acct_roles(args.box).get(ACCT_MADE) == "viewer",
           f"show ui users has it, a viewer ({_acct_roles(args.box)})")
    # Another role.
    b.js(f"var f = document.querySelector('#users-table tr[data-user="
         f"\"{ACCT_MADE}\"] form'); f.elements.role.value = 'operator';"
         " f.requestSubmit()")
    b.wait(f"!!document.querySelector('#users-table tr[data-user="
           f"\"{ACCT_MADE}\"][data-role=operator]')", "the new role")
    c.that(_acct_roles(args.box).get(ACCT_MADE) == "operator",
           "show ui users has the new role")
    # A new password for it, which then signs in.
    _fill(b, "#user-password-form", {"name": ACCT_MADE,
                                     "password": password + "-2",
                                     "again": password + "-2"})
    b.wait("location.search.indexOf('users=') >= 0 && "
           "document.readyState === 'complete'", "the password to be set")
    v = Browser(args.chromium)
    try:
      _login_as(v, url, ACCT_MADE, password + "-2")
      c.that(v.js("location.pathname") != "/login",
             "the password an admin set signs in")
      v.goto(url + "/settings/access")
      c.that(not v.js("!!document.querySelector('#console-users')"),
             "and that operator sees no console users")
    finally:
      v.close()
    _layout_shots(b, c, url, shots, "/settings/access", "access-admin")
    # Removed, after the console's own dialog.
    b.goto(url + "/settings/access")
    b.js(f"document.querySelector('#users-table tr[data-user="
         f"\"{ACCT_MADE}\"] button[data-post]').click()")
    _dialog(b, c, "remove the account", shots / "access-remove-ask")
    _dialog_press(b)
    b.wait(f"!document.querySelector('#users-table tr[data-user="
           f"\"{ACCT_MADE}\"]')", "the account to be gone")
    c.that(ACCT_MADE not in _acct_roles(args.box),
           "show ui users has it no more")
    got = _post(b, "/settings/access/users",
                {"op": "delete", "name": args.user})
    c.that(got[0] != 200, f"the admin cannot remove themselves ({got})")
    c.has(b, "#ssh-everyone", "everybody's SSH keys are here for an admin")
    c.no_errors(b, "access as an admin")
  finally:
    b.close()

  for user, role in ((ACCT_OPERATOR, "operator"), (ACCT_VIEWER, "viewer")):
    print(f"access: {user}, {role}")
    b = Browser(args.chromium)
    try:
      b.size(*DESKTOP)
      _login_as(b, url, user, password)
      b.goto(url + "/settings/access")
      c.has(b, "#console-certificate", f"{role}: reads the certificate")
      for sel in ("#console-users", "#user-add-form", "#cert-form",
                  "#ssh-form", "#ssh-everyone"):
        c.that(not b.js(f"!!document.querySelector({sel!r})"),
               f"{role}: no {sel}")
      c.that((role == "operator") ==
             b.js("!!document.querySelector('#ssh-service')"),
             f"{role}: the SSH server is read by an operator only")
      got = _post(b, "/settings/access/users",
                  {"op": "add", "name": "x" + user, "role": "admin",
                   "password": password, "again": password})
      c.that(got[0] == 403, f"{role}: makes no account ({got})")
      _layout_shots(b, c, url, shots, "/settings/access", f"access-{role}")
      c.no_errors(b, f"access as {role}")
    finally:
      b.close()
  for user in (ACCT_OPERATOR, ACCT_VIEWER):
    _box(args.box, "einheit-f", "no", "ui", "user", user)

# ---- search fields: the clear button (assets/search.js) ---------------------

# What a field's clear button is and where it is, as the page draws it:
# null when the field has no button at all.
SEARCH_X = r"""
((sel) => {
  const f = document.querySelector(sel);
  const box = f && f.closest('.f-search');
  const x = box && box.querySelector(':scope > .f-search-x');
  if (!x) return null;
  const r = x.getBoundingClientRect(), i = f.getBoundingClientRect();
  const cs = getComputedStyle(f);
  return {
    shown: r.width > 0 && r.height > 0,
    label: x.getAttribute('aria-label'),
    tip: x.hasAttribute('data-tip'),
    icon: (x.querySelector('use') || {getAttribute: () => ''})
        .getAttribute('href'),
    tab: x.tabIndex,
    x: r.left + r.width / 2, y: r.top + r.height / 2,
    w: r.width, h: r.height,
    inside: r.left >= i.left - 1 && r.right <= i.right + 1 &&
            r.top >= i.top - 1 && r.bottom <= i.bottom + 1,
    room: parseFloat(cs.paddingRight) >= r.width,
    value: f.value,
    focused: document.activeElement === f,
  };
})
"""

def _search_x(b, sel):
  """The clear button of the field `sel`, measured (see SEARCH_X)."""
  return b.js(f"{SEARCH_X}({sel!r})")

def _press_x(b, sel):
  """Click a field's clear button where a person would: at its middle."""
  x = _search_x(b, sel)
  b.click(x["x"], x["y"])

def _search_typed(b, sel, text):
  """Type into a field as a person would, and let its listeners run."""
  b.js(f"(function () {{ var i = document.querySelector({sel!r}); "
       f"i.focus(); i.value = {text!r}; "
       "i.dispatchEvent(new Event('input', {bubbles: true})); "
       "i.dispatchEvent(new Event('keyup', {bubbles: true})); "
       "i.dispatchEvent(new Event('change', {bubbles: true})); })()")

def _query(b, key):
  return b.js(f"new URLSearchParams(location.search).get({key!r})")

def _search_button_checks(b, c, where, sel, label="Clear search"):
  """A field with text has a clear button that says what it does."""
  x = _search_x(b, sel)
  c.that(x is not None and x["shown"],
         f"{where}: a field with text has its clear button ({x})")
  if not x:
    return
  c.that(x["label"] == label, f"{where}: the button says {label!r} "
                              f"({x['label']!r})")
  c.that(x["tip"] and x["icon"].endswith("icons.svg#close"),
         f"{where}: the console's tip and its close icon ({x})")
  c.that(x["inside"] and x["room"],
         f"{where}: the button is inside the field's right end and the "
         f"text keeps clear of it ({x})")

def _search_cleared(b, c, where, sel):
  """After a clear: the field is empty, has the focus, and no button."""
  x = _search_x(b, sel)
  c.that(x is not None and x["value"] == "" and not x["shown"],
         f"{where}: cleared, the field is empty and the button gone ({x})")
  c.that(x is not None and x["focused"],
         f"{where}: the focus is back in the field")

def search_checks(b, c, url, shots):
  """Every kind of search field can be cleared, by its button and by
  Escape, and what it narrowed is whole again."""
  # ---- Leases: the framework's live filter, kept in the URL.
  _leases_page(b, url, "?q=alph")
  sel = "[data-filter]"
  c.that(b.js("document.querySelector('[data-filter]').value") == "alph",
         "Leases: the search from the address is in the field")
  _search_button_checks(b, c, "Leases", sel)
  # (The browser's own clear button of a type=search field, which
  # search.css hides, is a pseudo-element no script can measure: the
  # screenshot search-leases-phone.png shows one button.)
  _press_x(b, sel)
  b.wait("!new URLSearchParams(location.search).has('q')",
         "Leases: the search to leave the URL")
  _search_cleared(b, c, "Leases", sel)
  b.key("Escape")
  c.that(not b.js("document.activeElement === "
                  "document.querySelector('[data-filter]')"),
         "Leases: Escape in the empty search leaves it, as before")
  c.no_errors(b, "search: Leases")

  # ---- Drops: Escape clears, a second Escape leaves; the keyboard
  # reaches the button with Tab.
  b.goto(url + "/traffic/drops")
  _search_typed(b, sel, "zzz-nothing")
  b.wait("new URLSearchParams(location.search).get('q') === 'zzz-nothing'",
         "Drops: the filter in the URL")
  _search_button_checks(b, c, "Drops", sel, "Clear the filter")
  b.key("Escape")
  b.wait("!new URLSearchParams(location.search).has('q')",
         "Drops: Escape to take the filter out of the URL")
  _search_cleared(b, c, "Drops (Escape)", sel)
  _search_typed(b, sel, "zzz-nothing")
  b.key("Tab")
  c.that(b.js("document.activeElement.classList.contains('f-search-x')"),
         "Drops: Tab from the field reaches its clear button")
  b.key("Enter")
  b.wait("!new URLSearchParams(location.search).has('q')",
         "Drops: Enter on the button to take the filter out of the URL")
  _search_cleared(b, c, "Drops (keyboard)", sel)

  # ---- a picker's search (einheit-ui's select.js), made as it opens.
  b.js("document.querySelector('#drops-zone .c-picker-btn').click()")
  b.wait("!!document.querySelector('.c-picker-pop .c-picker-search')",
         "the zone picker to open")
  psel = ".c-picker-pop .c-picker-search"
  every = b.js("document.querySelectorAll('.c-picker-pop "
               "[role=option]').length")
  _search_typed(b, psel, "zzz")
  b.wait("document.querySelectorAll('.c-picker-pop [role=option]')"
         ".length < " + str(every), "the picker's search to narrow it")
  _search_button_checks(b, c, "the zone picker", psel)
  _press_x(b, psel)
  c.that(b.js("document.querySelectorAll('.c-picker-pop "
              "[role=option]').length") == every,
         "the zone picker: cleared, every zone is offered again")
  c.that(b.js("!!document.querySelector('.c-picker-pop')"),
         "the zone picker: it stays open while its search is cleared")
  _search_cleared(b, c, "the zone picker", psel)
  _search_typed(b, psel, "zzz")
  b.key("Escape")
  c.that(b.js("!!document.querySelector('.c-picker-pop')") and
         b.js(f"document.querySelector({psel!r}).value") == "",
         "the zone picker: Escape with text clears it and leaves it open")
  b.key("Escape")
  c.that(b.js("!document.querySelector('.c-picker-pop')"),
         "the zone picker: Escape in its empty search closes it, as before")
  c.no_errors(b, "search: Drops")

  # ---- Connections: the same filter on another page, by Escape.
  b.goto(url + "/traffic/connections?q=zzz-nothing")
  _search_button_checks(b, c, "Connections", sel, "Clear the filter")
  b.js("document.querySelector('[data-filter]').focus()")
  b.key("Escape")
  b.wait("!new URLSearchParams(location.search).has('q')",
         "Connections: Escape to take the filter out of the URL")
  _search_cleared(b, c, "Connections", sel)

  # ---- Interfaces: a list's own filter (select.js data-rows-filter).
  b.goto(url + "/network/interfaces")
  isel = "#if-filter"
  rows = "document.querySelectorAll('#if-table tr[data-row]:not([hidden])')"
  whole = b.js(rows + ".length")
  _search_typed(b, isel, "zzz-nothing")
  b.wait(rows + ".length === 0", "Interfaces: the filter to hide every row")
  _search_button_checks(b, c, "Interfaces", isel, "Clear the filter")
  _press_x(b, isel)
  b.wait(rows + f".length === {whole}", "Interfaces: every row again")
  _search_cleared(b, c, "Interfaces", isel)
  c.that(b.js("!document.querySelector('#if-range').closest('.f-search')"),
         "Interfaces: the field that selects by range is not a search")

  # ---- Changes, History: the history's own filter.
  b.goto(url + "/changes/history")
  hsel = "[data-chg-filter]"
  items = "document.querySelectorAll('.chg-hli:not([hidden])').length"
  whole = b.js(items)
  _search_typed(b, hsel, "zzz-nothing")
  c.that(b.js(items) == 0, "History: the filter hides every change")
  _search_button_checks(b, c, "History", hsel, "Clear the filter")
  _press_x(b, hsel)
  c.that(b.js(items) == whole, f"History: every change again ({whole})")
  _search_cleared(b, c, "History", hsel)
  c.no_errors(b, "search: Connections, Interfaces, History")

  # ---- Tables: a GET form; cleared, it asks again for everything and
  # the address carries no query.
  b.goto(url + "/policy/tables?table=blocked")
  entries = "document.querySelectorAll('tr[data-entry]').length"
  whole = b.js(entries)
  b.goto(url + "/policy/tables?table=blocked&q=198.51")
  tsel = "input[name=q]"
  some = b.js(entries)
  c.that(0 < some < whole,
         f"Tables: the search narrows the entries ({some} of {whole})")
  _search_button_checks(b, c, "Tables", tsel)
  _press_x(b, tsel)
  b.wait("!location.search.includes('q=198') && "
         "document.readyState === 'complete' && "
         "document.documentElement.dataset.consoleReady === 'true'",
         "Tables: the page without the search", seconds=15)
  c.that(_query(b, "table") == "blocked" and
         "q=" not in b.js("location.search"),
         f"Tables: the URL keeps the table and loses the query "
         f"({b.js('location.search')})")
  c.that(b.js(entries) == whole, "Tables: every entry again")
  # Emptied by hand and sent with Enter: no `q=` either.
  b.goto(url + "/policy/tables?table=blocked&q=198.51")
  b.js("var i = document.querySelector('input[name=q]'); i.focus();"
       "i.value = '';")
  b.key("Enter")
  b.wait("!location.search.includes('q=198') && "
         "document.readyState === 'complete'", "Tables: Enter on nothing")
  c.that("q=" not in b.js("location.search"),
         f"Tables: an emptied search sends no q= "
         f"({b.js('location.search')})")
  # Escape clears and asks again.
  b.goto(url + "/policy/tables?table=blocked&q=198.51")
  b.js("document.querySelector('input[name=q]').focus()")
  b.key("Escape")
  b.wait("!location.search.includes('q=') && "
         "document.readyState === 'complete'", "Tables: Escape")
  c.that(b.js(entries) == whole, "Tables: Escape shows every entry again")
  c.that(b.js("!document.querySelector('#entry-add input')"
              " || !document.querySelector('#entry-add input')"
              ".closest('.f-search')"),
         "Tables: the field an entry is typed into is not a search")
  c.no_errors(b, "search: Tables")

  # ---- Logs: a form the page's script sends; cleared, it asks again.
  b.goto(url + "/settings/logs?q=zzz-nothing")
  lsel = "#logs-q"
  _search_button_checks(b, c, "Logs", lsel)
  _press_x(b, lsel)
  b.wait("!location.search.includes('q=') && "
         "document.readyState === 'complete' && "
         "document.documentElement.dataset.consoleReady === 'true'",
         "Logs: the page without the text filter", seconds=15)
  c.that(b.js("document.querySelector('#logs-q').value") == "",
         "Logs: the text filter is gone after the clear")
  c.no_errors(b, "search: Logs")

  # ---- the editor's find: a button, but Escape stays the editor's.
  b.goto(url + "/policy/editor")
  b.wait("!!document.querySelector('#fwl-editor .cm-content')", "the editor")
  b.js("document.querySelector('#ed-find').click()")
  b.wait("!!document.querySelector('.cm-search input[main-field]')",
         "the find panel")
  fsel = ".cm-search input[main-field]"
  _search_typed(b, fsel, "zone")
  _search_button_checks(b, c, "the editor's find", fsel)
  _press_x(b, fsel)
  _search_cleared(b, c, "the editor's find", fsel)
  c.that(b.js("!!document.querySelector('.cm-search')"),
         "the editor's find: the panel stays open while it is cleared")
  _search_typed(b, fsel, "zone")
  b.key("Escape")
  c.that(b.js("!document.querySelector('.cm-search')"),
         "the editor's find: Escape still closes the panel, as the editor "
         "has it")
  c.no_errors(b, "search: the editor")

  # ---- Go to a page: a button; Escape empties and leaves, as before.
  b.goto(url + "/")
  csel = "[data-cmd]"
  _search_typed(b, csel, "dro")
  _search_button_checks(b, c, "Go to a page", csel)
  _press_x(b, csel)
  _search_cleared(b, c, "Go to a page", csel)
  _search_typed(b, csel, "dro")
  b.key("Escape")
  c.that(b.js("document.querySelector('[data-cmd]').value") == "" and
         b.js("document.activeElement !== "
              "document.querySelector('[data-cmd]')"),
         "Go to a page: Escape empties the field and leaves it, as before")

  # ---- a page of forms has no clear button but the shell's.
  b.goto(url + "/network/diagnostics")
  n = b.js("document.querySelectorAll('.f-search').length")
  c.that(n == 1, f"Diagnostics: no form field is made a search ({n})")
  c.no_errors(b, "search: Go to a page, Diagnostics")

  # ---- a phone: the button is a finger's, and the text keeps clear.
  b.size(*PHONE)
  try:
    for path, fsel, name in (
        ("/traffic/leases?q=alph", "[data-filter]", "leases"),
        ("/traffic/drops?q=zzz-nothing", "[data-filter]", "drops"),
        ("/policy/tables?table=blocked&q=198.51", "input[name=q]",
         "tables")):
      b.goto(url + path)
      x = _search_x(b, fsel)
      c.that(x is not None and x["shown"] and x["inside"] and x["room"],
             f"phone, {name}: the button is inside the field and the text "
             f"keeps clear of it ({x})")
      c.that(x is not None and x["w"] >= 36 and x["h"] >= 32,
             f"phone, {name}: a finger can hit the button ({x})")
      b.shot(shots / f"search-{name}-phone.png")
      layout = b.js(SHELL_AUDIT)
      c.that(not layout, f"phone, {name}: the layout holds ({layout})")
  finally:
    b.size(*DESKTOP)
  c.no_errors(b, "search: phone")

def run_search(c, args, url, password):
  """`--only search`, as --user, in Chromium."""
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    b.own_focus()
    _login_as(b, url, args.user, password)
    search_checks(b, c, url, args.shots)
  finally:
    b.close()

def main():
  ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
  ap.add_argument("--url", default="http://127.0.0.1:8444")
  ap.add_argument("--user", default="demo")
  ap.add_argument("--password-file", required=True,
                  help="file holding the account's password")
  ap.add_argument("--shots", required=True, type=pathlib.Path,
                  help="directory the screenshots go to")
  ap.add_argument("--chromium", default=shutil.which("chromium") or
                  "/usr/bin/chromium")
  ap.add_argument("--firefox", default=shutil.which("firefox") or "",
                  help="a Firefox to repeat the layout checks in; empty "
                       "skips them")
  ap.add_argument("--setup-url", default="",
                  help="a dashboard with no account yet, for its setup page")
  ap.add_argument("--policy", action="store_true",
                  help="also change the policy: add rules, apply them "
                       "confirmed, confirm one and let one expire (about "
                       "two minutes; only against a box you may reload)")
  ap.add_argument("--only-policy", action="store_true",
                  help="run the policy checks and nothing else")
  ap.add_argument("--viewer-user", default="",
                  help="a viewer account, for what a viewer may not do")
  ap.add_argument("--viewer-password-file", default="")
  ap.add_argument("--other-user", default="",
                  help="for --only changes: a second operator, whose "
                       "change waits while --policy-user's candidate does")
  ap.add_argument("--other-password-file", default="")
  ap.add_argument("--expect-stats", action="store_true",
                  help="a zone of the box counts its verdicts and records "
                       "its drops with TCP flags (stats, drop_events)")
  ap.add_argument("--expect-drops", action="store_true",
                  help="require drop events to be arriving")
  ap.add_argument("--policy-user", default="",
                  help="an operator or admin account for the steps that "
                       "change the policy: its candidate is its own, so "
                       "the run does not discard the work of whoever is "
                       "logged in as --user")
  ap.add_argument("--policy-password-file", default="")
  ap.add_argument("--scale-url", default="",
                  help="a second dashboard on a box with dozens of ports "
                       "and zones and hundreds of VLAN sub-interfaces "
                       "(devbox.py scale): selection, filter, sort and "
                       "paging are checked there, with --policy also a "
                       "bulk move of ports through the pipeline")
  ap.add_argument("--only", default="",
                  help="run only these, comma separated, as the policy "
                       "account: fill, network, scale, features, dhcp; and "
                       "settings, reject, gateway, conntrack, forwards, "
                       "services, tools (or diagnostics), terminal, numbers, "
                       "search, spelling, timerange, "
                       "updates, ssh, account, access, paste, policydir, "
                       "rules, backups, "
                       "history, "
                       "settings-look, names, proxies, verdict, hairpin, "
                       "as --user, who is an admin")
  ap.add_argument("--box", default="",
                  help="the container the console under --url runs in "
                       "(devbox.py's): the settings checks run einheit-f "
                       "there, and change the box's change rules")
  ap.add_argument("--dhcp-box", default="f-dhcp-box",
                  help="for --only dhcp: the container of "
                       "tests/cli/dhcpbox.py whose console --url is; its "
                       "LAN host is asked to take a lease")
  ap.add_argument("--features-box", default="",
                  choices=[""] + sorted(FEATURE_BOXES),
                  help="for --only features: which features.yaml the box "
                       "was brought up with (devbox.py --features)")
  ap.add_argument("--widget-vectors", default="",
                  help="for --only widgets: einheit-ui's "
                       "tests/widget_vectors.json (default: the tree this "
                       "build used)")
  ap.add_argument("--ssh-keys", default="",
                  help="for --only ssh: where the run makes its test keys "
                       "(default: <shots>/ssh-keys)")
  ap.add_argument("--memory-mb", type=int,
                  default=bounded.DEFAULT_MEMORY // 1024 ** 2,
                  help="hard memory cap for this run and its browsers")
  ap.add_argument("--timeout-s", type=int, default=bounded.DEFAULT_SECONDS,
                  help="the whole run is ended after this long")
  args = ap.parse_args()
  # Before a browser is started or a page is read: under a memory cap
  # and a timeout, always. See bounded.py for why.
  global IN_SCOPE  # pylint: disable=global-statement
  IN_SCOPE = bounded.run_capped(args.memory_mb * 1024 ** 2, args.timeout_s)
  password = pathlib.Path(args.password_file).read_text().strip()
  url = args.url.rstrip("/")

  c = Check()
  if args.only:
    only = set(args.only.split(","))
    args.shots.mkdir(parents=True, exist_ok=True)
    if only & {"fill", "network"}:
      user, secret = _policy_account(args, password)
      b = Browser(args.chromium)
      try:
        b.size(*DESKTOP)
        _login_as(b, url, user, secret)
        if "fill" in only:
          fill_checks(b, c, url, args.shots)
        if "network" in only:
          network_checks(b, c, url, args.shots)
        c.no_errors(b, "fill and network")
      finally:
        b.close()
    if "dhcp" in only:
      user, secret = _policy_account(args, password)
      b = Browser(args.chromium)
      try:
        b.size(*DESKTOP)
        _login_as(b, url, user, secret)
        print(f"dhcp, as {user}: a server, a real lease, make static")
        dhcp_checks(b, c, url, args.shots, args.dhcp_box)
        print("dhcp: light and compact")
        dhcp_look_checks(b, c, url, args.shots)
        print("dhcp: under the box's change rules")
        dhcp_rules_checks(b, c, url, args.shots, args.dhcp_box)
      finally:
        b.close()
      if args.viewer_user:
        print("dhcp: a viewer")
        dhcp_viewer_checks(c, args, url, pathlib.Path(
            args.viewer_password_file).read_text().strip())
    if "features" in only:
      user, secret = _policy_account(args, password)
      b = Browser(args.chromium)
      try:
        _login_as(b, url, user, secret)
        features_checks(b, c, url, args.features_box, args.shots)
      finally:
        b.close()
    if "settings" in only:
      run_settings(c, args, url, password)
    if only & {"reject", "gateway", "conntrack", "forwards", "services"}:
      run_catchup(c, args, url, password, only)
    if "terminal" in only:
      import e2e_terminal  # pylint: disable=import-outside-toplevel
      e2e_terminal.run_all(c, args, url, password, sys.modules[__name__])
    # No spelling or grammar marks in code (tests/ui/e2e_spelling.py).
    if "spelling" in only:
      import e2e_spelling  # pylint: disable=import-outside-toplevel
      e2e_spelling.run(c, args, url, password, sys.modules[__name__])
    # Diagnostics' checks are the tools' (tests/ui/e2e_tools.py).
    if only & {"tools", "diagnostics"}:
      import e2e_tools  # pylint: disable=import-outside-toplevel
      e2e_tools.run(c, args, url, password, sys.modules[__name__])
    if "scale" in only:
      run_scale(c, args, password)
    if "polish" in only:
      run_polish(c, args, url, password)
    if "widgets" in only:
      run_widgets(c, args, url, password)
    if "updates" in only:
      run_updates(c, args, url, password)
    if "backups" in only:
      run_backups(c, args, url, password)
    if "settings-look" in only:
      run_settings_look(c, args, url, password)
    if "history" in only:
      run_history(c, args, url, password)
    if "numbers" in only:
      run_numbers(c, args, url, password)
    if "search" in only:
      run_search(c, args, url, password)
    if only & {"paste", "policydir", "rules"}:
      run_policy_files(c, args, url, password, only)
    if "ssh" in only:
      run_ssh(c, args, url, password)
    # Filtering by name (tests/ui/e2e_names.py).
    if "names" in only:
      import e2e_names  # pylint: disable=import-outside-toplevel
      e2e_names.run(c, args, url, password, sys.modules[__name__])
    # The gateway's Layer 7 operator surface (tests/ui/e2e_gateway_l7.py).
    if only & {"proxies", "verdict", "hairpin"}:
      import e2e_gateway_l7  # pylint: disable=import-outside-toplevel
      e2e_gateway_l7.run(c, args, url, password, sys.modules[__name__],
                         only)
    # The time range picker (tests/ui/e2e_timerange.py).
    if "timerange" in only:
      import e2e_timerange  # pylint: disable=import-outside-toplevel
      e2e_timerange.run(c, args, url, password, sys.modules[__name__])
    if "account" in only:
      run_account(c, args, url, password)
    if "access" in only:
      run_access(c, args, url, password)
    # The Changes area's checks (tests/ui/e2e_changes.py).
    if "changes" in only:
      import e2e_changes  # pylint: disable=import-outside-toplevel
      e2e_changes.run(c, args, url, password, sys.modules[__name__])
    if LEASE_DELAY:
      print("leases: the open page was told "
            + ", ".join(f"{d * 1000:.0f} ms" for d in LEASE_DELAY)
            + " after dnsmasq wrote its lease file")
    c.that(not NATIVE_DIALOGS,
           f"no native browser dialog opened: {NATIVE_DIALOGS}")
    print(f"{c.passed} checks passed, {len(c.failed)} failed; screenshots "
          f"in {args.shots}")
    return 1 if c.failed else 0
  if args.only_policy:
    run_policy(c, args, url, password)
    if args.viewer_user:
      print("policy: a viewer")
      viewer_checks(c, args, url, pathlib.Path(
          args.viewer_password_file).read_text().strip())
    c.that(not NATIVE_DIALOGS,
           f"no native browser dialog opened: {NATIVE_DIALOGS}")
    print(f"{c.passed} checks passed, {len(c.failed)} failed; screenshots "
          f"in {args.shots}")
    return 1 if c.failed else 0
  c = Check()
  b = Browser(args.chromium)
  try:
    b.size(*DESKTOP)
    steps = [
        ("login and setup pages",
         lambda: auth_page_checks(b, c, url, args.setup_url, args.shots)),
        ("login", lambda: login(b, c, url, args.user, password)),
        ("shell and keyboard", lambda: shell_checks(b, c, url)),
        ("overview", lambda: overview_checks(b, c, url, args.expect_stats)),
        ("drops", lambda: drops_checks(b, c, url, args.expect_drops,
                                       args.expect_stats)),
        ("connections and NAT", lambda: table_checks(b, c, url)),
    ]
    for name, step in steps:
      print(f"{name}")
      step()
      c.no_errors(b, name)
    print("every page")
    for path, title, selector in PAGES:
      b.goto(url + path)
      c.has(b, selector, f"{title}: {selector} is on the page")
      c.that(title in b.js("document.title"), f"{title} is in the tab title")
      # My account is the account menu's, not the rail's.
      marked = b.js("!!document.querySelector('.c-rail [aria-current="
                    "\"page\"]')")
      c.that(marked == (path != "/account"),
             f"{title} is marked in the rail, or is the menu's")
      b.pump(1.0)
      c.no_errors(b, title)
    if args.policy:
      run_policy(c, args, url, password)
    if args.policy and args.box:
      run_settings(c, args, url, password)
    print("layout at every window size")
    layout_checks(b, c, url, args.shots)
    print("themes and screenshots")
    theme_and_shots(b, c, url, args.shots)
    print("logout")
    logout(b, c, url)
  finally:
    b.close()
  if args.policy and args.viewer_user:
    print("policy: a viewer")
    viewer_checks(c, args, url, pathlib.Path(
        args.viewer_password_file).read_text().strip())
  if args.firefox:
    print("layout at every window size, in Firefox")
    firefox_layout(c, args, url, password)
  if args.scale_url:
    run_scale(c, args, password)
  c.that(not NATIVE_DIALOGS,
         f"no native browser dialog opened: {NATIVE_DIALOGS}")
  print(f"{c.passed} checks passed, {len(c.failed)} failed; screenshots in "
        f"{args.shots}")
  return 1 if c.failed else 0

if __name__ == "__main__":
  sys.exit(main())
