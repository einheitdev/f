"""Browser checks that code is not prose: no spelling or grammar marks.

`console_e2e.py --only spelling` runs them as `--user` (an admin) on the
dev box (`devbox.py dev`, which runs f-terminal for the drawer).

  editor    the policy editor's content says spellcheck=false and keeps
            Grammarly and LanguageTool out; with Settings' Spelling on
            (the default) a comment's span says spellcheck=true and no
            other token does; with it off none does; a test file is
            never checked; and Chromium underlines a misspelt word in a
            comment and no word of the code
  find      the editor's find and replace fields, and a dialog's field
  rules     the Rules page's FWL sheet as the editor; the rule form's
            typed fields are code and its comment is prose
  terminal  the drawer's and /terminal's xterm helper textarea
  settings  the switch is under Editor, after Tab width

Firefox is not checked here: a headless Firefox runs no spellcheck at
all, not even in a plain textarea.
"""

import json

# What an element that takes code says, to the browser, a phone's
# keyboard, Grammarly and LanguageTool.
CODE_ATTRS = {
    "spellcheck": "false",
    "autocorrect": "off",
    "autocapitalize": "off",
    "data-gramm": "false",
    "data-gramm_editor": "false",
    "data-enable-grammarly": "false",
    "data-lt-active": "false",
}

ATTRS_JS = ("(el => el ? Object.fromEntries(" + json.dumps(list(CODE_ATTRS))
            + ".map(k => [k, el.getAttribute(k)])) : null)")

COMMENT = "# thsi coment is mispeled"

# Which words of the editor a browser underlined as misspelt: a
# screenshot of the content, drawn on a canvas, and the red of the
# spelling mark found just under each word. [[word, is_comment,
# underlined], ...]
UNDERLINED_JS = r"""
(async (png, clip) => {
  const img = new Image();
  img.src = 'data:image/png;base64,' + png;
  await img.decode();
  const cv = document.createElement('canvas');
  cv.width = img.width;
  cv.height = img.height;
  const g = cv.getContext('2d');
  g.drawImage(img, 0, 0);
  const px = g.getImageData(0, 0, cv.width, cv.height).data;
  const red = (x, y) => {
    if (x < 0 || y < 0 || x >= cv.width || y >= cv.height) return false;
    const i = (y * cv.width + x) * 4;
    return px[i] > 150 && px[i + 1] < 110 && px[i + 2] < 110;
  };
  const out = [];
  const root = document.querySelector('#fwl-editor .cm-content');
  const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  let n;
  while ((n = walk.nextNode())) {
    const comment = !!n.parentElement.closest('.e-tok-comment');
    const re = /[A-Za-z]{3,}/g;
    let m;
    while ((m = re.exec(n.data))) {
      const r = document.createRange();
      r.setStart(n, m.index);
      r.setEnd(n, m.index + m[0].length);
      const b = r.getBoundingClientRect();
      if (b.bottom < clip.y || b.bottom > clip.y + clip.height) continue;
      let hits = 0;
      for (let x = Math.floor(b.left - clip.x);
           x < Math.ceil(b.right - clip.x); x++) {
        for (let y = Math.floor(b.bottom - clip.y) - 2;
             y <= Math.ceil(b.bottom - clip.y) + 3; y++) {
          if (red(x, y)) hits++;
        }
      }
      out.push([m[0], comment, hits > 3]);
    }
  }
  return out;
})
"""

def attrs(b, selector):
  """The code attributes of the first element `selector` finds."""
  return b.js(ATTRS_JS + f"(document.querySelector({json.dumps(selector)}))")

def spell_marks(b, root):
  """Under `root`: how many comment spans, how many say spellcheck=true,
  and the classes of whatever else says it."""
  return b.js(
      "(r => { r = document.querySelector(r); const c = [...r.querySelectorAll("
      "'.e-tok-comment')]; return {comments: c.length, checked: c.filter("
      "e => e.getAttribute('spellcheck') === 'true').length, others: [..."
      "r.querySelectorAll('[spellcheck=\"true\"]')].filter(e => !e.classList"
      ".contains('e-tok-comment')).map(e => e.className)}; })("
      + json.dumps(root) + ")")

def code_tokens_inherit(b, root):
  """Whether every coloured token that is not a comment is checked by
  nobody: the nearest element that says spellcheck says false."""
  return b.js(
      "(r => { r = document.querySelector(r); const t = [...r.querySelectorAll("
      "'[class^=\"e-tok-\"]:not(.e-tok-comment)')]; return t.length > 0 && "
      "t.every(e => e.closest('[spellcheck]').getAttribute('spellcheck') === "
      "'false'); })(" + json.dumps(root) + ")")

def editor_checks(b, c, e2e, url, shots):
  """The editor, with Spelling on and off."""
  e2e._set_pref(b, url, "editor_spell", "on")  # pylint: disable=W0212
  b.goto(url + "/policy/editor")
  b.wait("document.querySelector('#fwl-editor').dataset.ready === 'true'",
         "the editor")
  got = attrs(b, "#fwl-editor .cm-content")
  c.that(got == CODE_ATTRS,
         f"the editor's content keeps spellcheck, autocorrect, Grammarly "
         f"and LanguageTool out ({got})")
  c.that(b.js("document.querySelector('#fwl-editor').dataset.spell") == "on",
         "Spelling is on for a user who never chose")
  text = b.js("window.fwlEditor.view.state.doc.toString()")
  b.js("window.fwlEditor.setText(" + json.dumps(COMMENT + "\n" + text) + ")")
  b.pump(0.3)
  marks = spell_marks(b, "#fwl-editor .cm-content")
  c.that(marks["comments"] > 0 and marks["checked"] == marks["comments"],
         f"with Spelling on every comment is spellchecked ({marks})")
  c.that(not marks["others"],
         f"and nothing else is ({marks['others']})")
  c.that(code_tokens_inherit(b, "#fwl-editor .cm-content"),
         "a token of code is under spellcheck=false")
  underline_checks(b, c, shots)

  # The find field, and a dialog's field.
  b.js("document.querySelector('#ed-find').click()")
  b.wait("!!document.querySelector('.cm-search input.cm-textfield')",
         "the find panel")
  b.pump(0.2)
  for sel, what in (("#fwl-editor .cm-search input[main-field]", "find"),
                    ("#fwl-editor .cm-search input[name=replace]",
                     "replace")):
    got = attrs(b, sel)
    c.that(got == CODE_ATTRS, f"the editor's {what} field is code ({got})")
  if b.js("!!document.querySelector('#new-test')"):
    b.js("document.querySelector('#new-test').click()")
    b.wait("!!" + e2e.OPEN_DIALOG, "the new test dialog")
    b.pump(0.2)
    got = attrs(b, "dialog.c-dialog[open] input[name=name]")
    c.that(got == CODE_ATTRS, f"a dialog's name field is code ({got})")
    e2e._dialog_press(b, "cancel")  # pylint: disable=W0212

  # A test file is not coloured, and so not checked either.
  test = b.js("(window.fwlEditor.files.find(f => f.test) || {}).name || ''")
  if test:
    b.js(f"window.fwlEditor.open({json.dumps(test)})")
    b.js("window.fwlEditor.setText('# thsi coment\\n' + "
         "window.fwlEditor.view.state.doc.toString())")
    b.pump(0.3)
    c.that(b.js("document.querySelectorAll('#fwl-editor .cm-content "
                "[spellcheck=\"true\"]').length") == 0,
           f"in the test file {test} nothing is spellchecked")
  else:
    print("spelling: the policy has no test file; that check is skipped")

  # Off: nothing in the editor is checked; extensions stay out.
  e2e._set_pref(b, url, "editor_spell", "off")  # pylint: disable=W0212
  b.goto(url + "/policy/editor")
  b.wait("document.querySelector('#fwl-editor').dataset.ready === 'true'",
         "the editor")
  b.js("window.fwlEditor.setText(" + json.dumps(COMMENT + "\n" + text) + ")")
  b.pump(0.3)
  marks = spell_marks(b, "#fwl-editor .cm-content")
  c.that(b.js("document.querySelector('#fwl-editor').dataset.spell") ==
         "off" and marks["comments"] > 0 and marks["checked"] == 0 and
         not marks["others"],
         f"with Spelling off no comment is spellchecked ({marks})")
  got = attrs(b, "#fwl-editor .cm-content")
  c.that(got == CODE_ATTRS, f"and the extensions stay out ({got})")
  e2e._set_pref(b, url, "editor_spell", "on")  # pylint: disable=W0212
  b.goto(url + "/policy/editor")

def underline_checks(b, c, shots):
  """What Chromium draws: a misspelt word of a comment underlined, no
  word of the code. A browser checks what is typed: a word is typed at
  the end of the comment."""
  b.js("window.fwlEditor.view.focus(); window.fwlEditor.view.dispatch("
       "{selection: {anchor: window.fwlEditor.view.state.doc.line(1).to}})")
  b.call("Input.insertText", text=" helo")
  b.key(" ", code="Space")
  b.pump(3.0)
  compiles = b.js("document.querySelector('#check-state').dataset"
                  ".compiles === 'true'")
  clip = b.js("(r => ({x: r.left, y: r.top, width: Math.min(r.width, "
              "innerWidth - r.left), height: Math.min(r.height, innerHeight - "
              "r.top), scale: 1}))(document.querySelector('#fwl-editor "
              ".cm-scroller').getBoundingClientRect())")
  png = b.call("Page.captureScreenshot", format="png", clip=clip)["data"]
  b.shot(shots / "spelling-editor.png")
  words = b.js(UNDERLINED_JS + f"({json.dumps(png)}, {json.dumps(clip)})")
  in_comment = [w for w, comment, hit in words if comment and hit]
  in_code = [w for w, comment, hit in words if not comment and hit]
  if not in_comment:
    print("spelling: this Chromium underlined nothing (no dictionary?); "
          "only that no code is underlined is checked")
  else:
    c.that({"thsi", "coment", "helo"} <= set(in_comment),
           f"Chromium underlines the misspelt words of a comment "
           f"({in_comment})")
  # A problem of the check is underlined too, in red: only a policy
  # that compiles says something about spelling.
  if compiles:
    c.that(not in_code,
           f"and no word of the code ({in_code}, of "
           f"{sum(1 for w in words if not w[1])} words of code)")
  b.key("Escape", code="Escape")

def rules_checks(b, c, e2e, url):
  """The Rules page's FWL sheet and the rule form's fields."""
  b.goto(url + "/policy/rules?zone=lan")
  e2e._open_raw(  # pylint: disable=W0212
      b, "document.querySelector('[data-rule-add]').click()")
  got = attrs(b, "#rule-raw .cm-content")
  c.that(got == CODE_ATTRS, f"the Rules page's FWL sheet is code ({got})")
  b.js("window.rulesRaw.set(" + json.dumps(COMMENT + "\nallow tcp 22") + ")")
  b.pump(0.3)
  marks = spell_marks(b, "#rule-raw .cm-content")
  c.that(marks["comments"] == 1 and marks["checked"] == 1 and
         not marks["others"],
         f"and only its comment is spellchecked, as in the editor ({marks})")
  c.that(code_tokens_inherit(b, "#rule-raw .cm-content"),
         "a token of its code is under spellcheck=false")
  b.js("window.rulesRaw.set('')")
  for name in ("ports", "src", "counter"):
    got = attrs(b, f"#rule-form [name={name}]")
    c.that(got == CODE_ATTRS, f"the rule form's {name} field is code ({got})")
  prose = attrs(b, "#rule-form [name=comment]")
  c.that(prose and prose["data-lt-active"] is None and
         prose["spellcheck"] != "false",
         f"and its comment is prose, left to the browser ({prose})")
  b.js("document.querySelector('#rule-sheet [data-sheet-close]').click()")
  b.pump(0.3)

def terminal_checks(b, c, e2e, url):
  """xterm's helper textarea, in the drawer and on /terminal."""
  b.goto(url + "/")
  if not b.js("!!document.querySelector('#c-term-button')"):
    c.that(False, "the terminal button, for its textarea (devbox.py dev "
                  "runs f-terminal)")
    return
  # A session is the user's and outlives the page: it is waited for,
  # and closed at the end, or it counts against the next run's.
  session = ("!!document.documentElement.dataset.terminalSession && "
             "!!document.querySelector('textarea.xterm-helper-textarea')")
  b.js("window.FTerminal.open()")
  b.wait(session, "the drawer's terminal", 20)
  got = attrs(b, "#term-drawer textarea.xterm-helper-textarea")
  c.that(got == CODE_ATTRS, f"the drawer's terminal is code ({got})")
  b.goto(url + "/terminal")
  b.wait(session, "/terminal's terminal", 20)
  got = attrs(b, "textarea.xterm-helper-textarea")
  c.that(got == CODE_ATTRS, f"/terminal's terminal is code ({got})")
  b.goto(url + "/")
  b.js("window.FTerminal.open()")
  b.wait(session, "the drawer's terminal", 20)
  b.js("document.querySelector('[data-term-act=close]').click()")
  b.wait("!window.FTerminal.state().session",
         "the terminal session to be closed")
  b.pump(1.0)
  # Opening the drawer kept it open for the user: the next page would
  # open it, and a session, again.
  e2e._set_pref(b, url, "terminal_open", "off")  # pylint: disable=W0212

def settings_checks(b, c, url):
  """The switch, under Editor, after Tab width."""
  b.goto(url + "/settings")
  keys = b.js("[...document.querySelectorAll('#prefs-editor [data-pref]')]"
              ".map(e => e.dataset.pref).filter((k, i, a) => a.indexOf(k) "
              "=== i)")
  c.that(keys[-2:] == ["editor_tab", "editor_spell"],
         f"Spelling is under Editor, after Tab width ({keys})")
  c.that(b.js("document.querySelector('[data-pref=editor_spell]')"
              ".dataset.chosen") == "on", "and it is on")

def run(c, args, url, password, e2e):
  """`--only spelling`."""
  b = e2e.Browser(args.chromium)
  try:
    b.size(*e2e.DESKTOP)
    b.own_focus()
    e2e._login_as(b, url, args.user, password)  # pylint: disable=W0212
    e2e._post(b, "/policy/discard", {})  # pylint: disable=W0212
    for name, step in (
        ("spelling: the editor", lambda: editor_checks(b, c, e2e, url,
                                                       args.shots)),
        ("spelling: the Rules page", lambda: rules_checks(b, c, e2e, url)),
        ("spelling: the terminal", lambda: terminal_checks(b, c, e2e, url)),
        ("spelling: Settings", lambda: settings_checks(b, c, url))):
      print(name)
      step()
      c.no_errors(b, name)
  finally:
    b.close()
