#!/usr/bin/env python3
"""One step at the web console, as a logged-in account, from inside the
box: what tests/cli/clibox.py needs to walk a change between the
console and the CLI in both directions.

  console_walk.py <url> <user> apply <policy-file> [minutes]
  console_walk.py <url> <user> confirm | revert | extend [minutes]
  console_walk.py <url> <user> bar

`apply` puts the file's text in the account's candidate and applies it
with a confirm window; `bar` prints what the console's own status says
is pending. The password comes on standard input, never on the command
line. Prints the console's answer as JSON and exits 0 when it said ok.
"""

import http.cookiejar
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

class Console:
  """A session with the console."""

  def __init__(self, url, user, password):
    self.url = url
    jar = http.cookiejar.CookieJar()
    self.opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar))
    login = self.get("/login")
    token = re.search(r'name="csrf" value="([^"]*)"', login)
    if not token:
      raise SystemExit("the login page carries no csrf field")
    form = urllib.parse.urlencode({
        "user": user, "password": password, "next": "/",
        "csrf": token.group(1)}).encode()
    self.opener.open(url + "/login", data=form, timeout=15).read()
    page = self.get("/changes/pending")
    found = (re.search(r'name="csrf"[^>]*(?:value|content)="([^"]*)"', page)
             or re.search(r'(?:value|content)="([^"]*)"[^>]*name="csrf"',
                          page))
    if not found:
      raise SystemExit("logged in, but no page carries the session's "
                       "csrf token: wrong password?")
    self.csrf = found.group(1)

  def get(self, path):
    """A page's text."""
    return self.opener.open(self.url + path, timeout=15).read().decode()

  def post(self, path, body):
    """POST JSON as the page's own script does; the reply as JSON."""
    req = urllib.request.Request(
        self.url + path, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json",
                 "X-CSRF-Token": self.csrf})
    try:
      text = self.opener.open(req, timeout=200).read().decode()
    except urllib.error.HTTPError as exc:
      text = exc.read().decode()
    try:
      return json.loads(text)
    except ValueError:
      return {"ok": False, "error": text[:400]}

def main():
  """Run one step; 0 when the console said ok."""
  url, user, step = sys.argv[1], sys.argv[2], sys.argv[3]
  rest = sys.argv[4:]
  console = Console(url, user, sys.stdin.readline().rstrip("\n"))
  if step == "bar":
    page = console.get("/changes/history")
    line = re.search(r'id="[^"]*pending[^"]*"[^>]*>([^<]+)<', page)
    print(json.dumps({"ok": True,
                      "pending": line.group(1).strip() if line else "",
                      "names_cli": "cli" in page}))
    return 0
  if step == "apply":
    with open(rest[0], encoding="utf-8") as f:
      saved = console.post("/policy/editor/save", {"text": f.read()})
    if not saved.get("ok"):
      print(json.dumps(saved))
      return 1
    reply = console.post("/policy/apply",
                         {"minutes": int(rest[1]) if len(rest) > 1 else 5})
  elif step in ("confirm", "revert"):
    reply = console.post(f"/policy/{step}", {})
  elif step == "extend":
    reply = console.post("/policy/extend",
                         {"minutes": int(rest[0]) if rest else 5})
  else:
    raise SystemExit(f"unknown step {step}")
  print(json.dumps(reply))
  return 0 if reply.get("ok") else 1

if __name__ == "__main__":
  sys.exit(main())
