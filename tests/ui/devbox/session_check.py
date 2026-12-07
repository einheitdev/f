#!/usr/bin/env python3
"""Ask the console, from a host on the dev box's LAN, where it thinks
this session arrives.

tests/ui/devbox.py runs this inside the namespace `lanhost` of the dev
container, whose only way to the box is lan0. It logs in to the console
instance that listens on the LAN address, reads Network, Interfaces,
and prints what the page says about the session: the sentence, and the
row it marks. The browser test cannot do this: its browser reaches the
console through a listener on the box's own loopback.

The password comes on standard input, never on the command line.
"""

import http.cookiejar
import re
import sys
import urllib.parse
import urllib.request


def main():
  """Log in, read the page, print what it says; 0 if it names lan0."""
  url, user = sys.argv[1], sys.argv[2]
  password = sys.stdin.readline().rstrip("\n")
  jar = http.cookiejar.CookieJar()
  opener = urllib.request.build_opener(
      urllib.request.HTTPCookieProcessor(jar))
  login = opener.open(url + "/login", timeout=10).read().decode()
  token = re.search(r'name="csrf" value="([^"]*)"', login)
  if not token:
    print("the login page carries no csrf field")
    return 2
  form = urllib.parse.urlencode({
      "user": user, "password": password, "next": "/",
      "csrf": token.group(1)}).encode()
  opener.open(url + "/login", data=form, timeout=10).read()
  page = opener.open(url + "/network/interfaces", timeout=10).read().decode()
  banner = re.search(r'id="session-path"[^>]*>([^<]*)<', page)
  marked = re.findall(r'<tr data-row="([^"]+)"[^>]*data-session="true"',
                      page)
  print("the page says:", banner.group(1).strip() if banner else "nothing")
  print("the row it marks:", ", ".join(marked) or "none")
  detail = opener.open(url + "/network/interfaces/detail?id=lan0",
                       timeout=10).read().decode()
  warned = 'id="detail-session"' in detail
  print("lan0's panel warns:", "yes" if warned else "no")
  ok = (banner is not None and "arrives on lan0" in banner.group(1) and
        marked == ["lan0"] and warned)
  return 0 if ok else 1


if __name__ == "__main__":
  sys.exit(main())
