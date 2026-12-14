"""l7_browsers.py's and l7_browser_peer.py's own parts: the DNS
messages, the HTTP answers, the plan, the browsers' command lines and
the reading of what came back. The harness itself needs root and the
browsers' image, and runs by hand."""

import argparse
import base64
import json
import pathlib
import socket
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import l7_browser_peer as peer  # noqa: E402
import l7_browsers as lb  # noqa: E402

def _query(name, qtype, qid=0x1234):
  return (struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) +
          peer.encode_name(name) + struct.pack("!HH", qtype, 1))

def _answers(resp):
  """(rcode, [(type, rdata)]) of a response to one question."""
  _, flags, _, an, _, _ = struct.unpack("!HHHHHH", resp[:12])
  _, off = peer.decode_name(resp, 12)
  off += 4
  out = []
  for _ in range(an):
    ptr, rtype, _, _, n = struct.unpack("!HHHIH", resp[off:off + 12])
    assert ptr == 0xC00C
    out.append((rtype, resp[off + 12:off + 12 + n]))
    off += 12 + n
  return flags & 0xF, out

def test_a_question_is_read_back():
  qid, flags, name, qtype, end = peer.parse_query(
      _query("WWW.Bad.Example", 65))
  assert (qid, name, qtype) == (0x1234, "www.bad.example", 65)
  assert flags == 0x0100 and end == len(_query("www.bad.example", 65))

def test_the_zone_answers_a_and_https_by_name_and_wildcard():
  zone = lb.zone(b"\x00\x01")
  rcode, recs = _answers(peer.answer(_query("x.good.example", 1), zone))
  assert rcode == 0 and recs == [(1, socket.inet_aton(lb.SERVER))]
  rcode, recs = _answers(peer.answer(_query("x.good.example", 65), zone))
  assert recs == [(65, peer.https_rdata(["h3"]))]
  # alt.good.example has no HTTPS record (Alt-Svc alone) and an
  # address of its own: the name itself beats the wildcard.
  rcode, recs = _answers(peer.answer(_query("alt.good.example", 65), zone))
  assert rcode == 0 and recs == []
  _, recs = _answers(peer.answer(_query("alt.good.example", 1), zone))
  assert recs == [(1, socket.inet_aton(lb.ALT))]
  # No AAAA: the browsers stay on IPv4.
  rcode, recs = _answers(peer.answer(_query("x.good.example", 28), zone))
  assert rcode == 0 and recs == []
  rcode, recs = _answers(peer.answer(_query("nowhere.test", 1), zone))
  assert rcode == 3 and recs == []

def test_the_ech_name_carries_its_config_in_its_https_record():
  config = peer.ech_config_list("public.ech.example", bytes(32))
  zone = lb.zone(config)
  _, recs = _answers(peer.answer(_query("hidden.ech.example", 65), zone))
  rdata = recs[0][1]
  assert rdata[:3] == b"\x00\x01\x00"
  # alpn (key 1), then ech (key 5) with the config list as its value.
  assert rdata[3:5] == b"\x00\x01"
  n = struct.unpack("!H", rdata[5:7])[0]
  assert rdata[7:7 + n] == b"\x02h3"
  rest = rdata[7 + n:]
  assert struct.unpack("!HH", rest[:4]) == (5, len(config))
  assert rest[4:] == config

def test_an_ech_config_list_is_laid_out_as_rfc_9849_says():
  key = bytes(range(32))
  lst = peer.ech_config_list("public.ech.example", key, config_id=7)
  assert struct.unpack("!H", lst[:2])[0] == len(lst) - 2
  version, length = struct.unpack("!HH", lst[2:6])
  assert version == 0xFE0D and length == len(lst) - 6
  c = lst[6:]
  assert c[0] == 7 and struct.unpack("!H", c[1:3])[0] == peer.HPKE_X25519
  assert struct.unpack("!H", c[3:5])[0] == 32 and c[5:37] == key
  assert struct.unpack("!HHH", c[37:43]) == (4, 1, 1)
  assert c[43] == 0 and c[44] == len("public.ech.example")
  assert c[45:45 + 18] == b"public.ech.example"
  assert c[63:] == b"\x00\x00"

def test_the_zone_prefers_the_longest_wildcard():
  zone = {"*.example": {"a": "1.1.1.1"}, "*.x.example": {"a": "2.2.2.2"}}
  assert peer.zone_entry(zone, "a.x.example")["a"] == "2.2.2.2"
  assert peer.zone_entry(zone, "a.y.example")["a"] == "1.1.1.1"
  assert peer.zone_entry(zone, "example") is None

def test_a_request_head_is_parsed():
  m, t, h = peer.parse_head(b"POST /result HTTP/1.1\r\nHost: ctl\r\n"
                            b"Content-Length: 2")
  assert (m, t, h) == ("POST", "/result", {"host": "ctl",
                                           "content-length": "2"})

def test_answers_carry_alt_svc_cors_and_the_connection():
  info = {"proto": "h3", "sni": "a.good.example", "conn": 3,
          "peer": "1.2.3.4:5", "body": b""}
  status, hdrs, body, result = peer.respond("GET", "/x?y", info, lb.ALT_SVC)
  hd = dict(hdrs)
  assert status == 200 and result is None
  assert hd["alt-svc"] == lb.ALT_SVC
  assert hd["access-control-allow-origin"] == "*"
  assert hd["timing-allow-origin"] == "*"
  assert body == b"proto=h3 sni=a.good.example conn=3 peer=1.2.3.4:5\n"
  # The control port's answers carry no Alt-Svc.
  _, hdrs, _, _ = peer.respond("GET", "/", info, None)
  assert "alt-svc" not in dict(hdrs)
  status, _, body, _ = peer.respond("GET", "/drive.html?plan=x", info, None)
  assert status == 200 and b"/result" in body
  status, _, _, result = peer.respond(
      "POST", "/result", dict(info, body=b'{"run": "r"}'), None)
  assert status == 204 and result == b'{"run": "r"}'
  assert peer.closes("/close?3") and not peer.closes("/closed")

def test_a_tls_record_length_waits_for_its_header():
  assert peer.tls_record_length(b"\x16\x03") is None
  assert peer.tls_record_length(b"\x16\x03\x01\x02\x00") == 517
  try:
    peer.tls_record_length(b"GET / HTTP/1.1")
    raise AssertionError("not TLS")
  except ValueError:
    pass

def test_the_plan_round_trips_and_names_the_control_port():
  steps = [lb.step("a", "https://h3.good.example/a", wait_ms=5)]
  url = lb.driver_url("run-1", steps)
  assert url.startswith("https://ctl.good.example:8443/drive.html?plan=")
  plan = lb.decode_plan(url.split("plan=")[1])
  assert plan == {"run": "run-1", "steps": [
      {"label": "a", "url": "https://h3.good.example/a",
       "timeout_ms": 15000, "wait_ms": 5}]}
  assert "=" not in url.split("plan=")[1]

def test_the_driver_page_reads_the_plan_as_the_harness_writes_it():
  # The page decodes URL-safe base64 with atob after mapping - and _.
  text = lb.encode_plan("r", [lb.step("x", "https://a/?" + "~" * 50)])
  std = text.replace("-", "+").replace("_", "/")
  raw = base64.b64decode(std + "=" * (-len(std) % 4))
  assert json.loads(raw)["run"] == "r"
  assert "p.steps" in peer.DRIVER_HTML and "run: p.run" in peer.DRIVER_HTML

def test_chromium_is_told_to_use_quic_only_for_the_origins_given():
  argv = lb.chromium_argv("/out/r", "https://x/", ("a:443", "b:443"))
  assert argv[0] == "chromium" and argv[-1] == "https://x/"
  assert "--origin-to-force-quic-on=a:443,b:443" in argv
  assert "--log-net-log=/out/r/netlog.json" in argv
  assert "--user-data-dir=/out/r/profile" in argv
  assert not any(a.startswith("--origin-to-force-quic-on")
                 for a in lb.chromium_argv("/out/r", "https://x/"))
  # The names it must find out for itself are not forced.
  assert not any(h.startswith(("alt.", "www.bad.", "blocked.",
                               "hidden.", "public."))
                 for h in lb.FORCE_QUIC)

def test_firefox_keeps_http3_with_the_tests_root_and_asks_for_https_records():
  js = lb.firefox_user_js()
  assert ('user_pref("network.http.http3.disable_when_third_party_roots_'
          'found", false);') in js
  assert 'user_pref("network.dns.native_https_query", true);' in js
  assert 'user_pref("network.trr.mode", 5);' in js
  assert lb.firefox_argv("/out/r", "https://x/") == [
      "firefox-esr", "--headless", "--no-remote", "--profile",
      "/out/r/profile", "https://x/"]

def test_the_policies_hold_by_name_and_the_control_does_not():
  assert "tls.sni" in lb.POLICY and "@WORK@" in lb.POLICY
  assert "tls." not in lb.NOL7_POLICY and "table " not in lb.NOL7_POLICY
  assert "masquerade" in lb.NOL7_POLICY
  # No rule by name names the driver page's port.
  assert str(lb.CTL_PORT) not in lb.POLICY

def test_the_sites_have_one_certificate_each_and_the_dns_server():
  cfg = lb.site_config("/w", "/w/log", b"x")
  assert [s["addr"] for s in cfg["sites"]] == list(lb.SITES)
  assert cfg["sites"][0]["cert"] == f"/w/{lb.SERVER}.pem"
  assert cfg["dns"]["addr"] == lb.SERVER and cfg["ctl_port"] == 8443
  assert lb.SITES[lb.ALT] == ["alt.good.example"]

def _result():
  return {"run": "r", "steps": [
      {"label": "a", "proto": "h3",
       "body": "proto=h3 sni=a.good.example conn=4 peer=x\n"},
      {"label": "b", "proto": "h3", "body": "proto=http/1.1 conn=5"},
      {"label": "c", "error": "TypeError"}]}

def test_a_step_is_http3_only_by_both_ends_word():
  s = lb.by_label(_result())
  assert lb.is_h3(s["a"]) and not lb.is_h3(s["b"]) and not lb.is_h3(s["c"])
  assert lb.conn_of(s["a"]) == 4 and lb.conn_of(s["c"]) is None
  assert not lb.is_h3(None)

def test_the_log_is_read_for_results_hellos_and_requests(tmp_path):
  log = tmp_path / "log"
  lines = [{"ev": "hello", "proto": "quic", "sni": "a"},
           {"ev": "hello", "proto": "tcp", "sni": "a"},
           {"ev": "request", "authority": "a:443", "path": "/1"},
           {"ev": "result", "body": {"run": "other"}},
           {"ev": "result", "body": _result()}]
  log.write_text("".join(json.dumps(x) + "\n" for x in lines))
  recs = lb.records(str(log))
  assert len(lb.records(str(log), "hello")) == 2
  assert lb.result_of(recs, "r")["steps"][0]["label"] == "a"
  assert lb.result_of(recs, "nope") is None
  assert len(lb.hellos_for(recs, "a")) == 2
  assert len(lb.hellos_for(recs, "a", "quic")) == 1
  assert lb.requests_for(recs, "a")[0]["path"] == "/1"
  assert lb.records(str(tmp_path / "missing")) == []

def test_percentile_is_nearest_rank():
  assert lb.percentile([], 0.5) is None
  assert lb.percentile([3, 1, 2], 0.5) == 2
  assert lb.percentile([1, 2, 3, 4, 100], 0.9) == 100

class _Run:
  """A stand-in for subprocess.run that answers docker's questions."""

  def __init__(self, has_image):
    self.has_image = has_image
    self.calls = []

  def __call__(self, argv, **_):
    self.calls.append(argv)
    ok = self.has_image or argv[:3] != ["docker", "image", "inspect"]
    return argparse.Namespace(returncode=0 if ok else 1, stdout="",
                              stderr="")

def test_without_the_image_or_a_root_it_skips_and_downloads_nothing(
    tmp_path, monkeypatch):
  monkeypatch.setattr(lb.shutil, "which", lambda _: "/usr/bin/docker")
  args = argparse.Namespace(rootfs=None, image=lb.IMAGE, tmp=str(tmp_path))
  run = _Run(has_image=False)
  root, why = lb.find_rootfs(args, run)
  assert root is None and lb.IMAGE in why
  assert all(c[:2] != ["docker", "pull"] and c[:2] != ["docker", "build"]
             for c in run.calls)
  monkeypatch.setattr(lb.shutil, "which", lambda _: None)
  root, why = lb.find_rootfs(args, run)
  assert root is None and "docker" in why

def test_a_root_given_is_used_as_it_is(tmp_path):
  (tmp_path / "usr" / "bin").mkdir(parents=True)
  (tmp_path / "usr" / "bin" / "chromium").write_text("")
  args = argparse.Namespace(rootfs=str(tmp_path), image=lb.IMAGE, tmp="/x")
  run = _Run(has_image=True)
  assert lb.find_rootfs(args, run) == (str(tmp_path), False)
  assert run.calls == []

def test_shell_quote_survives_quotes():
  assert lb.shell_quote("a'b") == "'a'\\''b'"

def test_help_names_every_scenario(capsys):
  try:
    lb.parse_args(["--help"])
  except SystemExit as e:
    assert e.code == 0
  out = capsys.readouterr().out
  for name in lb.SCENARIOS:
    assert name in out
