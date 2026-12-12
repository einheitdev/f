#!/usr/bin/env python3
"""Captures real clients' opening bytes for f-l7's seed corpus.

Run inside a network namespace of its own, never on the host's:

  unshare -rn python3 tests/fuzz/capture_hellos.py --out <dir>

It brings up loopback in that namespace, listens on 127.0.0.1 and ::1
(8443 for TLS, 8080 for HTTP), runs every client it finds installed
against a name that resolves there, and writes the first flight each
connection sends (a whole ClientHello, over as many records as it
takes, or a whole request head) to `<dir>/tls/<client>-<n>.bin` and
`<dir>/http/<client>-<n>.bin`. Nothing answers: each client fails its
handshake, which is all a capture needs. No external network is used,
and nothing outside the namespace is touched.
"""

import argparse
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

TLS_PORT = 8443
HTTP_PORT = 8080
RECORD_MAX = 16384
READ_TIMEOUT = 5.0
CLIENT_TIMEOUT = 25

def hello_length(data):
  """Bytes of `data` that hold a whole ClientHello, or None if more are
  needed, or 0 if it is not TLS."""
  if not data:
    return None
  if data[0] != 22:
    return 0
  off = 0
  msg = b""
  while True:
    if len(data) < off + 5:
      return None
    n = int.from_bytes(data[off + 3:off + 5], "big")
    if data[off] != 22 or n == 0 or n > RECORD_MAX:
      return len(data)
    if len(data) < off + 5 + n:
      return None
    msg += data[off + 5:off + 5 + n]
    off += 5 + n
    if len(msg) >= 4 and len(msg) >= 4 + int.from_bytes(msg[1:4], "big"):
      return off

def head_length(data):
  """Bytes of `data` that hold a whole request head, or None."""
  end = data.find(b"\r\n\r\n")
  return None if end < 0 else end + 4

class Capture:
  """Listens on both families and both ports; saves each first flight
  under the label of the client running."""

  def __init__(self, out):
    self.out = pathlib.Path(out)
    self.label = "unknown"
    self.counts = {}
    self.lock = threading.Lock()
    self.sockets = []
    for family, addr in ((socket.AF_INET, "127.0.0.1"),
                         (socket.AF_INET6, "::1")):
      for port, kind in ((TLS_PORT, "tls"), (HTTP_PORT, "http")):
        s = socket.socket(family, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((addr, port))
        s.listen(64)
        self.sockets.append((s, kind))

  def start(self):
    """Accepts in the background."""
    for s, kind in self.sockets:
      threading.Thread(target=self._accept, args=(s, kind),
                       daemon=True).start()

  def _accept(self, s, kind):
    while True:
      conn, _ = s.accept()
      threading.Thread(target=self._read, args=(conn, kind),
                       daemon=True).start()

  def _read(self, conn, kind):
    conn.settimeout(READ_TIMEOUT)
    data = b""
    measure = hello_length if kind == "tls" else head_length
    try:
      while True:
        n = measure(data)
        if n is not None:
          break
        chunk = conn.recv(65536)
        if not chunk:
          break
        data += chunk
    except OSError:
      pass
    finally:
      conn.close()
    n = measure(data)
    if not data:
      return
    self.save(kind, data[:n] if n else data)

  def save(self, kind, data):
    """Writes one first flight under the current label."""
    with self.lock:
      key = (kind, self.label)
      self.counts[key] = self.counts.get(key, 0) + 1
      d = self.out / kind
      d.mkdir(parents=True, exist_ok=True)
      path = d / f"{self.label}-{self.counts[key]}.bin"
      path.write_bytes(data)

def loopback_up():
  """Loopback is down in a new namespace."""
  subprocess.run(["ip", "link", "set", "lo", "up"], check=True)

GO_CLIENT = r"""
package main

import (
  "crypto/ecdh"
  "crypto/rand"
  "crypto/tls"
  "encoding/binary"
  "net"
  "os"
  "time"
)

func u16(b []byte, v int) []byte {
  return binary.BigEndian.AppendUint16(b, uint16(v))
}

// An ECHConfigList (RFC 9849 section 4) with a fresh X25519 key, so
// the client sends a real ECH ClientHello with an outer public name.
func echConfig(public string) []byte {
  key, _ := ecdh.X25519().GenerateKey(rand.Reader)
  pub := key.PublicKey().Bytes()
  var c []byte
  c = append(c, 7)
  c = u16(c, 0x0020)
  c = u16(c, len(pub))
  c = append(c, pub...)
  c = u16(c, 4)
  c = u16(c, 0x0001)
  c = u16(c, 0x0001)
  c = append(c, 64)
  c = append(c, byte(len(public)))
  c = append(c, public...)
  c = u16(c, 0)
  var cfg []byte
  cfg = u16(cfg, 0xfe0d)
  cfg = u16(cfg, len(c))
  cfg = append(cfg, c...)
  var list []byte
  list = u16(list, len(cfg))
  return append(list, cfg...)
}

func main() {
  cfg := &tls.Config{ServerName: os.Args[2], InsecureSkipVerify: true,
    NextProtos: []string{"h2", "http/1.1"}}
  if len(os.Args) > 3 && os.Args[3] == "ech" {
    cfg.MinVersion = tls.VersionTLS13
    cfg.EncryptedClientHelloConfigList = echConfig("public.example.test")
  }
  if len(os.Args) > 3 && os.Args[3] == "classic" {
    cfg.CurvePreferences = []tls.CurveID{tls.X25519}
  }
  dialer := &net.Dialer{Timeout: 3 * time.Second}
  conn, err := tls.DialWithDialer(dialer, "tcp", os.Args[1], cfg)
  if err == nil {
    conn.Close()
  }
}
"""

JAVA_CLIENT = r"""
import javax.net.ssl.*;
import java.security.cert.X509Certificate;
import java.util.List;

public class Hello {
  public static void main(String[] args) throws Exception {
    TrustManager[] all = { new X509TrustManager() {
      public X509Certificate[] getAcceptedIssuers() { return null; }
      public void checkClientTrusted(X509Certificate[] c, String a) {}
      public void checkServerTrusted(X509Certificate[] c, String a) {}
    } };
    SSLContext ctx = SSLContext.getInstance("TLS");
    ctx.init(null, all, null);
    SSLSocket s = (SSLSocket) ctx.getSocketFactory().createSocket(
        args[0], Integer.parseInt(args[1]));
    SSLParameters p = s.getSSLParameters();
    p.setServerNames(List.of(new SNIHostName(args[2])));
    p.setApplicationProtocols(new String[] {"h2", "http/1.1"});
    s.setSSLParameters(p);
    s.setSoTimeout(3000);
    try { s.startHandshake(); } catch (Exception e) { }
    s.close();
  }
}
"""

NODE_CLIENT = """
const tls = require('tls');
const s = tls.connect({host: process.argv[1], port: %d,
  servername: process.argv[2], rejectUnauthorized: false,
  ALPNProtocols: ['h2', 'http/1.1']});
s.on('error', () => {});
setTimeout(() => process.exit(0), 3000);
""" % TLS_PORT

NODE_HTTP = """
const http = require('http');
const r = http.get({host: '127.0.0.1', port: %d, path: '/node',
  headers: {Host: 'node.example.test'}}, () => {});
r.on('error', () => {});
setTimeout(() => process.exit(0), 3000);
""" % HTTP_PORT

PYTHON_TLS = """
import socket, ssl, sys
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(['h2', 'http/1.1'])
try:
  with socket.create_connection((sys.argv[1], %d), timeout=3) as s:
    with ctx.wrap_socket(s, server_hostname=sys.argv[2]):
      pass
except OSError:
  pass
""" % TLS_PORT

PYTHON_HTTP = """
import urllib.request
try:
  urllib.request.urlopen('http://127.0.0.1:%d/py', timeout=3)
except Exception:
  pass
""" % HTTP_PORT

# libcurl built against GnuTLS, through ctypes: Debian ships the
# library but no curl binary for it.
CURL_GNUTLS = """
import ctypes, sys
lib = ctypes.CDLL('libcurl-gnutls.so.4')
lib.curl_easy_init.restype = ctypes.c_void_p
lib.curl_easy_setopt.argtypes = [ctypes.c_void_p, ctypes.c_int,
                                 ctypes.c_void_p]
lib.curl_slist_append.restype = ctypes.c_void_p
lib.curl_slist_append.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
h = lib.curl_easy_init()
URL, RESOLVE, VERIFYPEER, VERIFYHOST, TIMEOUT = 10002, 10203, 64, 81, 13
lib.curl_easy_setopt(h, URL, ctypes.c_char_p(sys.argv[1].encode()))
rs = lib.curl_slist_append(None, sys.argv[2].encode())
lib.curl_easy_setopt(h, RESOLVE, rs)
lib.curl_easy_setopt(h, VERIFYPEER, 0)
lib.curl_easy_setopt(h, VERIFYHOST, 0)
lib.curl_easy_setopt(h, TIMEOUT, 3)
lib.curl_easy_perform.argtypes = [ctypes.c_void_p]
lib.curl_easy_perform(h)
"""

def clients(work, rustls=None):
  """(label, argv, stdin) for every client this machine has, and a
  rustls client binary if one is given (it is built with cargo, which
  this script does not run)."""
  def url(name, port=TLS_PORT, scheme="https"):
    return f"{scheme}://{name}:{port}/"

  def resolve(name, port=TLS_PORT, addr="127.0.0.1"):
    return ["--resolve", f"{name}:{port}:{addr}"]

  out = []
  if shutil.which("curl"):
    base = ["curl", "-sk", "--max-time", "3"]
    n = "curl.example.test"
    out += [
      ("curl-openssl", base + resolve(n) + [url(n)], None),
      ("curl-openssl-x25519", base + ["--curves", "X25519"] + resolve(n)
       + [url(n)], None),
      ("curl-openssl-tls12", base + ["--tlsv1.2", "--tls-max", "1.2"]
       + resolve(n) + [url(n)], None),
      ("curl-openssl-http11", base + ["--http1.1"] + resolve(n)
       + [url(n)], None),
      ("curl-openssl-v6", base + ["--resolve", f"{n}:{TLS_PORT}:[::1]",
                                  url(n)], None),
      ("curl-http", base + resolve(n, HTTP_PORT)
       + [url(n, HTTP_PORT, "http")], None),
    ]
  if os.path.exists("/usr/lib/x86_64-linux-gnu/libcurl-gnutls.so.4"):
    n = "curl-gnutls.example.test"
    out.append(("curl-gnutls", [sys.executable, "-c", CURL_GNUTLS, url(n),
                                f"{n}:{TLS_PORT}:127.0.0.1"], None))
  if shutil.which("openssl"):
    sc = ["openssl", "s_client", "-connect", f"127.0.0.1:{TLS_PORT}",
          "-servername", "openssl.example.test", "-alpn", "h2,http/1.1"]
    out += [
      ("openssl", sc, b""),
      ("openssl-pq", sc + ["-groups", "X25519MLKEM768"], b""),
      ("openssl-tls12", sc + ["-tls1_2"], b""),
      ("openssl-nosni", ["openssl", "s_client", "-connect",
                         f"127.0.0.1:{TLS_PORT}", "-noservername"], b""),
    ]
  if shutil.which("gnutls-cli"):
    out.append(("gnutls-cli", ["gnutls-cli", "--insecure", "--sni-hostname",
                               "gnutls.example.test", "--alpn", "h2",
                               "-p", str(TLS_PORT), "127.0.0.1"], b""))
  if rustls:
    out.append(("rustls", [rustls, f"127.0.0.1:{TLS_PORT}",
                           "rustls.example.test"], None))
  out.append(("python-ssl", [sys.executable, "-c", PYTHON_TLS, "127.0.0.1",
                             "python.example.test"], None))
  out.append(("python-http", [sys.executable, "-c", PYTHON_HTTP], None))
  if shutil.which("go"):
    src = work / "hello.go"
    src.write_text(GO_CLIENT)
    exe = work / "gohello"
    env = dict(os.environ, GOCACHE=str(work / "gocache"), GOFLAGS="",
               GO111MODULE="off", GOPATH=str(work / "gopath"))
    built = subprocess.run(["go", "build", "-o", str(exe), str(src)],
                           env=env, capture_output=True, check=False)
    if built.returncode == 0:
      addr = f"127.0.0.1:{TLS_PORT}"
      # Built outside a module, the binary takes an old release's
      # defaults; a module of 1.24 sends a post-quantum share.
      go = ["env", "GODEBUG=tlsmlkem=1", str(exe), addr]
      out += [
        ("go", go + ["go.example.test"], None),
        ("go-classic", go + ["go.example.test", "classic"], None),
        ("go-ech", go + ["secret.example.test", "ech"], None),
      ]
    else:
      print("go client: " + built.stderr.decode(), file=sys.stderr)
  if shutil.which("java"):
    src = work / "Hello.java"
    src.write_text(JAVA_CLIENT)
    out.append(("java", ["java", str(src), "127.0.0.1", str(TLS_PORT),
                         "java.example.test"], None))
  if shutil.which("node"):
    out.append(("node", ["node", "-e", NODE_CLIENT, "127.0.0.1",
                         "node.example.test"], None))
    out.append(("node-http", ["node", "-e", NODE_HTTP], None))
  if shutil.which("wget"):
    out.append(("wget", ["wget", "-q", "-O", "/dev/null", "-T", "3", "-t",
                         "1", "--no-check-certificate",
                         f"https://localhost:{TLS_PORT}/"], None))
    out.append(("wget-http", ["wget", "-q", "-O", "/dev/null", "-T", "3",
                              "-t", "1", f"http://localhost:{HTTP_PORT}/"],
                None))
  if shutil.which("firefox"):
    prof = work / "firefox"
    prof.mkdir(exist_ok=True)
    (prof / "user.js").write_text(
      'user_pref("network.dns.localDomains", "firefox.example.test");\n'
      'user_pref("browser.shell.checkDefaultBrowser", false);\n'
      'user_pref("network.dns.disablePrefetch", true);\n')
    out.append(("firefox", ["firefox", "--headless", "--no-remote",
                            "--profile", str(prof), "--screenshot",
                            str(work / "fx.png"),
                            url("firefox.example.test")], None))
  for exe, label in (("chromium", "chromium"), ("google-chrome", "chrome")):
    if not shutil.which(exe):
      continue
    data = work / f"{label}-profile"
    common = [exe, "--headless=new", "--no-sandbox", "--disable-gpu",
              "--no-first-run", f"--user-data-dir={data}",
              "--host-resolver-rules=MAP *.example.test 127.0.0.1",
              "--timeout=4000", "--dump-dom"]
    out.append((label, common + [url(f"{label}.example.test")], None))
    out.append((f"{label}-http",
                common + [url(f"{label}.example.test", HTTP_PORT, "http")],
                None))
  return out

def main():
  """Runs every client once, then prints what was captured."""
  parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  parser.add_argument("--out", required=True)
  parser.add_argument("--only", default="", help="comma-separated labels")
  parser.add_argument("--rustls", help="a rustls client: <bin> <addr> <sni>")
  args = parser.parse_args()
  loopback_up()
  cap = Capture(args.out)
  cap.start()
  only = {s for s in args.only.split(",") if s}
  with tempfile.TemporaryDirectory() as tmp:
    work = pathlib.Path(tmp)
    env = dict(os.environ, HOME=str(work), MOZ_HEADLESS="1")
    for label, argv, stdin in clients(work, args.rustls):
      if only and label not in only:
        continue
      cap.label = label
      try:
        subprocess.run(argv, input=stdin, env=env, timeout=CLIENT_TIMEOUT,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=False)
      except subprocess.TimeoutExpired:
        pass
      except OSError as e:
        print(f"{label}: {e}", file=sys.stderr)
      # Late connections (a browser's retries) are this client's too.
      time.sleep(1.0)
  print(json.dumps({f"{k}/{l}": n for (k, l), n in sorted(
    cap.counts.items())}, indent=1))

if __name__ == "__main__":
  main()
