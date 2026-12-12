"""The Layer 7 reference parser and the builders that feed it.

`fwl/fwl/l7_parse.py` is what f-l7's C++ parser is differentially tested
against, so each length a ClientHello or a request head carries is tried
one short, exact and one over, every prefix of a real hello is
incomplete, and random damage never makes it raise.
`fwl/fwl/l7_hello.py` builds the bytes, and every combination of its
arguments parses back to what it built.
"""
from __future__ import annotations

import itertools
import random

import pytest

from fwl import l7_hello, l7_parse
from fwl.l7_parse import STATUS_INCOMPLETE, STATUS_INVALID, STATUS_OK

_STATUSES = (STATUS_OK, STATUS_INCOMPLETE, STATUS_INVALID)

def _u16(n: int) -> bytes:
  return n.to_bytes(2, "big")

def _vec8(b: bytes) -> bytes:
  return bytes([len(b)]) + b

def _vec16(b: bytes) -> bytes:
  return _u16(len(b)) + b

def _ext(ext_type: int, body: bytes) -> bytes:
  return _u16(ext_type) + _vec16(body)

def _body(sid: bytes = _vec8(bytes(32)),
          suites: bytes = _vec16(b"\x13\x01\x13\x02"),
          comp: bytes = _vec8(b"\x00"),
          exts: bytes | None = b"") -> bytes:
  """A ClientHello body from its encoded fields; exts None for no block."""
  head = b"\x03\x03" + bytes(range(32)) + sid + suites + comp
  return head if exts is None else head + _vec16(exts)

def _msg(body: bytes) -> bytes:
  return b"\x01" + len(body).to_bytes(3, "big") + body

def _record(payload: bytes, version: int = 0x0301,
            ctype: int = 0x16) -> bytes:
  return bytes([ctype]) + _u16(version) + _vec16(payload)

def _wrap(body: bytes) -> bytes:
  return _record(_msg(body))

def _hello_with(*exts: bytes) -> bytes:
  return _wrap(_body(exts=b"".join(exts)))

def _status(data: bytes) -> tuple[str, str | None]:
  r = l7_parse.parse_client_hello(data)
  return r.status, r.reason

def _ok_tls(data: bytes) -> l7_parse.TlsFacts:
  r = l7_parse.parse_client_hello(data)
  assert (r.status, r.reason) == (STATUS_OK, None), r
  return r.tls

_SNI = _ext(0, _vec16(b"\x00" + _vec16(b"example.com")))

# (name, record bytes, expected (status, reason)).
_TLS_CASES = [
  ("minimal_no_extensions", _wrap(_body(exts=None)), (STATUS_OK, None)),
  ("empty_extensions_block", _wrap(_body()), (STATUS_OK, None)),
  ("server_name", _hello_with(_SNI), (STATUS_OK, None)),
  # Records.
  ("not_handshake_record", _record(_msg(_body()), ctype=0x17),
   (STATUS_INVALID, "not_handshake")),
  ("change_cipher_spec_first", _record(b"\x01", ctype=0x14),
   (STATUS_INVALID, "not_handshake")),
  ("record_version_ssl3", _record(_msg(_body()), version=0x0300),
   (STATUS_OK, None)),
  ("record_version_tls13", _record(_msg(_body()), version=0x0304),
   (STATUS_OK, None)),
  ("record_version_0305", _record(_msg(_body()), version=0x0305),
   (STATUS_INVALID, "bad_record_version")),
  ("record_version_0201", _record(_msg(_body()), version=0x0201),
   (STATUS_INVALID, "bad_record_version")),
  ("record_16385", b"\x16\x03\x01\x40\x01",
   (STATUS_INVALID, "record_too_long")),
  ("record_16384_header_only", b"\x16\x03\x01\x40\x00",
   (STATUS_INCOMPLETE, "short")),
  ("empty_record", b"\x16\x03\x01\x00\x00",
   (STATUS_INVALID, "empty_record")),
  ("server_hello", _record(b"\x02" + _msg(_body())[1:]),
   (STATUS_INVALID, "not_client_hello")),
  ("application_data_between",
   _record(_msg(_body())[:10]) + _record(b"x", ctype=0x17),
   (STATUS_INVALID, "not_handshake")),
  # The handshake header's length.
  ("handshake_16385", _record(b"\x01\x00\x40\x01"),
   (STATUS_INVALID, "handshake_too_long")),
  ("handshake_16384", _record(b"\x01\x00\x40\x00"),
   (STATUS_INCOMPLETE, "short")),
  ("handshake_one_over_record",
   _record(b"\x01" + (len(_body()) + 1).to_bytes(3, "big") + _body()),
   (STATUS_INCOMPLETE, "short")),
  ("handshake_one_short",
   _record(b"\x01" + (len(_body()) - 1).to_bytes(3, "big") + _body()),
   (STATUS_INVALID, "bad_extensions_length")),
  ("hello_body_truncated_in_random", _record(_msg(b"\x03\x03" + bytes(31))),
   (STATUS_INVALID, "bad_length")),
  ("hello_body_empty", _record(_msg(b"")), (STATUS_INVALID, "bad_length")),
  # Session id.
  ("session_id_0", _wrap(_body(sid=b"\x00")), (STATUS_OK, None)),
  ("session_id_31", _wrap(_body(sid=_vec8(bytes(31)))), (STATUS_OK, None)),
  ("session_id_32", _wrap(_body(sid=_vec8(bytes(32)))), (STATUS_OK, None)),
  ("session_id_33", _wrap(_body(sid=_vec8(bytes(33)))),
   (STATUS_INVALID, "bad_session_id")),
  ("session_id_overruns", _wrap(b"\x03\x03" + bytes(32) + b"\x20" + bytes(5)),
   (STATUS_INVALID, "bad_session_id")),
  # Cipher suites.
  ("cipher_suites_2", _wrap(_body(suites=_vec16(b"\x13\x01"))),
   (STATUS_OK, None)),
  ("cipher_suites_0", _wrap(_body(suites=b"\x00\x00")),
   (STATUS_INVALID, "bad_cipher_suites")),
  ("cipher_suites_odd", _wrap(_body(suites=_vec16(b"\x13\x01\x13"))),
   (STATUS_INVALID, "bad_cipher_suites")),
  ("cipher_suites_overrun",
   _wrap(b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x08\x13\x01"),
   (STATUS_INVALID, "bad_cipher_suites")),
  # Compression methods.
  ("compression_1", _wrap(_body(comp=b"\x01\x00")), (STATUS_OK, None)),
  ("compression_2", _wrap(_body(comp=b"\x02\x01\x00")), (STATUS_OK, None)),
  ("compression_0", _wrap(_body(comp=b"\x00")),
   (STATUS_INVALID, "bad_compression")),
  ("compression_overrun", _wrap(_body(comp=b"\x05\x00", exts=None)),
   (STATUS_INVALID, "bad_compression")),
  # The extensions block.
  ("extensions_one_over", _wrap(_body(exts=None) + _u16(len(_SNI) + 1)
                                + _SNI),
   (STATUS_INVALID, "bad_extensions_length")),
  ("extensions_one_short", _wrap(_body(exts=None) + _u16(len(_SNI) - 1)
                                 + _SNI),
   (STATUS_INVALID, "bad_extensions_length")),
  ("extensions_one_byte", _wrap(_body(exts=None) + b"\x00"),
   (STATUS_INVALID, "bad_extensions_length")),
  ("extension_overruns_block", _hello_with(b"\x00\x2b\x00\x05\x02\x03\x04"),
   (STATUS_INVALID, "bad_extension")),
  ("extension_header_truncated", _hello_with(b"\x00\x2b\x00"),
   (STATUS_INVALID, "bad_extension")),
  ("duplicate_extension", _hello_with(_SNI, _SNI),
   (STATUS_INVALID, "duplicate_extension")),
  ("duplicate_unknown_extension",
   _hello_with(_ext(0x1234, b""), _ext(0x1234, b"")),
   (STATUS_INVALID, "duplicate_extension")),
  ("unknown_extension", _hello_with(_ext(0x1234, b"abc")),
   (STATUS_OK, None)),
  # server_name.
  ("server_name_empty", _hello_with(_ext(0, b"")),
   (STATUS_INVALID, "bad_server_name")),
  ("server_name_empty_list", _hello_with(_ext(0, b"\x00\x00")),
   (STATUS_INVALID, "bad_server_name")),
  ("server_name_list_one_short",
   _hello_with(_ext(0, b"\x00\x05\x00\x00\x03abc")),
   (STATUS_INVALID, "bad_server_name")),
  ("server_name_list_one_over",
   _hello_with(_ext(0, b"\x00\x07\x00\x00\x03abc")),
   (STATUS_INVALID, "bad_server_name")),
  ("server_name_entry_one_over",
   _hello_with(_ext(0, b"\x00\x06\x00\x00\x04abc")),
   (STATUS_INVALID, "bad_server_name")),
  ("server_name_entry_one_short",
   _hello_with(_ext(0, b"\x00\x06\x00\x00\x02abc")),
   (STATUS_INVALID, "bad_server_name")),
  ("server_name_entry_exact",
   _hello_with(_ext(0, b"\x00\x06\x00\x00\x03abc")), (STATUS_OK, None)),
  ("server_name_empty_name", _hello_with(_ext(0, b"\x00\x03\x00\x00\x00")),
   (STATUS_INVALID, "bad_server_name")),
  # ALPN.
  ("alpn_exact", _hello_with(_ext(16, b"\x00\x03\x02h2")), (STATUS_OK, None)),
  ("alpn_empty", _hello_with(_ext(16, b"")), (STATUS_INVALID, "bad_alpn")),
  ("alpn_empty_list", _hello_with(_ext(16, b"\x00\x00")),
   (STATUS_INVALID, "bad_alpn")),
  ("alpn_list_one_short", _hello_with(_ext(16, b"\x00\x02\x02h2")),
   (STATUS_INVALID, "bad_alpn")),
  ("alpn_list_one_over", _hello_with(_ext(16, b"\x00\x04\x02h2")),
   (STATUS_INVALID, "bad_alpn")),
  ("alpn_entry_one_over", _hello_with(_ext(16, b"\x00\x03\x03h2")),
   (STATUS_INVALID, "bad_alpn")),
  ("alpn_entry_one_short", _hello_with(_ext(16, b"\x00\x03\x01h2")),
   (STATUS_INVALID, "bad_alpn")),
  ("alpn_empty_protocol", _hello_with(_ext(16, b"\x00\x01\x00")),
   (STATUS_INVALID, "bad_alpn")),
  # supported_versions.
  ("versions_exact", _hello_with(_ext(43, b"\x02\x03\x04")),
   (STATUS_OK, None)),
  ("versions_empty", _hello_with(_ext(43, b"")),
   (STATUS_INVALID, "bad_supported_versions")),
  ("versions_zero", _hello_with(_ext(43, b"\x00")),
   (STATUS_INVALID, "bad_supported_versions")),
  ("versions_odd", _hello_with(_ext(43, b"\x03\x03\x04\x03")),
   (STATUS_INVALID, "bad_supported_versions")),
  ("versions_one_short", _hello_with(_ext(43, b"\x01\x03\x04")),
   (STATUS_INVALID, "bad_supported_versions")),
  ("versions_one_over", _hello_with(_ext(43, b"\x03\x03\x04")),
   (STATUS_INVALID, "bad_supported_versions")),
  # ECH: presence only, whatever the body.
  ("ech_empty", _hello_with(_ext(0xFE0D, b"")), (STATUS_OK, None)),
]

@pytest.mark.parametrize("name,data,expected", _TLS_CASES,
                         ids=[c[0] for c in _TLS_CASES])
def test_tls_case(name, data, expected):
  assert _status(data) == expected

def test_extension_facts():
  tls = _ok_tls(_hello_with(
    _SNI, _ext(16, b"\x00\x0c\x02h2\x08http/1.1"),
    _ext(43, b"\x04\x03\x04\x03\x03"), _ext(0xFE0D, b"\x00")))
  assert tls == l7_parse.TlsFacts(
    sni="example.com", sni_raw=b"example.com", alpn=("h2", "http/1.1"),
    ech=True, versions=(0x0304, 0x0303), legacy_version=0x0303)

def test_no_extensions_means_no_facts():
  tls = _ok_tls(_wrap(_body(exts=None)))
  assert (tls.sni, tls.sni_raw, tls.alpn, tls.ech, tls.versions) == (
    None, None, (), False, ())

def test_first_host_name_entry_wins():
  entries = (b"\x01" + _vec16(b"other") + b"\x00" + _vec16(b"first.example")
             + b"\x00" + _vec16(b"second.example"))
  tls = _ok_tls(_hello_with(_ext(0, _vec16(entries))))
  assert tls.sni == "first.example"

def test_server_name_without_host_name():
  tls = _ok_tls(_hello_with(_ext(0, _vec16(b"\x01" + _vec16(b"x")))))
  assert (tls.sni, tls.sni_raw) == (None, None)

def test_alpn_keeps_the_first_32():
  protos = b"".join(_vec8(f"p{i}".encode()) for i in range(40))
  tls = _ok_tls(_hello_with(_ext(16, _vec16(protos))))
  assert tls.alpn == tuple(f"p{i}" for i in range(32))

def test_record_of_16384_exactly():
  base = len(_msg(_body(exts=_ext(21, b""))))
  data = _wrap(_body(exts=_ext(21, bytes(16384 - base))))
  assert len(data) == 16389
  r = l7_parse.parse_client_hello(data)
  assert (r.status, r.consumed) == (STATUS_OK, 16389)

def test_hello_past_the_reassembly_buffer():
  msg = _msg(_body(exts=_ext(21, bytes(16300))))
  data = _record(msg[:8000]) + _record(msg[8000:])
  assert len(data) > l7_parse.MAX_REASSEMBLY
  assert _status(data) == (STATUS_INVALID, "reassembly_too_long")

@pytest.mark.parametrize("cuts", [(1,), (2,), (3,), (4,), (100,), (2, 3),
                                  (1, 50), (40, 80)])
def test_hello_across_records(cuts):
  msg = _msg(_body(exts=_SNI))
  pieces = l7_hello.split(msg, cuts)
  data = b"".join(_record(p) for p in pieces)
  r = l7_parse.parse_client_hello(data)
  assert r.status == STATUS_OK
  assert r.tls.sni == "example.com"
  assert r.consumed == len(data)

def test_bytes_after_the_hello_are_ignored():
  data = l7_hello.client_hello()
  r = l7_parse.parse_client_hello(data + _record(b"\x14", ctype=0x14)
                                  + b"junk")
  assert (r.status, r.consumed) == (STATUS_OK, len(data))

def test_trailing_bytes_in_the_hello_record_are_ignored():
  data = _record(_msg(_body(exts=_SNI)) + b"\x0b\x00")
  r = l7_parse.parse_client_hello(data)
  assert (r.status, r.consumed) == (STATUS_OK, len(data))

@pytest.mark.parametrize("kwargs", [
  {}, {"records": 3}, {"pq": True, "records": 2}, {"grease": True},
  {"ech": True, "alpn": ("h2",)},
], ids=["plain", "three_records", "pq_two_records", "grease", "ech_alpn"])
def test_every_prefix_is_incomplete(kwargs):
  data = l7_hello.client_hello(**kwargs)
  for n in range(len(data)):
    r = l7_parse.parse_client_hello(data[:n])
    assert (r.status, r.reason) == (STATUS_INCOMPLETE, "short"), n
    assert r.need is not None and n < r.need <= len(data), n
    assert l7_parse.parse(data[:n]).status == STATUS_INCOMPLETE, n
  assert l7_parse.parse(data).status == STATUS_OK

def test_grease():
  tls = _ok_tls(l7_hello.client_hello(grease=True, alpn=("h2",)))
  assert tls.sni == "example.com"
  assert tls.versions == (0x2A2A, 0x0304, 0x0303)
  assert not tls.ech

def test_grease_ech():
  tls = _ok_tls(_hello_with(_ext(0x5A5A, b""), _ext(0xFE0D, bytes(40))))
  assert tls.ech

def test_post_quantum_needs_two_segments():
  data = l7_hello.client_hello(pq=True)
  # More than one Ethernet MSS.
  assert 1460 < len(data) < 2000
  assert _ok_tls(data).sni == "example.com"
  first, second = l7_hello.split(data, [1460])
  assert l7_parse.parse(first).status == STATUS_INCOMPLETE
  assert l7_parse.parse(first + second).status == STATUS_OK

_NAMES = [
  ("plain", b"example.com", "example.com"),
  ("uppercase", b"WWW.Example.COM", "www.example.com"),
  ("trailing_dot", b"example.com.", "example.com"),
  ("two_trailing_dots", b"example.com..", None),
  ("leading_dot", b".example.com", None),
  ("empty_label", b"a..b", None),
  ("only_dot", b".", None),
  ("underscore", b"_srv._tcp.example.com", "_srv._tcp.example.com"),
  ("hyphen", b"a-b.example", "a-b.example"),
  ("space", b"a b.example", None),
  ("slash", b"a/b.example", None),
  ("nul", b"a\x00.example", None),
  ("non_ascii", "bücher.de".encode(), None),
  ("label_63", b"a" * 63 + b".com", "a" * 63 + ".com"),
  ("label_64", b"a" * 64 + b".com", None),
  ("name_253", b".".join([b"a" * 63] * 3 + [b"a" * 61]), "253"),
  ("name_254", b".".join([b"a" * 63] * 3 + [b"a" * 62]), None),
  ("name_253_trailing_dot",
   b".".join([b"a" * 63] * 3 + [b"a" * 61]) + b".", "253"),
]

@pytest.mark.parametrize("name,raw,expected", _NAMES,
                         ids=[c[0] for c in _NAMES])
def test_normalise_name(name, raw, expected):
  if expected == "253":
    expected = raw.rstrip(b".").decode()
    assert len(expected) == 253
  assert l7_parse.normalise_name(raw) == expected

@pytest.mark.parametrize("raw,sni", [
  (b"Example.COM.", "example.com"),
  (b"bad_label!.example", None),
  (b"a" * 254, None),
  (b"192.0.2.1", None),
  (b"192.0.2.1.", None),
  (b"::1", None),
  (b"999.0.2.1", "999.0.2.1"),
])
def test_sni_normalisation(raw, sni):
  tls = _ok_tls(l7_hello.client_hello(sni_raw=raw))
  assert (tls.sni, tls.sni_raw) == (sni, raw)

# (name, head bytes, expected (status, reason, host, host_raw)).
_HTTP_CASES = [
  ("get_with_host", b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
   (STATUS_OK, None, "example.com", b"example.com")),
  ("host_with_port", b"GET / HTTP/1.1\r\nHost: Example.com:8080\r\n\r\n",
   (STATUS_OK, None, "example.com", b"Example.com:8080")),
  ("host_with_empty_port", b"GET / HTTP/1.1\r\nHost: example.com:\r\n\r\n",
   (STATUS_OK, None, "example.com", b"example.com:")),
  ("host_with_bad_port", b"GET / HTTP/1.1\r\nHost: example.com:x\r\n\r\n",
   (STATUS_OK, None, None, b"example.com:x")),
  ("host_trailing_dot", b"GET / HTTP/1.0\r\nHost: example.com.\r\n\r\n",
   (STATUS_OK, None, "example.com", b"example.com.")),
  ("host_ows", b"GET / HTTP/1.1\r\nHost:\t example.com \t\r\n\r\n",
   (STATUS_OK, None, "example.com", b"example.com")),
  ("host_empty", b"GET / HTTP/1.1\r\nHost:\r\n\r\n",
   (STATUS_OK, None, None, b"")),
  ("host_ipv4", b"GET / HTTP/1.1\r\nHost: 192.0.2.1:80\r\n\r\n",
   (STATUS_OK, None, None, b"192.0.2.1:80")),
  ("host_ipv6", b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n",
   (STATUS_OK, None, None, b"[2001:db8::1]:80")),
  ("no_host", b"GET / HTTP/1.0\r\nAccept: */*\r\n\r\n",
   (STATUS_OK, None, None, None)),
  ("two_hosts_first_wins",
   b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n",
   (STATUS_OK, None, "a.example", b"a.example")),
  ("header_name_case", b"GET / HTTP/1.1\r\nhOsT: example.com\r\n\r\n",
   (STATUS_OK, None, "example.com", b"example.com")),
  ("host_after_others",
   b"POST /x HTTP/1.1\r\nUser-Agent: t\r\nHost: example.com\r\n\r\nbody",
   (STATUS_OK, None, "example.com", b"example.com")),
  ("lf_only", b"GET / HTTP/1.1\nHost: example.com\n\n",
   (STATUS_OK, None, "example.com", b"example.com")),
  ("any_method_token", b"PROPFIND / HTTP/1.1\r\nHost: a.example\r\n\r\n",
   (STATUS_OK, None, "a.example", b"a.example")),
  ("incomplete_head", b"GET / HTTP/1.1\r\nHost: example.com\r\n",
   (STATUS_INCOMPLETE, "short", None, None)),
  ("incomplete_request_line", b"GET / HT",
   (STATUS_INCOMPLETE, "short", None, None)),
  ("lowercase_method", b"get / HTTP/1.1\r\n\r\n",
   (STATUS_INVALID, "bad_request_line", None, None)),
  ("method_21_letters", b"A" * 21 + b" / HTTP/1.1\r\n\r\n",
   (STATUS_INVALID, "bad_request_line", None, None)),
  ("method_20_letters", b"A" * 20 + b" / HTTP/1.1\r\n\r\n",
   (STATUS_OK, None, None, None)),
  ("double_space", b"GET  / HTTP/1.1\r\n\r\n",
   (STATUS_INVALID, "bad_request_line", None, None)),
  ("no_version", b"GET /\r\n\r\n",
   (STATUS_INVALID, "bad_request_line", None, None)),
  ("http2_version", b"GET / HTTP/2.0\r\n\r\n",
   (STATUS_INVALID, "bad_version", None, None)),
  ("http09", b"GET / HTTP/0.9\r\n\r\n",
   (STATUS_INVALID, "bad_version", None, None)),
  ("space_before_colon", b"GET / HTTP/1.1\r\nHost : evil\r\n\r\n",
   (STATUS_INVALID, "bad_header", None, None)),
  ("obs_fold", b"GET / HTTP/1.1\r\nX: a\r\n b\r\nHost: a.example\r\n\r\n",
   (STATUS_INVALID, "bad_header", None, None)),
  ("no_colon", b"GET / HTTP/1.1\r\nHost\r\n\r\n",
   (STATUS_INVALID, "bad_header", None, None)),
  ("bare_cr", b"GET / HTTP/1.1\r\nHost: a\rb\r\n\r\n",
   (STATUS_INVALID, "bad_header", None, None)),
  ("nul_in_value", b"GET / HTTP/1.1\r\nHost: a\x00b\r\n\r\n",
   (STATUS_INVALID, "bad_header", None, None)),
  ("garbage", b"\x00\x01\x02garbage\r\n\r\n",
   (STATUS_INVALID, "bad_request_line", None, None)),
  # An absolute-form target: the server routes by its authority (RFC 9112
  # § 3.2.2), so that is the host, and a Host naming another one makes
  # the head unreadable rather than judged by the name the server ignores.
  ("absolute_no_host", b"GET http://blocked.example/ HTTP/1.0\r\n\r\n",
   (STATUS_OK, None, "blocked.example", None)),
  ("absolute_same_host",
   b"GET http://A.Example:8080/x?y HTTP/1.1\r\nHost: a.example.\r\n\r\n",
   (STATUS_OK, None, "a.example", b"a.example.")),
  ("absolute_port_differs",
   b"GET https://a.example:443 HTTP/1.1\r\nHost: a.example:8443\r\n\r\n",
   (STATUS_OK, None, "a.example", b"a.example:8443")),
  ("absolute_mismatch",
   b"GET http://blocked.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
   (STATUS_INVALID, "host_mismatch", None, None)),
  ("absolute_mismatch_later_host",
   b"GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\n"
   b"Host: b.example\r\n\r\n",
   (STATUS_OK, None, "a.example", b"a.example")),
  ("absolute_userinfo",
   b"GET http://allowed.example@blocked.example/ HTTP/1.1\r\n\r\n",
   (STATUS_INVALID, "bad_target", None, None)),
  ("absolute_empty_authority",
   b"GET http:///x HTTP/1.1\r\nHost: a.example\r\n\r\n",
   (STATUS_INVALID, "host_mismatch", None, None)),
  ("absolute_empty_authority_no_host", b"GET http:///x HTTP/1.0\r\n\r\n",
   (STATUS_OK, None, None, None)),
  ("absolute_ipv6",
   b"GET http://[2001:db8::1]:80/ HTTP/1.1\r\nHost: [2001:DB8::1]\r\n\r\n",
   (STATUS_OK, None, None, b"[2001:DB8::1]")),
  ("absolute_ip_mismatch",
   b"GET http://192.0.2.1/ HTTP/1.1\r\nHost: 192.0.2.2\r\n\r\n",
   (STATUS_INVALID, "host_mismatch", None, None)),
  ("absolute_other_scheme", b"GET Web+X.1://a.example HTTP/1.1\r\n\r\n",
   (STATUS_OK, None, "a.example", None)),
  ("not_absolute_no_slashes",
   b"GET http:blocked.example HTTP/1.1\r\nHost: a.example\r\n\r\n",
   (STATUS_OK, None, "a.example", b"a.example")),
  ("not_absolute_digit_scheme",
   b"GET 1http://b.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n",
   (STATUS_OK, None, "a.example", b"a.example")),
  ("absolute_bad_version_first",
   b"GET http://u@b.example/ HTTP/2.0\r\n\r\n",
   (STATUS_INVALID, "bad_version", None, None)),
]

@pytest.mark.parametrize("name,data,expected", _HTTP_CASES,
                         ids=[c[0] for c in _HTTP_CASES])
def test_http_case(name, data, expected):
  r = l7_parse.parse_http_head(data)
  host = r.http.host if r.http else None
  host_raw = r.http.host_raw if r.http else None
  assert (r.status, r.reason, host, host_raw) == expected

def test_http_facts_and_consumed():
  head = b"POST /up?x=1 HTTP/1.0\r\nHost: a.example\r\n\r\n"
  r = l7_parse.parse_http_head(head + b"payload")
  assert r.http == l7_parse.HttpFacts(
    method="POST", target="/up?x=1", version="HTTP/1.0", host="a.example",
    host_raw=b"a.example")
  assert r.consumed == len(head)

def test_http_head_limit():
  def head(total):
    start = b"GET / HTTP/1.1\r\nX: "
    return start + b"a" * (total - len(start) - 4) + b"\r\n\r\n"
  assert l7_parse.parse_http_head(head(8192)).status == STATUS_OK
  over = l7_parse.parse_http_head(head(8193))
  assert (over.status, over.reason) == (STATUS_INVALID, "head_too_long")
  unended = b"GET / HTTP/1.1\r\nX: " + b"a" * 9000
  assert l7_parse.parse_http_head(unended[:8191]).status == STATUS_INCOMPLETE
  assert l7_parse.parse_http_head(unended).reason == "head_too_long"

def test_every_http_prefix_is_incomplete():
  data = l7_hello.http_request(headers=[("Accept", "*/*")])
  for n in range(len(data)):
    assert l7_parse.parse(data[:n]).status == STATUS_INCOMPLETE, n
  assert l7_parse.parse(data).http.host == "example.com"

@pytest.mark.parametrize("data,expected", [
  (b"", (STATUS_INCOMPLETE, "short")),
  (b"\x16", (STATUS_INCOMPLETE, "short")),
  (b"\x16\x02", (STATUS_INVALID, "bad_record_version")),
  (b"G", (STATUS_INCOMPLETE, "short")),
  (b"GE", (STATUS_INCOMPLETE, "short")),
  (b"GET", (STATUS_INCOMPLETE, "short")),
  (b"GET ", (STATUS_INCOMPLETE, "short")),
  (b"SSH-2.0-OpenSSH\r\n", (STATUS_INVALID, "not_tls_or_http")),
  (b" GET", (STATUS_INVALID, "not_tls_or_http")),
  (b"\x80\x2e\x01", (STATUS_INVALID, "not_tls_or_http")),
  (b"A" * 21, (STATUS_INVALID, "not_tls_or_http")),
  (b"GET / HTTP/1.1\r\n\r\n", (STATUS_OK, None)),
])
def test_parse_dispatch(data, expected):
  r = l7_parse.parse(data)
  assert (r.status, r.reason) == expected

def _mutate(rng: random.Random, data: bytes) -> bytes:
  b = bytearray(data)
  for _ in range(rng.randint(1, 4)):
    op = rng.randrange(4)
    if op == 0 and b:
      b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
    elif op == 1 and b:
      b[rng.randrange(len(b))] = rng.randrange(256)
    elif op == 2:
      b[rng.randrange(len(b) + 1):rng.randrange(len(b) + 1)] = bytes(
        rng.randrange(256) for _ in range(rng.randint(1, 8)))
    else:
      del b[rng.randrange(len(b) + 1):]
  return bytes(b)

def test_random_damage_never_raises():
  rng = random.Random(0x17)
  seeds = [
    l7_hello.client_hello(),
    l7_hello.client_hello(records=3, alpn=("h2", "http/1.1")),
    l7_hello.client_hello(grease=True, ech=True, pq=True, records=2),
    l7_hello.http_request(headers=[("Accept", "*/*")]),
  ]
  counts = dict.fromkeys(_STATUSES, 0)
  for i in range(4000):
    data = _mutate(rng, seeds[i % len(seeds)])
    for fn in (l7_parse.parse, l7_parse.parse_client_hello,
               l7_parse.parse_http_head):
      r = fn(data)
      assert r.status in _STATUSES
      assert (r.reason is None) == (r.status == STATUS_OK)
    counts[l7_parse.parse(data).status] += 1
  assert all(counts.values()), counts

_SNIS = (None, "example.com", "Mixed.Example.ORG.")
_ALPNS = ((), ("h2", "http/1.1"))
_VERSIONS = ((), (0x0304, 0x0303))

@pytest.mark.parametrize(
  "sni,alpn,ech,records,grease,pq,versions,padding",
  list(itertools.product(_SNIS, _ALPNS, (False, True), (1, 2, 5),
                         (False, True), (False, True), _VERSIONS, (0, 64))))
def test_client_hello_round_trip(sni, alpn, ech, records, grease, pq,
                                 versions, padding):
  data = l7_hello.client_hello(sni=sni, alpn=alpn, ech=ech, records=records,
                               grease=grease, pq=pq, versions=versions,
                               padding=padding)
  assert data == l7_hello.client_hello(
    sni=sni, alpn=alpn, ech=ech, records=records, grease=grease, pq=pq,
    versions=versions, padding=padding)
  r = l7_parse.parse(data)
  assert (r.status, r.consumed) == (STATUS_OK, len(data))
  want_versions = versions
  if grease and versions:
    want_versions = (0x2A2A,) + versions
  assert r.tls == l7_parse.TlsFacts(
    sni=None if sni is None else sni.lower().rstrip("."),
    sni_raw=None if sni is None else sni.encode(), alpn=alpn, ech=ech,
    versions=want_versions, legacy_version=0x0303)

def test_client_hello_records_are_even():
  data = l7_hello.client_hello(records=3)
  lengths = []
  pos = 0
  while pos < len(data):
    n = int.from_bytes(data[pos + 3:pos + 5], "big")
    lengths.append(n)
    pos += 5 + n
  assert len(lengths) == 3 and max(lengths) - min(lengths) <= 1

def test_client_hello_extra_extensions():
  data = l7_hello.client_hello(extra_extensions=[(0x1234, b"xy")])
  assert _ok_tls(data).sni == "example.com"
  dup = l7_hello.client_hello(extra_extensions=[(0, b"\x00\x01")])
  assert _status(dup) == (STATUS_INVALID, "duplicate_extension")

def test_client_hello_bad_records():
  with pytest.raises(ValueError):
    l7_hello.client_hello(records=0)
  with pytest.raises(ValueError):
    l7_hello.client_hello(records=100000)

@pytest.mark.parametrize("kwargs", [
  {}, {"host": None}, {"host": "a.example:8080", "method": "POST",
                       "target": "/x", "version": "HTTP/1.0"},
  {"headers": [("Accept", "*/*"), ("X-A", "b")], "body": b"hello"},
])
def test_http_request_round_trip(kwargs):
  data = l7_hello.http_request(**kwargs)
  r = l7_parse.parse(data)
  assert r.status == STATUS_OK
  host = kwargs.get("host", "example.com")
  assert r.http.host == (None if host is None else host.split(":")[0])
  assert r.http.method == kwargs.get("method", "GET")
  assert r.http.target == kwargs.get("target", "/")
  assert r.http.version == kwargs.get("version", "HTTP/1.1")
  assert r.consumed == len(data) - len(kwargs.get("body", b""))

def test_http_request_host_first():
  data = l7_hello.http_request(headers=[("Host", "b.example")])
  assert data.startswith(b"GET / HTTP/1.1\r\nHost: example.com\r\n")
  assert l7_parse.parse(data).http.host == "example.com"

def test_split():
  assert l7_hello.split(b"abcdef", [1, 4]) == [b"a", b"bcd", b"ef"]
  assert l7_hello.split(b"abc", []) == [b"abc"]
  for bad in ([0], [3], [2, 2], [2, 1]):
    with pytest.raises(ValueError):
      l7_hello.split(b"abc", bad)
