// The scenes of "How it reads": real FWL, copied from the docs (each
// scene names its source file), acted out by packets. A packet's `at`
// is when it reaches the gate; its rules are the lines that act on it
// there, the last one deciding. Add a scene here and it can be shown
// with <PacketScene scene={SCENES.<id>} />.

import type {Scene} from './scene';

// docs/fwl/02-matching.md, "Tables": the corporate blocklist.
const blocklist: Scene = {
  id: 'blocklist',
  source: 'docs/fwl/02-matching.md',
  title: 'Blocklist',
  topic: 'tables',
  file: 'blocklist.fw',
  doc: '/docs/fwl/02-matching/',
  docLabel: 'Matching, step 2 of the FWL guide',
  caption: 'A packet from an address in the blocklist meets the drop '
    + 'rule and goes no further; every other packet falls through to '
    + 'default allow. It is one lookup, however long the feed.',
  lang: 'fwl',
  lines: [
    'table corporate_blocklist {',
    '  kind = cidr4',
    '  max = 100000',
    '  source = "/var/lib/f/feeds/blocklist.txt"',
    '}',
    '',
    '@xdp(eth0)',
    'drop if pkt.src_ip in corporate_blocklist',
    'default allow',
  ],
  rules: {drop: [7], allow: [8]},
  gate: {x: 0.5, y: 0.56, label: 'eth0'},
  nodes: [
    {id: 'a', x: 0.04, y: 0.26, label: '198.51.100.4'},
    {id: 'b', x: 0.04, y: 0.56, label: '203.0.113.9'},
    {id: 'c', x: 0.04, y: 0.86, label: '192.0.2.77'},
    {id: 'host', x: 0.95, y: 0.56, label: 'host'},
    {id: 'table', x: 0.5, y: 0.06, label: 'corporate_blocklist',
     kind: 'table', entries: 9},
  ],
  packets: [
    {at: 2.0, from: 'a', to: 'host', rules: ['allow'], verdict: 'pass',
     touch: 'table', note: '198.51.100.4 is not in the table: allowed'},
    {at: 3.2, from: 'b', to: 'host', rules: ['drop'], verdict: 'drop',
     touch: 'table', note: '203.0.113.9 is in the table: dropped'},
    {at: 4.4, from: 'c', to: 'host', rules: ['allow'], verdict: 'pass',
     touch: 'table', note: '192.0.2.77 is not in the table: allowed'},
    {at: 5.6, from: 'a', to: 'host', rules: ['allow'], verdict: 'pass',
     touch: 'table', note: '198.51.100.4 is not in the table: allowed'},
    {at: 6.8, from: 'b', to: 'host', rules: ['drop'], verdict: 'drop',
     touch: 'table', note: '203.0.113.9 is in the table: dropped'},
    {at: 8.0, from: 'c', to: 'host', rules: ['allow'], verdict: 'pass',
     touch: 'table', note: '192.0.2.77 is not in the table: allowed'},
  ],
  period: 10.6,
  still: 3.5,
};

// README.md, "A firewall you program": ban a SYN flood's sources (the
// same example as /firewall/'s syn-flood.fw).
const ban: Scene = {
  id: 'ban',
  source: 'README.md',
  title: 'Learned ban',
  topic: 'rates',
  file: 'syn-flood.fw',
  doc: '/docs/fwl/07-rate-limiting/',
  docLabel: 'Rate limiting, step 7 of the FWL guide',
  caption: 'Packets under the rate fall through to default allow; the '
    + 'packet that crosses it is remembered in banned, and from then on '
    + 'every packet from that source is dropped, while the other '
    + 'source carries on. Time is slowed: the rate is 100 a second.',
  lang: 'fwl',
  lines: [
    'table banned {',
    '  kind = ipv4',
    '  max = 1000000',
    '  ttl = 3600',
    '}',
    '',
    '@xdp(eth0)',
    'remember pkt.src_ip in banned if pkt.proto == tcp and pkt.tcp.syn',
    '    and not pkt.tcp.ack limited by rate_limit(100, per=src_ip)',
    'drop if pkt.src_ip in banned',
    'default allow',
  ],
  rules: {remember: [7, 8], drop: [9], allow: [10]},
  gate: {x: 0.5, y: 0.56, label: 'eth0'},
  nodes: [
    {id: 'client', x: 0.04, y: 0.3, label: '198.51.100.4'},
    {id: 'flood', x: 0.04, y: 0.84, label: '203.0.113.9'},
    {id: 'host', x: 0.95, y: 0.56, label: 'host'},
    {id: 'banned', x: 0.5, y: 0.06, label: 'banned', kind: 'table'},
  ],
  packets: [
    {at: 2.0, from: 'client', to: 'host', rules: ['allow'],
     verdict: 'pass', tag: 'SYN', note: 'under the rate: allowed'},
    ...[3.0, 3.22, 3.44, 3.66, 3.88].map((at) => ({
      at, from: 'flood', to: 'host', rules: ['allow'],
      verdict: 'pass' as const, hold: 0.2, tag: 'SYN',
      note: '203.0.113.9 under the rate: allowed'})),
    {at: 4.15, from: 'flood', to: 'host', rules: ['remember', 'drop'],
     verdict: 'drop', tag: 'SYN', touch: 'banned',
     marks: [{node: 'flood', red: true}, {node: 'banned', red: true}],
     note: 'over the rate: 203.0.113.9 is remembered, and dropped'},
    {at: 6.0, from: 'client', to: 'host', rules: ['allow'],
     verdict: 'pass', tag: 'SYN', note: 'a different source: allowed'},
    ...[7.0, 7.3, 7.6].map((at) => ({
      at, from: 'flood', to: 'host', rules: ['drop'],
      verdict: 'drop' as const, hold: 0.3, tag: 'SYN', touch: 'banned',
      note: '203.0.113.9 is in banned: dropped'})),
    {at: 8.4, from: 'client', to: 'host', rules: ['allow'],
     verdict: 'pass', tag: 'SYN', note: 'not in banned: allowed'},
  ],
  period: 11,
  still: 5.3,
};

// docs/fwl/06-nat.md, "The gateway shape".
const gateway: Scene = {
  id: 'gateway',
  source: 'docs/fwl/06-nat.md',
  title: 'Gateway',
  topic: 'NAT',
  file: 'gateway.fw',
  doc: '/docs/fwl/06-nat/',
  docLabel: 'NAT, step 6 of the FWL guide',
  caption: 'A packet from the LAN gets the gateway\'s address and leaves '
    + 'on wan0; the answer is let back in because it belongs to that '
    + 'conversation, and a packet nobody asked for meets default drop.',
  lang: 'fwl',
  lines: [
    'zone wan = [wan0]',
    'zone lan = [lan0]',
    '',
    '@xdp(lan)',
    'masquerade',
    'redirect to wan',
    '',
    '@xdp(wan)',
    'allow if conntrack(pkt).state in [established, related]',
    'default drop',
  ],
  rules: {masq: [4], out: [5], back: [8], drop: [9]},
  gate: {x: 0.5, y: 0.5, label: 'gateway'},
  nodes: [
    {id: 'laptop', x: 0.04, y: 0.42, label: 'lan0: 10.10.0.23'},
    {id: 'server', x: 0.95, y: 0.2, label: 'wan0: 198.51.100.80'},
    {id: 'scanner', x: 0.95, y: 0.84, label: 'wan0: 203.0.113.9'},
  ],
  packets: [
    {at: 2.0, from: 'laptop', to: 'server', rules: ['masq', 'out'],
     verdict: 'pass', tag: 'from 10.10.0.23', tagAfter: 'from 192.0.2.1',
     note: 'the source becomes the gateway\'s 192.0.2.1, out of wan0'},
    {at: 4.6, from: 'server', to: 'laptop', rules: ['back'],
     verdict: 'pass', tag: 'to 192.0.2.1', tagAfter: 'to 10.10.0.23',
     note: 'an answer to that conversation: let in'},
    {at: 6.2, from: 'scanner', to: 'laptop', rules: ['drop'],
     verdict: 'drop', tag: 'to 192.0.2.1',
     note: 'nobody here asked for it: dropped'},
    {at: 7.8, from: 'laptop', to: 'server', rules: ['masq', 'out'],
     verdict: 'pass', tag: 'from 10.10.0.23', tagAfter: 'from 192.0.2.1',
     note: 'the source becomes the gateway\'s 192.0.2.1, out of wan0'},
  ],
  period: 12,
  still: 6.4,
};

// docs/fwl/09-dns-observed.md, "Three tables and two rules": the rules,
// after its three table declarations.
const dns: Scene = {
  id: 'dns',
  source: 'docs/fwl/09-dns-observed.md',
  title: 'Egress to names',
  topic: 'DNS',
  file: 'dns-egress.fw, its rules',
  doc: '/docs/fwl/09-dns-observed/',
  docLabel: 'Egress to names, step 9 of the FWL guide',
  caption: 'The pod asks the DNS server; the answer is read on its way '
    + 'back and teaches the datapath the address of api.example.com for '
    + 'this pod; a connection to that address is let out, and one to an '
    + 'address the pod was never told is dropped.',
  lang: 'fwl',
  lines: [
    'endpoints pods',
    '',
    '# What is delivered to a pod: learn from the answers it asked for.',
    '@tc_egress(pods)',
    'observe dns_responses into resolved',
    '  if conntrack(pkt).state == established and pkt.src_ip in '
      + 'dns_servers',
    'allow',
    '',
    '# What a pod sends: DNS itself, then only what it was told.',
    '@tc_ingress(pods)',
    'allow if conntrack(pkt).state in [established, related]',
    'allow if pkt.proto == udp and pkt.dst_port == 53 and pkt.dst_ip in '
      + 'dns_servers',
    'allow if pkt.proto == tcp and pkt.dst_port == 443 and '
      + 'ident(pkt.dst_ip, resolved) == 7',
    'drop',
  ],
  rules: {observe: [4, 5], deliver: [6], query: [11], named: [12],
          drop: [13]},
  gate: {x: 0.42, y: 0.52, label: 'pod\'s veth'},
  nodes: [
    {id: 'pod', x: 0.04, y: 0.52, label: 'pod'},
    {id: 'dns', x: 0.95, y: 0.16, label: 'DNS 10.96.0.10'},
    {id: 'api', x: 0.95, y: 0.52, label: '203.0.113.20'},
    {id: 'other', x: 0.95, y: 0.88, label: '198.51.100.7'},
    {id: 'resolved', x: 0.42, y: 0.06, label: 'resolved', kind: 'table'},
  ],
  packets: [
    {at: 2.0, from: 'pod', to: 'dns', rules: ['query'], verdict: 'pass',
     tag: 'api.example.com?', note: 'DNS to a server it trusts: allowed'},
    {at: 4.2, from: 'dns', to: 'pod', rules: ['observe', 'deliver'],
     verdict: 'pass', tag: 'A 203.0.113.20', touch: 'resolved',
     marks: [{node: 'resolved'}, {node: 'api'}],
     note: 'the answer is read: 203.0.113.20 is api.example.com, class 7'},
    {at: 6.6, from: 'pod', to: 'api', rules: ['named'], verdict: 'pass',
     tag: ':443', touch: 'resolved',
     note: 'an address the pod was told: allowed'},
    {at: 8.2, from: 'pod', to: 'other', rules: ['drop'], verdict: 'drop',
     tag: ':443', touch: 'resolved',
     note: 'an address it was never told: dropped'},
  ],
  period: 11,
  still: 4.6,
};

// docs/fwl/10-testing.md, "A policy and two cases": rules.fw, with
// tests/ssh.pkt and tests/telnet.pkt.
const tested: Scene = {
  id: 'tested',
  source: 'docs/fwl/10-testing.md',
  title: 'Tested first',
  topic: 'tests',
  file: 'rules.fw',
  doc: '/docs/fwl/10-testing/',
  docLabel: 'Testing, step 10 of the FWL guide',
  caption: 'fwl test runs each case through the policy before anything '
    + 'is loaded: ssh.pkt expects allow and meets the SSH rule, '
    + 'telnet.pkt expects drop and meets default drop, and with both '
    + 'passing the policy goes onto eth0.',
  lang: 'fwl',
  lines: [
    '@xdp(eth0)',
    'allow if pkt.proto == tcp and pkt.dst_port == 22',
    'allow if pkt.proto == icmp',
    'default drop',
  ],
  rules: {ssh: [1], icmp: [2], drop: [3]},
  gate: {x: 0.5, y: 0.5, label: 'fwl test'},
  nodes: [
    {id: 'tests', x: 0.04, y: 0.5, label: 'tests/'},
    {id: 'allowed', x: 0.95, y: 0.22, label: 'expected allow'},
    {id: 'eth0', x: 0.95, y: 0.82, label: 'eth0, after 2/2'},
  ],
  packets: [
    {at: 2.0, from: 'tests', to: 'allowed', rules: ['ssh'],
     verdict: 'pass', tag: 'ssh.pkt',
     note: 'ssh.pkt: expected allow, got allow. PASS'},
    {at: 4.0, from: 'tests', to: 'allowed', rules: ['drop'],
     verdict: 'drop', tag: 'telnet.pkt', marks: [{node: 'eth0'}],
     note: 'telnet.pkt: expected drop, got drop. PASS, 2/2: loaded'},
  ],
  period: 7.5,
  still: 4.3,
};

/** Every scene, by id. */
export const SCENES = {blocklist, ban, gateway, dns, tested};

/** The scenes in the order the home page shows them. */
export const SCENE_ORDER: Scene[] = [blocklist, ban, gateway, dns, tested];
