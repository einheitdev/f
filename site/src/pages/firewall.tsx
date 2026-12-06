import React from 'react';
import Layout from '@theme/Layout';
import Link from '@docusaurus/Link';
import ReleaseCode, {useRelease} from '@site/src/components/ReleaseCode';
import {deb} from '@site/src/components/snippets';
import Bars from '@site/src/components/Bars';
import {
  Button, Figure, FwlCode, Label, More, Panel, Terminal,
} from '@site/src/components/Brand';
import PacketField from '@site/src/components/PacketField';
import {SceneTabs} from '@site/src/components/PacketScene';
import {SCENES} from '@site/src/components/packets/scenes';

// /firewall/: f on a Linux box. The examples are the README's; the
// numbers are docs/performance.md's.

const PERF = '/benchmarks/performance/';
const BLOCKLIST = `${PERF}#through-a-10000-entry-blocklist`;

const TELNET = `table intruders {
  kind = ipv4
  max = 1000000
  ttl = 3600
}

@xdp(eth0)
remember pkt.src_ip in intruders if pkt.proto == tcp and pkt.dst_port == 23
drop if pkt.src_ip in intruders
default allow`;

const SYN_FLOOD = `table banned {
  kind = ipv4
  max = 1000000
  ttl = 3600
}

@xdp(eth0)
remember pkt.src_ip in banned if pkt.proto == tcp and pkt.tcp.syn
    and not pkt.tcp.ack limited by rate_limit(100, per=src_ip)
drop if pkt.src_ip in banned
default allow`;

const FEED = `table blocklist {
  kind = cidr4
  max = 1000000
  source = "/var/lib/f/feeds/blocklist.txt"
}

@xdp(eth0)
drop if pkt.src_ip in blocklist
default allow`;

interface Example {
  title: string;
  text: string;
  file: string;
  source: string;
}

const EXAMPLES: Example[] = [
  {title: 'Ban a SYN flood\'s sources, not just its packets.',
   text: 'More than 100 new connections a second and a source is out for '
     + 'an hour.',
   file: 'syn-flood.fw', source: SYN_FLOOD},
  {title: 'A threat feed is one lookup, however long.',
   text: '50,000 prefixes cost the same as 1,000.',
   file: 'blocklist.fw', source: FEED},
];

export default function Firewall(): React.ReactElement {
  const release = useRelease();
  return (
    <Layout
      title="Firewall"
      description={'einheit f on a Linux box: you write the policy in '
        + 'FWL, f compiles it to BPF and swaps it into the kernel without '
        + 'dropping a packet or a connection.'}>
      <main className="e-page">
        <header className="e-hero">
          <div className="e-wrap e-hero__grid">
            <div>
              <Label>Firewall</Label>
              <h1 className="e-hero__title e-hero__title--product">
                A firewall you program, not configure.
              </h1>
              <p className="e-hero__lead">
                On a small board or a Debian server in front of a network:
                you write the policy in FWL, f compiles it to BPF and swaps
                it into the kernel without dropping a packet or a
                connection.
              </p>
              <div className="e-actions">
                <Button to="/docs/host-firewall/">
                  Host firewall in ten minutes
                </Button>
                <Button to="/docs/fwl/" kind="secondary">FWL guide</Button>
              </div>
            </div>
            <PacketField shape="wall" className="e-hero__field" />
          </div>
        </header>

        <section className="e-section">
          <div className="e-wrap e-split">
            <div>
              <Label index="01">Learned in the kernel</Label>
              <h2 className="e-h2">Ban anyone who knocks on telnet.</h2>
              <p className="e-lead">
                Everywhere, for an hour. Learned in the kernel at line rate:
                no log parser, no fail2ban.
              </p>
              <More to="/docs/fwl/">The FWL guide</More>
            </div>
            <Panel title="intruders.fw" tag="FWL">
              <FwlCode source={TELNET} />
            </Panel>
          </div>
        </section>

        <section className="e-section">
          <div className="e-wrap">
            <Label index="02">How it reads</Label>
            <h2 className="e-h2">A few lines of FWL, acted out.</h2>
            <SceneTabs
              scenes={[SCENES.blocklist, SCENES.ban, SCENES.gateway,
                       SCENES.tested]}
              label="FWL examples" />
          </div>
        </section>

        <section className="e-section">
          <div className="e-wrap">
            <Label index="03">FWL</Label>
            <h2 className="e-h2">
              The policy is a program the kernel runs.
            </h2>
            <div className="e-grid e-grid--2">
              {EXAMPLES.map((e) => (
                <div key={e.file} className="e-point">
                  <h3>{e.title}</h3>
                  <p>{e.text}</p>
                  <Panel title={e.file} tag="FWL">
                    <FwlCode source={e.source} />
                  </Panel>
                </div>
              ))}
            </div>
            <p className="e-prose" style={{marginTop: '2rem'}}>
              The <Link to="/docs/fwl/">FWL guide</Link> is ten steps from{' '}
              <code>allow</code> and <code>drop</code> to zones, NAT, rate
              limits and testing a policy before the box runs it. The same
              language runs in a{' '}
              <Link to="/kubernetes/">FirewallPolicy on Kubernetes</Link>.
            </p>
          </div>
        </section>

        <section className="e-section">
          <div className="e-wrap e-split">
            <div>
              <Label index="04">Tested before it runs</Label>
              <h2 className="e-h2">Packets in, verdicts out, in CI.</h2>
              <p className="e-lead">
                A policy comes with packet tests: this packet, on this hook,
                is dropped; this one is allowed. <code>fwl test</code> runs
                them on a laptop or in CI, with the compiler alone as a
                Python wheel, before the box ever loads the policy.
              </p>
              <More to="/docs/fwl/10-testing/">Testing a policy</More>
            </div>
            <Panel title="your laptop or CI" tag="fwl">
              <Terminal lines={[
                `$ pip install fwl-${release}-py3-none-any.whl`,
                '$ fwl test --source rules.fw tests/',
              ]} />
            </Panel>
          </div>
        </section>

        <section className="e-section">
          <div className="e-wrap">
            <Label index="05">Measured</Label>
            <h2 className="e-h2">10 GbE on a board that costs ~200 EUR.</h2>
            <p className="e-prose">
              An Orange Pi 5 Plus (RK3588) with a ConnectX 10 GbE card,
              against RFC 2544: the highest offered rate at which nothing is
              lost, at 0.01% loss. The policy is real L3 forwarding, with a
              FIB lookup, a MAC rewrite and a TTL decrement per packet.
            </p>
            <div className="e-table-wrap" style={{margin: '2rem 0 3rem'}}>
              <table className="e-table">
                <thead>
                  <tr>
                    <th>workload</th><th>64 B</th><th>IMIX</th>
                    <th>1518 B</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td><strong>drop</strong>: storm shield, blocklists</td>
                    <td>6,433,444 pps</td>
                    <td>3,240,759 pps (<strong>99.0% of line</strong>)</td>
                    <td>line-limited</td>
                  </tr>
                  <tr>
                    <td><strong>forward</strong>: one direction</td>
                    <td>3,865,457 pps</td>
                    <td>3,230,294 pps (<strong>98.7% of line</strong>)</td>
                    <td>9.73 Gb/s (98.5%)</td>
                  </tr>
                  <tr>
                    <td>
                      <strong>bidirectional</strong>: both directions,
                      aggregate
                    </td>
                    <td>3,513,116 pps</td>
                    <td><strong>10.83 Gb/s</strong></td>
                    <td><strong>19.39 Gb/s (98.2% of line)</strong></td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div className="e-figures">
              <Figure value="411 ns" source={{to: PERF,
                                             label: 'Performance'}}>
                per packet for the compiled FWL program, under 5% of the
                machine while it forwards
              </Figure>
              <Figure value="227" source={{to: BLOCKLIST,
                                           label: 'Blocklist'}}>
                instructions, whether the blocklist holds 1,000 prefixes or
                50,000: the size is in a map, not in the code
              </Figure>
              <Figure value="165 ms" source={{to: PERF,
                                              label: 'Performance'}}>
                ssh round trip under a 3 Mpps flood, against 214 ms idle:
                the box stays reachable while every port is hammered
              </Figure>
            </div>
            <div className="e-teaser">
              <div className="e-teaser__text">
                <h3>Through a 10,000-entry blocklist</h3>
                <p>
                  Both directions at IMIX, against Netgate's published
                  pfSense Plus figures for 10,000 ACLs, measured the same
                  way.
                </p>
                <p className="e-muted">
                  The forms are not identical: Netgate's are 10,000
                  independent rules, this is one rule against a 10,000-entry
                  prefix table. f has no IPsec, and an appliance buys a
                  case, redundant power and support that a dev board does
                  not. <Link to={BLOCKLIST}>Read the caveats</Link>.
                </p>
              </div>
              <Bars unit="Gb/s" rows={[
                {label: 'f, 10k prefixes', note: '~200 EUR board',
                 value: 10.70, ours: true},
                {label: 'Netgate 8200 MAX, 10k ACLs', note: '$1,749',
                 value: 5.10},
                {label: 'Netgate 6100, 10k ACLs', note: '$899',
                 value: 2.73},
              ]} />
            </div>
          </div>
        </section>

        <section className="e-section">
          <div className="e-wrap">
            <Label index="06">Where it runs</Label>
            <h2 className="e-h2">A server, a router, or a container.</h2>
            <div className="e-cells">
              <div className="e-cell">
                <h3>A server that keeps its own network</h3>
                <p>
                  f filters the ports and leaves addresses, routes and names
                  to whatever configured them: cloud-init, netplan,
                  NetworkManager, ifupdown.
                </p>
                <More to="/docs/host-firewall/">
                  Host firewall in ten minutes
                </More>
              </div>
              <div className="e-cell">
                <h3>A box with two ports that routes</h3>
                <p>
                  From a board on a bench to a network that gets addresses
                  and reaches the internet, with f owning the box's network.
                </p>
                <More to="/docs/first-hour/">First hour (appliance)</More>
              </div>
              <div className="e-cell">
                <h3>In a container</h3>
                <p>
                  The images for amd64 and arm64, on ghcr.io with a Docker
                  Hub mirror.
                </p>
                <More to="/docs/container/">f in a container</More>
              </div>
            </div>
            <p className="e-prose" style={{marginTop: '2rem'}}>
              Before you run it in front of anything: the{' '}
              <Link to="/docs/concepts/">concepts</Link>, and{' '}
              <Link to="/docs/recovery/">recovery</Link> for when a policy
              locks you out.
            </p>
          </div>
        </section>

        <section className="e-section">
          <div className="e-wrap e-split">
            <div>
              <Label index="07">Install</Label>
              <h2 className="e-h2">Debian 13, release {release}.</h2>
              <p className="e-lead">
                The release <code>.deb</code> for amd64. The install page
                checks it against <code>SHA256SUMS</code>, and has the APT
                repository and building from source.
              </p>
              <More to="/install/#debian-13-the-firewall">
                Install the firewall
              </More>
            </div>
            <div className="e-install">
              <ReleaseCode>{deb}</ReleaseCode>
            </div>
          </div>
        </section>

        <section className="e-cta">
          <div className="e-wrap e-cta__inner">
            <div>
              <h2>Your own policy, loaded in ten minutes.</h2>
              <p>
                A Debian 13 server, filtering its own ports with a policy
                you wrote, checked from another machine.
              </p>
              <div className="e-actions">
                <Button to="/docs/host-firewall/">Start</Button>
                <Button to="/docs/fwl/" kind="secondary">Learn FWL</Button>
              </div>
            </div>
            <PacketField shape="wall" className="e-cta__field"
                         inkVar="--e-cta-text" paperVar="--e-cta-bg"
                         seed={29} />
          </div>
        </section>
      </main>
    </Layout>
  );
}
