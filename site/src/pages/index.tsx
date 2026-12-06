import React from 'react';
import Layout from '@theme/Layout';
import Link from '@docusaurus/Link';
import useDocusaurusContext from '@docusaurus/useDocusaurusContext';
import InstallTabs from '@site/src/components/InstallTabs';
import {useRelease} from '@site/src/components/ReleaseCode';
import {
  Arrow, Button, Figure, Label, More, Panel, PolicyCode, Terminal,
} from '@site/src/components/Brand';
import Bars from '@site/src/components/Bars';
import PacketField from '@site/src/components/PacketField';
import {SceneTabs} from '@site/src/components/PacketScene';
import {SCENE_ORDER} from '@site/src/components/packets/scenes';

const CAVEATS =
  '/benchmarks/performance/#through-a-10000-entry-blocklist';

// Every number on this page is quoted from docs/performance.md,
// docs/conformance.md or the README. Change it there first.

interface Post {
  title: string;
  permalink: string;
  date: string;
  excerpt: string;
}

function Hero(): React.ReactElement {
  const release = useRelease();
  return (
    <header className="e-hero">
      <div className="e-wrap">
        <div className="e-hero__grid">
          <div className="e-hero__text">
            <Label>eBPF firewall and Kubernetes CNI</Label>
            <h1 className="e-hero__title">
              Network policy you can test before it runs.
            </h1>
            <p className="e-hero__lead">
              einheit f compiles your policy to BPF, proves it against test
              cases, and runs it on a Linux box or as your cluster's CNI.
            </p>
            <div className="e-actions">
              <Button to="/docs/quickstart-kind/">Try it on kind</Button>
              <Button to="/docs/" kind="secondary">Read the docs</Button>
            </div>
            <p className="e-hero__meta">
              <Link to="/docs/changelog/">Release {release}</Link>
              <span>MIT licensed</span>
              <Link to="https://github.com/einheitdev/f">
                Source on GitHub
              </Link>
            </p>
          </div>
          <PacketField shape="hero" />
        </div>
        <div className="e-trio">
          <div>
            <PacketField shape="wall" />
            <h3>Firewall</h3>
            <p>
              On a small board or a server: the policy runs in the kernel,
              and what it drops stops there.
            </p>
            <More to="/firewall/">The firewall</More>
          </div>
          <div>
            <PacketField shape="layers" />
            <h3>Policy</h3>
            <p>
              FWL, compiled to BPF and swapped in without dropping a
              packet, with its tests beside it.
            </p>
            <More to="/docs/fwl/">The FWL guide</More>
          </div>
          <div>
            <PacketField shape="cluster" />
            <h3>Cluster</h3>
            <p>
              The CNI and kube-proxy in one datapath, and policy that
              says why a packet was dropped.
            </p>
            <More to="/kubernetes/">The Kubernetes CNI</More>
          </div>
        </div>
      </div>
    </header>
  );
}

function HowItReads(): React.ReactElement {
  return (
    <section className="e-section">
      <div className="e-wrap">
        <Label index="01">How it reads</Label>
        <h2 className="e-h2">A few lines of FWL, and what they do.</h2>
        <SceneTabs scenes={SCENE_ORDER} label="FWL examples" />
      </div>
    </section>
  );
}

function Tested(): React.ReactElement {
  const {siteConfig} = useDocusaurusContext();
  const policy = siteConfig.customFields?.heroPolicy as string;
  return (
    <section className="e-section">
      <div className="e-wrap e-split">
        <div>
          <Label index="02">On Kubernetes</Label>
          <h2 className="e-h2">A FirewallPolicy carries its tests.</h2>
          <p className="e-lead">
            From the <Link to="/docs/quickstart-kind/">quickstart</Link>:
            a ban, for a minute, on any source that opens more than four
            connections a second to the web pods. The tests ship with the
            policy, and every node runs them before it enforces it.
          </p>
          <More to="/docs/quickstart-kind/">Quickstart on kind</More>
        </div>
        <Panel title="web-guard.yaml" tag="FirewallPolicy · FWL"
               className="e-policy">
          <PolicyCode source={policy} />
          <Terminal lines={[
            '$ kubectl f policy test web-guard.yaml',
            'PASS  FirewallPolicy web-guard',
            '  pass  four connections in a second ban the source',
          ]} />
        </Panel>
      </div>
    </section>
  );
}

function Products(): React.ReactElement {
  return (
    <section className="e-section">
      <div className="e-wrap">
        <Label index="03">Firewall and Kubernetes CNI</Label>
        <h2 className="e-h2">
          One eBPF datapath and one policy language, in two places.
        </h2>
        <div className="e-grid e-grid--2">
          <article className="e-card">
            <p className="e-card__kicker">Kubernetes CNI</p>
            <h3>Your cluster's network, with policy as tested code.</h3>
            <p>
              Pod networking, NetworkPolicy and Services of every type,
              kube-proxy optional, masquerade, IPv4 and IPv6, and WireGuard
              between nodes. On kind, GKE and EKS.
            </p>
            <ul className="e-ticks">
              <li>FirewallPolicy: FWL with its own packet tests</li>
              <li>FQDNPolicy: egress to DNS names, with no proxy</li>
              <li>
                <code>kubectl f explain</code>: which policy drops a packet,
                before it is sent
              </li>
            </ul>
            <div className="e-card__links">
              <More to="/kubernetes/">The Kubernetes CNI</More>
              <More to="/docs/quickstart-kind/">Quickstart on kind</More>
            </div>
          </article>
          <article className="e-card">
            <p className="e-card__kicker">Firewall</p>
            <h3>A firewall you program, not configure.</h3>
            <p>
              On a small board or a Debian server: you write the policy in
              FWL, f compiles it to BPF and swaps it into the kernel without
              dropping a packet or a connection.
            </p>
            <ul className="e-ticks">
              <li>Bans and rate limits learned in the kernel</li>
              <li>A threat feed is one lookup, however long</li>
              <li>
                <code>fwl test</code> runs the policy's tests before the box
                does
              </li>
            </ul>
            <div className="e-card__links">
              <More to="/firewall/">The firewall</More>
              <More to="/docs/host-firewall/">
                Host firewall in ten minutes
              </More>
            </div>
          </article>
        </div>
      </div>
    </section>
  );
}

function Why(): React.ReactElement {
  return (
    <section className="e-section">
      <div className="e-wrap">
        <Label index="04">Why f</Label>
        <h2 className="e-h2">Policy is a program. Test it like one.</h2>
        <div className="e-grid e-grid--3">
          <div className="e-point">
            <h3>Policy as a tested program</h3>
            <p>
              A FirewallPolicy carries its own packet tests. Every node runs
              them before it enforces the policy, and a version that fails
              never reaches the datapath. <code>kubectl f policy
              test</code> runs the same check in CI.
            </p>
            <Panel title="a limit of 5 instead of 3">
              <Terminal lines={[
                "$ sed 's/rate_limit(3/rate_limit(5/' web-guard.yaml \\",
                '    | kubectl f policy test -',
                'FAIL  FirewallPolicy web-guard',
                '  refused: FirewallPolicy web-guard: 1 of 1 of its '
                  + 'tests fail; ...',
              ]} />
            </Panel>
          </div>
          <div className="e-point">
            <h3>Explain and simulate</h3>
            <p>
              <code>kubectl f explain</code> and <code>kubectl f
              simulate</code> say what would happen to a packet and which
              policy decides, including with policies you have not applied
              yet.
            </p>
            <Panel title="no packet sent">
              <Terminal lines={[
                '$ kubectl f explain --from pod demo/client \\',
                '    --to svc demo/web:80/tcp',
                'DROPPED by NetworkPolicy demo/web-from-frontend '
                  + '(ingress of demo/web): ...',
              ]} />
            </Panel>
            <More to="/docs/explain/">Explain</More>
          </div>
          <div className="e-point">
            <h3>Measured, not claimed</h3>
            <p>
              Every number on this site comes from a run written up with
              its method and its caveats, and for the CNI the raw data is
              in the repository. The write-ups say where f loses, too.
            </p>
            <ul className="e-ticks">
              <li>RFC 2544 on a bench rig, for the firewall</li>
              <li>Upstream Cilium on GKE, two pairs of clusters</li>
              <li>The upstream sig-network e2e suites</li>
            </ul>
            <More to="/benchmarks/">Benchmarks</More>
          </div>
        </div>
      </div>
    </section>
  );
}

function Measured(): React.ReactElement {
  return (
    <section className="e-section">
      <div className="e-wrap">
        <Label index="05">Measured</Label>
        <h2 className="e-h2">Numbers with their method attached.</h2>
        <div className="e-figures">
          <Figure value="98.7%" source={{
            to: '/benchmarks/performance/', label: 'Performance'}}>
            of 10 GbE line at IMIX, forwarding one way on an Orange Pi 5
            Plus, at RFC 2544's zero loss
          </Figure>
          <Figure value="10.83 Gb/s" source={{
            to: '/benchmarks/performance/', label: 'Performance'}}>
            both directions at IMIX, in the range of appliances that cost
            three to eight times as much
          </Figure>
          <Figure value="34.5-37.3%" source={{
            to: '/benchmarks/performance/#f-0150-against-upstream-cilium',
            label: 'Against Cilium'}}>
            of upstream Cilium 1.20.5's memory on GKE with the same history,
            f 0.15.0 (61.6% with WireGuard)
          </Figure>
          <Figure value="4.7-16.9%" source={{
            to: '/benchmarks/performance/#f-0150-against-upstream-cilium',
            label: 'Against Cilium'}}>
            more connections a second across nodes than Cilium without
            Hubble; its p99 was higher in three of four runs on one pair
          </Figure>
          <Figure value="46 / 47 / 22" source={{
            to: '/benchmarks/conformance/', label: 'Conformance'}}>
            upstream NetworkPolicy, Services and DualStack specs passed,
            none failed, on kind with 0.15.1
          </Figure>
          <Figure value="8,000" source={{
            to: '/benchmarks/performance/'
              + '#cluster-size-one-agent-against-8000-nodes-kwok',
            label: 'Cluster size'}}>
            simulated nodes one agent kept up with; at 5,000 a
            NetworkPolicy is in force in 0.13 s
          </Figure>
        </div>
        <div className="e-teaser">
          <div className="e-teaser__text">
            <h3>Through a 10,000-entry blocklist</h3>
            <p>
              Bidirectional L3 forwarding at IMIX, against Netgate's
              published pfSense Plus figures for 10,000 ACLs, measured the
              same way. A blocklist written as one table lookup costs the
              same at 1,000 prefixes as at 50,000.
            </p>
            <p className="e-muted">
              The forms are not identical, and an appliance buys a case,
              redundant power and support that a dev board does not.{' '}
              <Link to={CAVEATS}>
                Read the caveats
              </Link>.
            </p>
            <More to="/benchmarks/">All benchmarks</More>
          </div>
          <Bars unit="Gb/s" rows={[
            {label: 'f, 10k prefixes', note: '~200 EUR board',
             value: 10.70, ours: true},
            {label: 'Netgate 8200 MAX, 10k ACLs', note: '$1,749',
             value: 5.10},
            {label: 'Netgate 6100, 10k ACLs', note: '$899', value: 2.73},
          ]} />
        </div>
      </div>
    </section>
  );
}

function Install(): React.ReactElement {
  const release = useRelease();
  return (
    <section className="e-section">
      <div className="e-wrap e-split">
        <div>
          <Label index="06">Install</Label>
          <h2 className="e-h2">One line for each.</h2>
          <p className="e-lead">
            The latest release is {release}. The install page has every
            way, with what each needs: Helm without kube-proxy, the APT
            repository, the container images and building from source.
          </p>
          <More to="/install/">Every way to install</More>
        </div>
        <div className="e-install">
          <InstallTabs />
        </div>
      </div>
    </section>
  );
}

function Blog(): React.ReactElement | null {
  const {siteConfig} = useDocusaurusContext();
  const post = siteConfig.customFields?.latestPost as Post | null;
  if (!post) {
    return null;
  }
  return (
    <section className="e-section">
      <div className="e-wrap">
        <Label index="07">From the blog</Label>
        <Link to={post.permalink} className="e-post">
          <time dateTime={post.date}>{post.date}</time>
          <h3>{post.title}</h3>
          <p>{post.excerpt}</p>
          <span className="e-more">Read the post<Arrow /></span>
        </Link>
      </div>
    </section>
  );
}

function Closing(): React.ReactElement {
  return (
    <section className="e-cta">
      <div className="e-wrap e-cta__inner">
        <div>
          <h2>Try it on kind in five minutes.</h2>
          <p>
            A two-node cluster whose only network is f, then a
            NetworkPolicy, egress to a DNS name, and a ban written in FWL.
          </p>
          <div className="e-actions">
            <Button to="/docs/quickstart-kind/">Start the quickstart</Button>
            <Button to="/install/" kind="secondary">Install</Button>
          </div>
        </div>
        <PacketField shape="layers" className="e-cta__field"
                     inkVar="--e-cta-text" paperVar="--e-cta-bg"
                     seed={31} />
      </div>
    </section>
  );
}

export default function Home(): React.ReactElement {
  return (
    <Layout
      title="Network policy you can test before it runs"
      description={'einheit f compiles your policy to BPF, proves it '
        + 'against test cases, and runs it on a Linux box or as your '
        + "cluster's CNI. Open source, MIT licensed."}>
      <main className="e-page">
        <Hero />
        <HowItReads />
        <Tested />
        <Products />
        <Why />
        <Measured />
        <Install />
        <Blog />
        <Closing />
      </main>
    </Layout>
  );
}
