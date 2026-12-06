import React from 'react';
import Layout from '@theme/Layout';
import Link from '@docusaurus/Link';
import ReleaseCode, {useRelease} from '@site/src/components/ReleaseCode';
import {kubectlF, helm} from '@site/src/components/snippets';
import {
  Button, Figure, Label, More, Panel, Terminal,
} from '@site/src/components/Brand';
import PacketField from '@site/src/components/PacketField';
import PacketScene from '@site/src/components/PacketScene';
import {SCENES} from '@site/src/components/packets/scenes';

// /kubernetes/: f as a cluster's CNI. Facts and numbers from the README,
// docs/kubernetes.md, docs/performance.md and docs/conformance.md.

const K8S = '/docs/kubernetes/';
const CILIUM = '/benchmarks/performance/#f-0150-against-upstream-cilium';

interface Cell {
  title: string;
  text: React.ReactNode;
  to?: string;
  more?: string;
}

const REPLACES: Cell[] = [
  {title: 'Pod networking',
   text: 'Natively routed by default, or wrapped in VXLAN where the '
     + 'network between nodes carries only their own addresses.',
   to: `${K8S}#routing-between-nodes`, more: 'Routing'},
  {title: 'NetworkPolicy',
   text: 'Enforced in the datapath: 46 of the upstream NetworkPolicy '
     + 'specs passed on kind, none failed.',
   to: `${K8S}#networkpolicy`, more: 'NetworkPolicy'},
  {title: 'Services, kube-proxy optional',
   text: 'Every type, translated at each pod and for the node\'s own '
     + 'processes, so kube-proxy has nothing left to do.',
   to: `${K8S}#services`, more: 'Services'},
  {title: 'IPv4 and IPv6',
   text: 'Dual stack and IPv6-only, tested with the upstream suites.',
   to: `${K8S}#ipv6-dual-stack-and-ipv6-only`, more: 'IPv6'},
  {title: 'Masquerade',
   text: 'Traffic leaving the cluster takes the node\'s address.',
   to: `${K8S}#leaving-the-cluster-masquerade`, more: 'Masquerade'},
  {title: 'WireGuard between nodes',
   text: 'Pods\' traffic between nodes through kernel WireGuard, '
     + 'encrypted and authenticated per node.',
   to: `${K8S}#encryption-between-nodes`, more: 'Encryption'},
];

const ADDS: Cell[] = [
  {title: 'Policy as tested code',
   text: <>A <strong>FirewallPolicy</strong> is an FWL program with its own
     packet tests. Every node runs the tests before it enforces the
     policy, and a version that fails never reaches the datapath.{' '}
     <code>kubectl f policy test</code> runs the same check in CI.</>,
   to: `${K8S}#firewallpolicy-policy-written-in-fwl`,
   more: 'FirewallPolicy'},
  {title: '"Why" before the packet exists',
   text: <><code>kubectl f explain</code> and <code>kubectl f
     simulate</code> say what would happen to a packet and which policy
     decides, including with policies you have not applied yet. They run
     the same interpreter that f's tests hold to the datapath.</>,
   to: '/docs/explain/', more: 'Explain'},
  {title: 'Egress to DNS names, with no proxy',
   text: <>An <strong>FQDNPolicy</strong> allows <code>api.example.com</code>;
     each node's datapath learns the addresses from the DNS answers its
     pods receive.</>,
   to: `${K8S}#egress-to-dns-names-fqdnpolicy`, more: 'FQDNPolicy'},
  {title: 'Bans and rate limits in the datapath',
   text: 'A source that crosses a rate is remembered in a kernel table '
     + 'and refused from then on, with nothing in userspace on the '
     + 'packet path.',
   to: `${K8S}#seeing-and-lifting-a-ban`, more: 'Bans'},
];

function Cells({cells, two}: {
  cells: Cell[];
  two?: boolean;
}): React.ReactElement {
  return (
    <div className={two ? 'e-cells e-cells--2' : 'e-cells'}>
      {cells.map((c) => (
        <div key={c.title} className="e-cell">
          <h3>{c.title}</h3>
          <p>{c.text}</p>
          {c.to && <More to={c.to}>{c.more}</More>}
        </div>
      ))}
    </div>
  );
}

export default function Kubernetes(): React.ReactElement {
  const release = useRelease();
  return (
    <Layout
      title="Kubernetes CNI"
      description={'einheit f as your cluster\'s CNI: pod networking, '
        + 'NetworkPolicy and Services with kube-proxy optional, and '
        + 'policy written as FWL with its own tests.'}>
      <main className="e-page">
        <header className="e-hero">
          <div className="e-wrap e-hero__grid">
            <div>
              <Label>Kubernetes CNI</Label>
              <h1 className="e-hero__title e-hero__title--product">
                Your cluster's network, with policy you can test.
              </h1>
              <p className="e-hero__lead">
                f replaces the CNI and kube-proxy: pod networking,
                NetworkPolicy, Services of every type, masquerade, IPv4 and
                IPv6, and WireGuard between nodes. Policy beyond
                NetworkPolicy is a program, with its tests beside it.
              </p>
              <div className="e-actions">
                <Button to="/docs/quickstart-kind/">Try it on kind</Button>
                <Button to={K8S} kind="secondary">Kubernetes guide</Button>
              </div>
            </div>
            <PacketField shape="cluster" className="e-hero__field" />
          </div>
        </header>

        <section className="e-section">
          <div className="e-wrap e-split">
            <div>
              <Label index="01">Five minutes on kind</Label>
              <h2 className="e-h2">A cluster whose only network is f.</h2>
              <p className="e-lead">
                A cluster with no CNI and no kube-proxy: f is both. The{' '}
                <Link to="/docs/quickstart-kind/">quickstart</Link> has the
                output you should see, then a NetworkPolicy, an FQDNPolicy
                and a FirewallPolicy.
              </p>
              <More to="/docs/quickstart-kind/">Quickstart on kind</More>
            </div>
            <Panel title="five minutes on kind" tag={`f ${release}`}>
              <Terminal lines={[
                '$ curl -fsSLO \\',
                '    https://raw.githubusercontent.com/einheitdev/f/'
                  + `v${release}/deploy/kind/kind.yaml`,
                '$ kind create cluster --config kind.yaml',
                '$ pipx install \\',
                '    "git+https://github.com/einheitdev/f'
                  + `@v${release}#subdirectory=kubectl-f"`,
                '$ kubectl f install --platform kind',
                '$ kubectl f connectivity test',
                '...',
                '8 passed, 0 failed, 2 skipped',
              ]} />
            </Panel>
          </div>
        </section>

        <section className="e-section">
          <div className="e-wrap">
            <Label index="02">How it reads</Label>
            <h2 className="e-h2">Egress to a name, with no proxy.</h2>
            <PacketScene scene={SCENES.dns} />
          </div>
        </section>

        <section className="e-section">
          <div className="e-wrap">
            <Label index="03">What it replaces</Label>
            <h2 className="e-h2">The CNI and kube-proxy, in one datapath.</h2>
            <Cells cells={REPLACES} />
          </div>
        </section>

        <section className="e-section">
          <div className="e-wrap">
            <Label index="04">What it adds</Label>
            <h2 className="e-h2">
              What NetworkPolicy cannot say, and why a packet was dropped.
            </h2>
            <Cells cells={ADDS} two />
          </div>
        </section>

        <section className="e-section">
          <div className="e-wrap e-split">
            <div>
              <Label index="05">Conformance</Label>
              <h2 className="e-h2">The upstream suites, passed and failed.</h2>
              <p className="e-lead">
                The Kubernetes sig-network e2e suites. On kind f is the only
                CNI, with no kube-proxy, and every spec passed on five
                cluster shapes.{' '}
                <code>kubectl f connectivity test --conformance</code> runs
                the same suites against your own cluster.
              </p>
              <More to="/benchmarks/conformance/">Conformance</More>
            </div>
            <div className="e-table-wrap">
              <table className="e-table">
                <thead>
                  <tr>
                    <th>suite</th>
                    <th>kind, 0.15.1</th>
                    <th>GKE, 0.15.0</th>
                    <th>EKS, 0.15.0</th>
                  </tr>
                </thead>
                <tbody>
                  <tr><td>NetworkPolicy</td><td>46 / 0</td><td>45 / 0</td>
                    <td>46 / 0</td></tr>
                  <tr><td>Services</td><td>47 / 0</td><td>47 / 0</td>
                    <td>47 / 1</td></tr>
                  <tr><td>DualStack</td><td>22 / 0</td><td>not run</td>
                    <td>not run</td></tr>
                </tbody>
              </table>
              <p className="e-caption">
                Passed / failed. The EKS failure is a spec that dials its pod
                through the API server's proxy, which EKS's control plane
                cannot reach at an address outside the VPC.
              </p>
            </div>
          </div>
        </section>

        <section className="e-section">
          <div className="e-wrap">
            <Label index="06">Against upstream Cilium</Label>
            <h2 className="e-h2">
              f 0.15.0 and Cilium 1.20.5 on GKE, with where f loses.
            </h2>
            <div className="e-figures e-figures--4">
              <Figure value="12-23%" source={{to: CILIUM, label: 'Results'}}>
                more bandwidth in one stream on one node, on every cluster,
                with Cilium's Hubble on or off
              </Figure>
              <Figure value="4.7-16.9%" source={{to: CILIUM, label: 'Results'}}>
                higher connection rate across nodes than Cilium without
                Hubble, and a lower median latency
              </Figure>
              <Figure value="0.30 s" source={{to: CILIUM, label: 'Results'}}>
                for a new Service to answer with 1,000 others, against
                Cilium's 0.58 s: about half the time at every count
              </Figure>
              <Figure value="34.5-37.3%" source={{to: CILIUM,
                                                 label: 'Results'}}>
                of Cilium's memory per node with the same history; 61.6%
                with WireGuard on both
              </Figure>
            </div>
            <div className="e-teaser">
              <div className="e-teaser__text">
                <h3>Where f loses</h3>
                <p>
                  The write-up keeps them beside the wins. Cilium was not
                  tuned beyond its GKE guide, and f was not tuned either.
                </p>
                <More to="/benchmarks/performance/#where-f-loses-1">
                  Where f loses
                </More>
              </div>
              <ul className="e-ticks">
                <li>
                  p99 latency across nodes higher in three of four runs on
                  one of the two pairs of clusters: 199-242 against 170 µs
                </li>
                <li>
                  29-30% fewer 64-byte UDP datagrams received through
                  WireGuard
                </li>
                <li>
                  0.22 of a core per node for the agent while 3,000 Services
                  were created, against Cilium's 0.05
                </li>
              </ul>
            </div>
          </div>
        </section>

        <section className="e-section">
          <div className="e-wrap e-split">
            <div>
              <Label index="07">Not done yet</Label>
              <h2 className="e-h2">What it does not do that Cilium does.</h2>
              <p className="e-lead">
                L7 (HTTP-aware) policy, Gateway API and Ingress, BGP,
                cluster mesh, and a flow UI like Hubble's. f is pre-1.0: its
                own resources are <code>v1alpha1</code>.
              </p>
              <More to={`${K8S}#not-done-yet`}>What is not done yet</More>
            </div>
            <div>
              <Label index="08">Install</Label>
              <h2 className="e-h2">Release {release}.</h2>
              <ReleaseCode>{kubectlF}</ReleaseCode>
              <ReleaseCode>{helm}</ReleaseCode>
              <p className="e-caption">
                Helm as shown is for a cluster that keeps kube-proxy; one
                without it also needs the API server's address, as the{' '}
                <Link to="/install/#helm">install page</Link> shows. Cloud
                steps: <Link to="/docs/gke/">GKE</Link> and{' '}
                <Link to="/docs/eks/">EKS</Link>. Coming from Cilium:{' '}
                <Link to={`${K8S}#from-cilium`}>switching CNIs</Link>.
              </p>
            </div>
          </div>
        </section>

        <section className="e-cta">
          <div className="e-wrap e-cta__inner">
            <div>
              <h2>Try it on kind in five minutes.</h2>
              <p>
                Then read what each setting does, and how to operate,
                upgrade and remove it.
              </p>
              <div className="e-actions">
                <Button to="/docs/quickstart-kind/">
                  Start the quickstart
                </Button>
                <Button to={K8S} kind="secondary">Kubernetes guide</Button>
              </div>
            </div>
            <PacketField shape="cluster" className="e-cta__field"
                         inkVar="--e-cta-text" paperVar="--e-cta-bg"
                         seed={17} />
          </div>
        </section>
      </main>
    </Layout>
  );
}
