import type {SidebarsConfig} from '@docusaurus/plugin-content-docs';

// Ids are the paths under the repository's docs/, without .md
// (../ci/site_docs.py publishes them there; numberPrefixParser is off).
// The order follows docs/README.md.
const sidebars: SidebarsConfig = {
  docs: [
    {type: 'doc', id: 'README', label: 'Start here'},
    {type: 'doc', id: 'glossary', label: 'Glossary'},
    {
      type: 'category',
      label: 'Kubernetes',
      items: [
        {type: 'doc', id: 'quickstart-kind', label: 'Quickstart on kind'},
        {type: 'doc', id: 'kubernetes', label: 'Kubernetes guide'},
        {type: 'doc', id: 'gke', label: 'GKE'},
        {type: 'doc', id: 'eks', label: 'EKS'},
        {type: 'doc', id: 'explain', label: 'kubectl f explain'},
        {type: 'doc', id: 'simulate', label: 'f-agent simulate'},
        {type: 'doc', id: 'observability', label: 'Observability'},
        {type: 'doc', id: 'troubleshooting-kubernetes',
         label: 'Troubleshooting'},
        {type: 'doc', id: 'loadbalancer', label: 'Load balancers'},
        {type: 'doc', id: 'security', label: 'Security posture'},
        {type: 'doc', id: 'kubernetes-internals', label: 'Internals'},
        {type: 'link', label: 'Conformance',
         href: '/benchmarks/conformance/'},
      ],
    },
    {
      type: 'category',
      label: 'Firewall',
      items: [
        {type: 'doc', id: 'host-firewall',
         label: 'Host firewall in ten minutes'},
        {type: 'doc', id: 'first-hour', label: 'First hour (appliance)'},
        {type: 'doc', id: 'install', label: 'Installing'},
        {type: 'doc', id: 'concepts', label: 'Concepts'},
        {
          type: 'category',
          label: 'How-to',
          // docs/howto/ has no README; links to it land here.
          link: {type: 'generated-index', slug: '/howto'},
          items: [
            'howto/change-something-safely',
            'howto/forward-a-port',
            'howto/give-a-zone-internet-access',
            'howto/identify-a-device',
            'howto/pin-an-address-to-a-board',
          ],
        },
        {type: 'doc', id: 'recovery', label: 'Recovery'},
        {type: 'doc', id: 'container', label: 'In a container'},
        {
          type: 'category',
          label: 'Reference',
          items: [
            {type: 'doc', id: 'reference/cli', label: 'CLI'},
            {type: 'doc', id: 'reference/system-yaml',
             label: 'system.yaml'},
            {type: 'doc', id: 'reference/error-codes',
             label: 'Error codes'},
          ],
        },
      ],
    },
    {
      type: 'category',
      label: 'FWL',
      link: {type: 'doc', id: 'fwl/README'},
      items: [
        'fwl/01-first-policy',
        'fwl/02-matching',
        'fwl/03-zones',
        'fwl/04-stateful',
        'fwl/05-observability',
        'fwl/06-nat',
        'fwl/07-rate-limiting',
        'fwl/08-advanced',
        'fwl/09-dns-observed',
        'fwl/10-testing',
        {
          type: 'category',
          label: 'Specifications',
          items: [
            {type: 'doc', id: 'FWL_V04_SPEC', label: 'FWL v0.4'},
            {type: 'doc', id: 'FWL_V02_SPEC', label: 'FWL v0.2'},
            {type: 'doc', id: 'FWL_V01_SPEC', label: 'FWL v0.1'},
            {type: 'doc', id: 'PKT_V02_SPEC', label: '.pkt v0.2'},
            {type: 'doc', id: 'PKT_V01_SPEC', label: '.pkt v0.1'},
            {type: 'doc', id: 'IPV6_STANCE', label: 'IPv6 stance'},
          ],
        },
      ],
    },
    {
      type: 'category',
      label: 'Project',
      items: [
        {type: 'link', label: 'Performance',
         href: '/benchmarks/performance/'},
        {type: 'doc', id: 'building', label: 'Building and testing'},
        {type: 'doc', id: 'changelog', label: 'Changelog'},
      ],
    },
  ],
};

export default sidebars;
