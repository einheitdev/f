import type {SidebarsConfig} from '@docusaurus/plugin-content-docs';

// index is site/benchmarks/index.mdx; performance and conformance are
// the repository's docs/performance.md and docs/conformance.md.
const sidebars: SidebarsConfig = {
  benchmarks: [
    {type: 'doc', id: 'index', label: 'Overview'},
    {type: 'doc', id: 'performance', label: 'Performance'},
    {type: 'doc', id: 'conformance', label: 'Conformance'},
  ],
};

export default sidebars;
