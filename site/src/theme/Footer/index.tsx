import React from 'react';
import Link from '@docusaurus/Link';
import ThemedImage from '@theme/ThemedImage';
import useBaseUrl from '@docusaurus/useBaseUrl';
import {useRelease} from '@site/src/components/ReleaseCode';

const GITHUB = 'https://github.com/einheitdev/f';
const BLOB = `${GITHUB}/blob/master`;

interface Column {
  title: string;
  links: [string, string][];
}

const COLUMNS: Column[] = [
  {
    title: 'Product',
    links: [
      ['Kubernetes CNI', '/kubernetes/'],
      ['Firewall', '/firewall/'],
      ['Install', '/install/'],
      ['Benchmarks', '/benchmarks/'],
      ['Changelog', '/docs/changelog/'],
    ],
  },
  {
    title: 'Docs',
    links: [
      ['Documentation', '/docs/'],
      ['Quickstart on kind', '/docs/quickstart-kind/'],
      ['Kubernetes guide', '/docs/kubernetes/'],
      ['Host firewall', '/docs/host-firewall/'],
      ['FWL guide', '/docs/fwl/'],
    ],
  },
  {
    title: 'Community',
    links: [
      ['GitHub', GITHUB],
      ['Contributing', `${BLOB}/CONTRIBUTING.md`],
      ['Security', `${BLOB}/SECURITY.md`],
      ['Code of conduct', `${BLOB}/CODE_OF_CONDUCT.md`],
      ['Governance', `${BLOB}/GOVERNANCE.md`],
    ],
  },
];

// The site's footer: the lockup, three columns of links, the legal line.
export default function Footer(): React.ReactElement {
  const release = useRelease();
  return (
    <footer className="e-footer">
      <div className="e-footer__inner">
        <div className="e-footer__brand">
          <Link to="/" aria-label="einheit f, home">
            <ThemedImage
              className="e-footer__logo"
              alt="einheit f"
              sources={{
                light: useBaseUrl('/img/logo-lockup-light.svg'),
                dark: useBaseUrl('/img/logo-lockup-dark.svg'),
              }} />
          </Link>
          <p>
            An eBPF firewall and Kubernetes CNI. You write the policy in
            FWL, test it, and f compiles it to BPF.
          </p>
          <p className="e-footer__release">
            Latest release{' '}
            <Link to={`${GITHUB}/releases/tag/v${release}`}>{release}</Link>
          </p>
        </div>
        {COLUMNS.map((col) => (
          <nav key={col.title} className="e-footer__col"
               aria-label={col.title}>
            <p className="e-footer__title">{col.title}</p>
            <ul>
              {col.links.map(([label, to]) => (
                <li key={label}><Link to={to}>{label}</Link></li>
              ))}
            </ul>
          </nav>
        ))}
      </div>
      <div className="e-footer__legal">
        <span>© 2026 einheit</span>
        <span>
          f is open source under the{' '}
          <Link to={`${BLOB}/LICENSE`}>MIT license</Link>
        </span>
      </div>
    </footer>
  );
}
