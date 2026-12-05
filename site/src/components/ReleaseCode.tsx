import React from 'react';
import CodeBlock from '@theme/CodeBlock';
import useDocusaurusContext from '@docusaurus/useDocusaurusContext';

// The latest release, read from CHANGELOG.md by docusaurus.config.ts.
export function useRelease(): string {
  const {siteConfig} = useDocusaurusContext();
  return siteConfig.customFields?.release as string;
}

interface ReleaseCodeProps {
  children: string;
  language?: string;
}

// A code block in which {{V}} is the latest release ("0.15.0").
export default function ReleaseCode({
  children,
  language = 'bash',
}: ReleaseCodeProps): React.ReactElement {
  const release = useRelease();
  return (
    <CodeBlock language={language}>
      {children.replaceAll('{{V}}', release).trim()}
    </CodeBlock>
  );
}

// The latest release as inline text.
export function Release(): React.ReactElement {
  return <>{useRelease()}</>;
}
