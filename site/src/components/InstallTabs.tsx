import React from 'react';
import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';
import ReleaseCode from '@site/src/components/ReleaseCode';
import {kubectlF, helm, deb} from '@site/src/components/snippets';

// The one-line installs on the landing page; /install/ has the rest.
export default function InstallTabs(): React.ReactElement {
  return (
    <Tabs defaultValue="kubectl-f" values={[
      {label: 'Kubernetes: kubectl f', value: 'kubectl-f'},
      {label: 'Kubernetes: Helm', value: 'helm'},
      {label: 'Firewall: Debian 13', value: 'deb'},
    ]}>
      <TabItem value="kubectl-f">
        <ReleaseCode>{kubectlF}</ReleaseCode>
      </TabItem>
      <TabItem value="helm">
        <ReleaseCode>{helm}</ReleaseCode>
      </TabItem>
      <TabItem value="deb">
        <ReleaseCode>{deb}</ReleaseCode>
      </TabItem>
    </Tabs>
  );
}
