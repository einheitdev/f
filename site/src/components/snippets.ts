// Install commands, with {{V}} for the latest release (ReleaseCode
// fills it in). Kept here rather than in the .mdx pages because MDX
// strips the indentation of continuation lines inside an expression.

export const kubectlF = `pipx install \\
  "git+https://github.com/einheitdev/f@v{{V}}#subdirectory=kubectl-f"
kubectl f install --platform kind      # or gke, eks`;

export const kubectlFFull = `pipx install \\
  "git+https://github.com/einheitdev/f@v{{V}}#subdirectory=kubectl-f"
kubectl f --version
kubectl f install --platform kind      # or gke, eks
kubectl f connectivity test`;

export const helm = `helm install f oci://ghcr.io/einheitdev/charts/f \\
  --version {{V}} --namespace kube-system`;

export const helmNoKubeProxy = `API=$(kubectl get endpointslices -n default \\
  -l kubernetes.io/service-name=kubernetes \\
  -o jsonpath='{.items[0].endpoints[0].addresses[0]}')
helm install f oci://ghcr.io/einheitdev/charts/f --version {{V}} \\
  --namespace kube-system --set-string config.api-host=$API \\
  --set-string config.api-port=6443 --set-string config.nodeports=1`;

const download = 'https://github.com/einheitdev/f/releases/download/v{{V}}';

export const deb = `curl -fsSLO ${download}/f-firewall_{{V}}-1_amd64.deb
sudo apt install ./f-firewall_{{V}}-1_amd64.deb`;

export const debChecked = `curl -LO ${download}/f-firewall_{{V}}-1_amd64.deb
curl -LO ${download}/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
sudo apt install ./f-firewall_{{V}}-1_amd64.deb`;
