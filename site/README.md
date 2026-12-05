# einheit.dev

The website for f, served at https://einheit.dev by GitHub Pages: a landing page, the documentation, the install page, the benchmarks, a blog and the changelog. [Docusaurus](https://docusaurus.io/) 3.9, set up as [hyper-derp.dev](https://hyper-derp.dev)'s site is.

## Where the pages come from

| on the site | from |
|---|---|
| `/` and `/install/` | [src/pages/](src/pages/) |
| `/docs/` | the repository's [docs/](../docs/README.md), generated, never edited here |
| `/docs/changelog/` | [CHANGELOG.md](../CHANGELOG.md), generated |
| `/benchmarks/` | [benchmarks/index.mdx](benchmarks/index.mdx), a summary that quotes the two pages below |
| `/benchmarks/performance/`, `/benchmarks/conformance/` | [docs/performance.md](../docs/performance.md) and [docs/conformance.md](../docs/conformance.md), generated |
| `/blog/` | [blog/](blog/) |
| `/repo/` | the APT repository, built by the workflow from every release's `.deb` |

`docs/` is the only copy of the documentation. [ci/site_docs.py](../ci/site_docs.py) copies it into `.generated/` (ignored by git) before every `npm start` and `npm run build`, and rewrites the links that only work on GitHub: a link to another published page stays a page link, an image goes beside the page, and a link to anything else in the repository (source, manifests, `perf-data/`) goes to `github.com/einheitdev/f/blob/master/`. "Edit this page" opens the file in `docs/`.

Not on the site, by `EXCLUDE` in `ci/site_docs.py`: `docs/design/` (historical design notes), `docs/RELEASE_v*.md` (the changelog links to them on GitHub), and `docs/F_DEVELOPMENT_METHODOLOGY.md` and `docs/releasing.md` (about working on f, not using it). Links to them go to GitHub.

The documentation follows `master`, which is ahead of the latest release. The install commands do not: their version is the first dated section of `CHANGELOG.md`, read by [docusaurus.config.ts](docusaurus.config.ts).

The sidebar is [sidebars.ts](sidebars.ts). A new page in `docs/` is built and published without it, but reachable only by links until it is added there.

## Preview

Node 20 and Python 3:

```
cd site
npm ci
npm start              # http://localhost:3000, drafts shown
npm run build          # what the workflow builds; fails on a broken link
npm run serve          # serve build/ at http://localhost:3000
```

`npm start` reloads on changes under `site/`, but not on changes in `docs/`: run `npm run sync` (or restart) after editing a page there.

The build fails on a broken link or anchor (`onBrokenLinks` and `onBrokenAnchors` are `throw`, broken markdown links too). `python3 ci/check_links.py` checks the same links as GitHub resolves them; both should pass.

`docs/` is read as CommonMark (`markdown.format: 'detect'`), so `<` and `{` in it are text. The site's own `.mdx` pages are MDX.

## The blog

A post with `draft: true` in its front matter shows under `npm start` and is left out of `npm run build`, so it is not published. While no post is published there is no `/blog/` and the navbar does not link it. The launch post is drafted outside this repo until it is reviewed; it goes in as `blog/<date>-<slug>/index.mdx`.

## How it deploys

[.github/workflows/pages.yml](../.github/workflows/pages.yml), on a push to `master` touching `site/`, `docs/`, `CHANGELOG.md` or the scripts, on a release, and by hand (workflow_dispatch):

1. `npm ci` and `npm run build` in `site/`.
2. [ci/apt_repo.py](../ci/apt_repo.py) downloads every release's `.deb` into `site/build/repo/pool/main`, writes a Packages index per architecture (amd64 today), and a Release file (Origin `einheit`, Label `f`, suite `stable`, component `main`) signed as `Release.gpg` and `InRelease` with the `APT_GPG_KEY` secret as `ci@einheit.dev`. Until the secret and `static/repo/key.gpg` both exist it leaves the repository out with a warning and the site still deploys. A public key that is not the secret's fails the deploy.
3. `site/build` is uploaded and deployed to Pages.

Releases are published by `release.yml` with `GITHUB_TOKEN`, whose events start no other workflow, so `pages.yml` also runs when `release` completes successfully (`workflow_run`), which puts the new `.deb` into the repository and the new version into the install commands.

## Going live

Nothing below has been done; each step is the user's.

1. **Merge** the `site` branch into `master`.
2. **Pages**: Settings → Pages of einheitdev/f, Build and deployment → Source: **GitHub Actions**.
3. **Custom domain**: same page, Custom domain `einheit.dev`, Save. (`static/CNAME` holds the same name, so a deploy does not reset it.) Tick **Enforce HTTPS** once the certificate is issued, which can take up to an hour after DNS resolves.
4. **DNS** at the registrar of einheit.dev, for the apex:

   ```
   einheit.dev.      A     185.199.108.153
   einheit.dev.      A     185.199.109.153
   einheit.dev.      A     185.199.110.153
   einheit.dev.      A     185.199.111.153
   einheit.dev.      AAAA  2606:50c0:8000::153
   einheit.dev.      AAAA  2606:50c0:8001::153
   einheit.dev.      AAAA  2606:50c0:8002::153
   einheit.dev.      AAAA  2606:50c0:8003::153
   www.einheit.dev.  CNAME einheitdev.github.io.
   ```

   The `www` record is optional; with it GitHub redirects `www.einheit.dev` to `einheit.dev`. Remove any other A, AAAA or ALIAS record on the apex. `.dev` is HSTS-preloaded, so the site is unreachable over plain HTTP; it works once the certificate is issued.
5. **Verify the domain** for the organization, so no other GitHub account can claim it: einheitdev's Settings → Pages → Add a domain → `einheit.dev`, then the TXT record it shows (`_github-pages-challenge-einheitdev.einheit.dev`), then Verify.
6. **Run the workflow**: Actions → Deploy to GitHub Pages → Run workflow (or push to `master`). Without the key it deploys the site and warns that the APT repository was left out.
7. **The APT repository**, when wanted:
   1. Make a signing key for the repository alone, uid `ci@einheit.dev`, no passphrase (the workflow cannot type one), for example `gpg --batch --passphrase '' --quick-gen-key 'einheit f APT repository <ci@einheit.dev>' ed25519 sign 3y` with `GNUPGHOME` set to a new, empty directory.
   2. Commit its public half as `site/static/repo/key.gpg` (`gpg --armor --export ci@einheit.dev`); the site serves it at `https://einheit.dev/repo/key.gpg`.
   3. Add the secret half as the repository secret `APT_GPG_KEY` (`gpg --armor --export-secret-keys ci@einheit.dev`), Settings → Secrets and variables → Actions. Keep a backup offline: losing it means every user re-imports a new key.
   4. Run the workflow and check `https://einheit.dev/repo/dists/stable/InRelease`, then the commands on `/install/` on a clean Debian 13.
   5. Remove the "Not live yet" note from [src/pages/install.mdx](src/pages/install.mdx).
8. **Publish the launch post** when it is ready (see [The blog](#the-blog)).
