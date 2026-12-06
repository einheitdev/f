# einheit.dev

The website for f, served at https://einheit.dev by GitHub Pages: a home page, a page for each product (the Kubernetes CNI and the firewall), the documentation, the install page, the benchmarks, a blog and the changelog. [Docusaurus](https://docusaurus.io/) 3.9, in einheit's identity.

## The look

Paper and ink: one red accent, IBM Plex Sans and Plex Mono, square corners, ink rules, light and dark following the visitor's system setting (with a toggle).

- [src/css/custom.css](src/css/custom.css): the palette, the fonts and Docusaurus's own pages (navbar, docs, blog, tables, code, admonitions). Its header says which colours were adjusted for contrast.
- [src/css/pages.css](src/css/pages.css) and [src/components/Brand.tsx](src/components/Brand.tsx): the home and product pages' sections, buttons, ink code panels and figures.
- [src/theme/Footer/](src/theme/Footer/index.tsx): the footer. The navbar is `themeConfig.navbar` in [docusaurus.config.ts](docusaurus.config.ts), with its two Prism themes.
- Room: sections are far apart and separated by whitespace or one hairline, not boxes; headlines are Plex Sans 500 with tight tracking, in sentence case; prose stops at about 62 to 66 characters. The docs keep their density, with a little more air.
- Packet fields ([src/components/PacketField.tsx](src/components/PacketField.tsx), drawing code in [src/components/packets/](src/components/packets/)): small worlds of glyphs under a view that sways slowly about the corner, on a 2D canvas with no library. Structures are see-through clouds of glyphs ([glyph.ts](src/components/packets/glyph.ts)): each solid is sampled on a lattice through its volume, every point of its shell and one in three inside, and each point is drawn as an IBM Plex Mono glyph from a density ramp (`· : + × * #`) picked by where it sits (edges and corners densest, the top next, other faces and the inside airy) and how near it is, faded towards the paper with depth, with a few twinkling one step denser; so a cube reads as a cube while you can see through it. A packet is one filled square, ink or red when dropped, never smaller than about 6 CSS px. Glyphs are 7.5 to 11 CSS px, rendered once per glyph, colour and size into an atlas in the site's mono font once it has loaded (`document.fonts`), and drawn with `drawImage`; the hero stays under 4 ms a frame at 1440 px and 2x. Four shapes: `hero` (sources, a gate, hosts), `wall` (the firewall, crenellated), `layers` (a policy: four plates of tiles) and `cluster` (Kubernetes: four node cubes and dashed links). They draw only while on screen and the tab is visible, are a still with reduced motion, take their colours from the CSS variables (`inkVar` and `paperVar` for an inverted section), and use a coarser lattice on small screens.
- Scenes ([src/components/PacketScene.tsx](src/components/PacketScene.tsx), data in [src/components/packets/scenes.ts](src/components/packets/scenes.ts)): a player for a snippet of FWL. It sits open on the page, with no frame or panel: a head with the file, its language, a hairline timeline of the loop with a small tick at each decision (red for a drop) and the transport as quiet borderless icon buttons (restart, play or pause, step to the next packet's decision). The code is on the paper with subtle line numbers and the colours of [src/components/tokens.ts](src/components/tokens.ts) (deepened for the light paper in the scene block of `pages.css`); the deciding line is lit with a band, red for a drop, with the verdict as a small word at its end. The stage beside it is an isometric view straight on the page with a faint dotted floor: places as see-through boxes of glyphs (a host a cube, a table a tray with its entries as squares), the gate a tall slab, routes dashed, packets squares. Under the code, a plain status line has the verdict word in its colour, the note and the loop's tally, small and muted. A scene is data: its lines, which lines make each rule, its places and a timeline of packets with the rules that decide them. A packet with `queued` leaves early and waits in a queue in front of the gate, `GAP` behind the one ahead of it, and goes in only once that one is clear, so no two packets ever share the gate; a dropped packet falls clear of it, an answer leaves only once the request has arrived, and only the head of a queue is tagged. The lines must be copied from the file the scene names; `npm test` checks that, that every timeline agrees with its verdicts, that no two packets in view overlap, and the ticks, stepping and tally. With reduced motion every scene is a still with its deciding line lit, and stepping shows the next still. Several scenes share a row of text tabs, the chosen one over a red rule, a two-column grid under 600 px (`SceneTabs`, roving tabindex, arrow keys, Home and End).
- `npm run demo -- <out.html>` writes one self-contained page with every field and scene, light and dark, from the same code (and the player's rules from `pages.css`, between its `scene` and `tokens` markers), for review without building the site; `<out.html>#bench` times each one.
- The benchmark charts are drawn by [docs/img/make_charts.py](../docs/img/make_charts.py) in the same palette and fonts, twice: `<name>.png` on paper and `<name>-dark.png` on ink, with f always in the red and the comparison series in colours checked for colour-blind readers in both themes. Markdown shows them as GitHub does, `![alt](img/<name>.png#gh-light-mode-only)` followed by `![alt](img/<name>-dark.png#gh-dark-mode-only)`: GitHub picks by the reader's theme, and on the site a rule in `custom.css` hides the other one. The `Chart` component ([src/components/Chart.tsx](src/components/Chart.tsx)) takes both as `src` and `dark`.
- The fonts are self-hosted in [static/fonts/](static/fonts/) with their licence: the site makes no request to a font service. The logo, icon and favicons in `static/img/` are generated by [brand/logo.py](../brand/README.md); change them there.

The home page's FirewallPolicy is read from [docs/quickstart-kind.md](../docs/quickstart-kind.md) (`web-guard.yaml`) and its latest post from `blog/`, both by `docusaurus.config.ts`, so neither is copied. Every number on the home and product pages is quoted from `docs/performance.md`, `docs/conformance.md` or the README: change it there first.

## Where the pages come from

| on the site | from |
|---|---|
| `/`, `/kubernetes/`, `/firewall/` | [src/pages/](src/pages/) (`index.tsx`, `kubernetes.tsx`, `firewall.tsx`), React |
| `/install/` | [src/pages/install.mdx](src/pages/install.mdx) |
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
npm test               # the packet fields and scenes
```

`npm start` reloads on changes under `site/`, but not on changes in `docs/`: run `npm run sync` (or restart) after editing a page there.

The build fails on a broken link or anchor (`onBrokenLinks` and `onBrokenAnchors` are `throw`, broken markdown links too). `python3 ci/check_links.py` checks the same links as GitHub resolves them; both should pass.

`docs/` is read as CommonMark (`markdown.format: 'detect'`), so `<` and `{` in it are text. The site's own `.mdx` pages are MDX.

## The blog

A post with `draft: true` in its front matter shows under `npm start` and is left out of `npm run build`, so it is not published. While no post is published there is no `/blog/` and the navbar does not link it. The launch post is drafted outside this repo until it is reviewed; it goes in as `blog/<date>-<slug>/index.mdx`. Each post has a card, its title beside a field of glyph cubes seeded by its slug, made by [brand/cards.py](../brand/README.md#social-cards): its front matter names the light one as `image:` (the post's `og:image`; the site's default is `static/img/og-default.png`), and the post opens with both as `<img className="e-card" src="/img/blog/<slug>.png#gh-light-mode-only" alt="" />` and the same for `-dark.png#gh-dark-mode-only` (decorative, so an empty `alt`, which Markdown cannot write), which the blog's list shows too. The list has its own `h1` and description (`src/theme/BlogListPage/`). Run it after adding a post or changing a title.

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
