import fs from 'node:fs';
import path from 'node:path';
import type {Config} from '@docusaurus/types';
import type * as Preset from '@docusaurus/preset-classic';

// The latest release, from the first dated section of CHANGELOG.md
// ("## [0.15.0] - 2026-12-05"), so the install commands follow the
// release without an edit here.
function latestRelease(): string {
  const changelog = fs.readFileSync(
    path.join(__dirname, '..', 'CHANGELOG.md'), 'utf8');
  const m = changelog.match(/^## \[(\d+\.\d+\.\d+)\] - \d{4}-\d{2}-\d{2}/m);
  if (!m) {
    throw new Error('CHANGELOG.md has no released version');
  }
  return m[1];
}

// Whether the blog has a post the production build publishes. A post
// with `draft: true` is left out of `npm run build` (and shown by
// `npm start`); with none left there is no /blog/, and the navbar does
// not link it.
function blogHasPosts(): boolean {
  if (process.env.NODE_ENV !== 'production') {
    return true;
  }
  const blog = path.join(__dirname, 'blog');
  const posts = fs.readdirSync(blog, {recursive: true, encoding: 'utf8'})
    .filter((f) => /\.mdx?$/.test(f));
  return posts.some((f) => {
    const text = fs.readFileSync(path.join(blog, f), 'utf8');
    const front = text.match(/^---\n([\s\S]*?)\n---/);
    return !(front && /^draft:\s*true\s*$/m.test(front[1]));
  });
}

// The FirewallPolicy of docs/quickstart-kind.md (web-guard.yaml), shown
// verbatim on the home page, so it stays the one the quickstart runs.
function heroPolicy(): string {
  const page = fs.readFileSync(
    path.join(__dirname, '..', 'docs', 'quickstart-kind.md'), 'utf8');
  const m = page.match(/cat > web-guard\.yaml <<'EOF'\n([\s\S]*?)\nEOF\n/);
  if (!m) {
    throw new Error('docs/quickstart-kind.md has no web-guard.yaml');
  }
  return m[1];
}

interface Post {
  title: string;
  permalink: string;
  date: string;
  excerpt: string;
}

// Markdown inline syntax taken out of a paragraph, for the home page's
// excerpt of a post: links keep their text, code its content.
function plain(text: string): string {
  return text
    .replace(/!\[[^\]]*\]\([^)]*\)/g, '')
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/[`*_]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

// The newest post the production build publishes, or null: its title,
// URL, date (from the directory, YYYY-MM-DD-slug) and first paragraph.
function latestPost(): Post | null {
  const blog = path.join(__dirname, 'blog');
  const posts = fs.readdirSync(blog, {recursive: true, encoding: 'utf8'})
    .filter((f) => /\.mdx?$/.test(f))
    .sort()
    .reverse();
  for (const f of posts) {
    const text = fs.readFileSync(path.join(blog, f), 'utf8');
    const m = text.match(/^---\n([\s\S]*?)\n---\n([\s\S]*)$/);
    const front = m ? m[1] : '';
    if (process.env.NODE_ENV === 'production' &&
        /^draft:\s*true\s*$/m.test(front)) {
      continue;
    }
    const dated = f.match(/(\d{4})-(\d{2})-(\d{2})-([^/]+?)(?:\/|\.mdx?$)/);
    if (!dated) {
      continue;
    }
    const field = (k: string) => {
      const v = front.match(new RegExp(`^${k}:\\s*(.*)$`, 'm'));
      return v ? v[1].trim().replace(/^"(.*)"$/, '$1') : '';
    };
    const slug = field('slug') ||
      `${dated[1]}/${dated[2]}/${dated[3]}/${dated[4]}`;
    const body = (m ? m[2] : text).split(/\n\s*\n/)
      .map((p) => p.trim())
      .find((p) => p && !/^(import |\{\/\*|#|!\[|<)/.test(p)) || '';
    return {
      title: field('title'),
      permalink: `/blog/${slug}/`,
      date: `${dated[1]}-${dated[2]}-${dated[3]}`,
      excerpt: plain(body),
    };
  }
  return null;
}

const GITHUB = 'https://github.com/einheitdev/f';

const config: Config = {
  title: 'einheit f',
  tagline: 'Network policy you can test before it runs',
  favicon: 'img/favicon.ico',

  url: 'https://einheit.dev',
  baseUrl: '/',
  trailingSlash: true,

  organizationName: 'einheitdev',
  projectName: 'f',

  onBrokenLinks: 'throw',
  onBrokenAnchors: 'throw',

  customFields: {
    release: latestRelease(),
    heroPolicy: heroPolicy(),
    latestPost: latestPost(),
  },

  // docs/ is CommonMark written for GitHub, not MDX: `<` and `{` are
  // text there. .md is read as CommonMark; .mdx (the site's own pages)
  // as MDX.
  markdown: {
    format: 'detect',
    hooks: {
      onBrokenMarkdownLinks: 'throw',
    },
  },

  i18n: {
    defaultLocale: 'en',
    locales: ['en'],
  },

  // No stylesheet or font from another host: the fonts are
  // static/fonts, named in src/css/custom.css, so no request leaves
  // einheit.dev for them.
  headTags: [
    {tagName: 'link', attributes: {
      rel: 'icon', type: 'image/png', sizes: '32x32',
      href: '/img/favicon-32.png'}},
    {tagName: 'link', attributes: {
      rel: 'icon', type: 'image/png', sizes: '16x16',
      href: '/img/favicon-16.png'}},
    {tagName: 'link', attributes: {
      rel: 'apple-touch-icon', sizes: '180x180',
      href: '/img/apple-touch-icon.png'}},
    {tagName: 'link', attributes: {
      rel: 'manifest', href: '/site.webmanifest'}},
  ],

  plugins: [
    [
      '@docusaurus/plugin-content-docs',
      {
        id: 'benchmarks',
        // Generated by ../ci/site_docs.py from docs/performance.md,
        // docs/conformance.md and site/benchmarks/.
        path: '.generated/benchmarks',
        routeBasePath: 'benchmarks',
        sidebarPath: './sidebarsBenchmarks.ts',
        numberPrefixParser: false,
      },
    ],
  ],

  presets: [
    [
      'classic',
      {
        docs: {
          // Generated by ../ci/site_docs.py from docs/ and
          // CHANGELOG.md; never edited here.
          path: '.generated/docs',
          routeBasePath: 'docs',
          sidebarPath: './sidebars.ts',
          // Keep fwl/01-first-policy as the URL, as in the repository.
          numberPrefixParser: false,
        },
        blog: {
          path: 'blog',
          routeBasePath: 'blog',
          blogTitle: 'Blog',
          blogDescription: 'Notes on einheit f, the eBPF firewall and '
            + 'Kubernetes CNI: what it measures, how it works, what it '
            + 'does not do.',
          blogSidebarCount: 0,
          showReadingTime: false,
          onUntruncatedBlogPosts: 'ignore',
        },
        theme: {
          customCss: ['./src/css/custom.css', './src/css/pages.css'],
        },
      } satisfies Preset.Options,
    ],
  ],

  themeConfig: {
    colorMode: {
      defaultMode: 'light',
      respectPrefersColorScheme: true,
    },
    // The card links show when shared (brand/cards.py); a post's own is
    // its front matter's image.
    image: 'img/og-default.png',
    navbar: {
      title: '',
      logo: {
        alt: 'einheit f',
        src: 'img/logo-lockup-light.svg',
        srcDark: 'img/logo-lockup-dark.svg',
        width: 116,
        height: 32,
      },
      items: [
        {
          type: 'dropdown',
          label: 'Product',
          position: 'left',
          items: [
            {to: '/kubernetes/', label: 'Kubernetes CNI'},
            {to: '/firewall/', label: 'Firewall'},
            {to: '/install/', label: 'Install'},
            {to: '/docs/changelog/', label: 'Changelog'},
          ],
        },
        {
          to: '/docs/',
          label: 'Docs',
          position: 'left',
          activeBaseRegex: '^/docs/(?!changelog/)',
        },
        {
          to: '/benchmarks/',
          label: 'Benchmarks',
          position: 'left',
        },
        ...(blogHasPosts() ? [{
          to: '/blog/',
          label: 'Blog',
          position: 'left' as const,
        }] : []),
        {
          href: GITHUB,
          label: 'GitHub',
          position: 'right',
          className: 'navbar-github',
        },
        {
          to: '/install/',
          label: 'Get started',
          position: 'right',
          className: 'navbar-cta',
        },
      ],
    },
    // The footer is src/theme/Footer.
    // Paper and ink: one red for keywords, green strings, blue keys and
    // numbers, every colour at least 4.5:1 on its background (#edede8
    // light, #1a1a19 dark).
    prism: {
      theme: {
        plain: {
          color: '#111111',
          backgroundColor: '#edede8',
        },
        styles: [
          {types: ['keyword', 'builtin', 'operator', 'important'],
           style: {color: '#b3261e'}},
          {types: ['string', 'char', 'template-string', 'attr-value',
                   'regex'],
           style: {color: '#1d6a43'}},
          {types: ['number', 'boolean', 'constant', 'property',
                   'attr-name', 'atrule', 'tag'],
           style: {color: '#1f4e99'}},
          {types: ['function', 'class-name'],
           style: {color: '#111111', fontWeight: '600'}},
          {types: ['comment', 'block-comment', 'prolog', 'doctype',
                   'cdata'],
           style: {color: '#5a5a57', fontStyle: 'italic'}},
          {types: ['punctuation'],
           style: {color: '#3c3c3a'}},
        ],
      },
      darkTheme: {
        plain: {
          color: '#f2f1ec',
          backgroundColor: '#1a1a19',
        },
        styles: [
          {types: ['keyword', 'builtin', 'operator', 'important'],
           style: {color: '#ff6b60'}},
          {types: ['string', 'char', 'template-string', 'attr-value',
                   'regex'],
           style: {color: '#8fd4ae'}},
          {types: ['number', 'boolean', 'constant', 'property',
                   'attr-name', 'atrule', 'tag'],
           style: {color: '#9dbbf5'}},
          {types: ['function', 'class-name'],
           style: {color: '#f2f1ec', fontWeight: '600'}},
          {types: ['comment', 'block-comment', 'prolog', 'doctype',
                   'cdata'],
           style: {color: '#8f8e88', fontStyle: 'italic'}},
          {types: ['punctuation'],
           style: {color: '#b5b4ae'}},
        ],
      },
      additionalLanguages: ['bash', 'toml', 'ini', 'yaml', 'json'],
    },
  } satisfies Preset.ThemeConfig,
};

export default config;
