import test from 'node:test';
import assert from 'node:assert/strict';
import { stringify } from 'yaml';
import {
  validatePost,
  assertNoIndicators,
  validatePosts,
} from '../scripts/validate-posts.mjs';
import { glossaryLinks } from '../scripts/glossary-links.mjs';

const valid = {
  title: 'Una alerta con contexto',
  date: '2025-01-14',
  format: 'alerta',
  summary: 'Versiones afectadas y acciones de defensa.',
  cves: ['CVE-2024-55591'],
  vendors: ['Fortinet'],
  severity: 'critica',
  kev: true,
  sources: [
    {
      name: 'Aviso del proveedor',
      url: 'https://www.fortiguard.com/psirt/FG-IR-24-535',
    },
  ],
};
const markdown = (
  data = valid,
  body = '## Qué hacer\n\nActualicen FortiOS a 7.0.17 o superior.',
) => `---\n${stringify(data)}---\n${body}`;

test('the exact BOT contract accepts each format and UTC dates', () => {
  for (const format of ['alerta', 'radar', 'analisis']) {
    const result = validatePost(markdown({ ...valid, format }), 'valid.md');
    assert.equal(result.date.toISOString(), '2025-01-14T00:00:00.000Z');
    assert.equal(result.format, format);
  }
});

test('missing, unknown and incorrectly typed frontmatter fails closed', () => {
  for (const key of Object.keys(valid)) {
    const data = { ...valid };
    delete data[key];
    assert.throws(() => validatePost(markdown(data), 'invalid.md'), key);
  }
  for (const update of [
    { format: 'news' },
    { severity: 'critical' },
    { kev: 'false' },
    { cves: ['CVE-typo'] },
    { date: 'not-a-date' },
    { date: null },
    { date: 20250114 },
    { date: '2025-02-30' },
    { extra: true },
    { sources: [] },
    { sources: [{ name: 'Unsafe', url: 'javascript:alert(1)' }] },
    { sources: [{ name: 'Unsafe', url: 'http://example.org' }] },
    { sources: [{ name: 'Unsafe', url: 'https://user:password@example.org' }] },
  ])
    assert.throws(() =>
      validatePost(markdown({ ...valid, ...update }), 'invalid.md'),
    );
});

test('a news cover is optional and only accepts generated local news paths', () => {
  const news = { ...valid, format: 'noticia' };
  const image = 'noticias/noticia-1234567890abcdef12345678.png';
  assert.equal(validatePost(markdown(news), 'news.md').image, undefined);
  assert.equal(
    validatePost(markdown({ ...news, image }), 'news.md').image,
    image,
  );
  for (const data of [
    { ...valid, image },
    { ...news, image: '../og.png' },
    { ...news, image: 'https://example.org/cover.png' },
  ])
    assert.throws(() => validatePost(markdown(data), 'invalid.md'));
});

test('raw and common obfuscated network indicators are blocked everywhere outside source URLs', () => {
  for (const value of [
    '192.0.2.1',
    '2001:db8::1',
    '::1',
    'https://example.org/path',
    '//example.org/path',
    'example.com',
    'example.xyz',
    'www.example.org',
    'admin@example.org',
    'https%3A%2F%2Fexample.org',
    'https&#58;//example.org',
    'example[.]org',
    'hxxps[:]//example[.]org',
    '例子.com',
    '2001:db8::1.',
    'host.local',
    'a'.repeat(64),
    'https%253A%252F%252Fexample.org',
  ]) {
    assert.throws(() => assertNoIndicators(value, 'test'), value);
    assert.throws(() => validatePost(markdown(valid, value), 'test.md'), value);
    assert.throws(
      () => validatePost(markdown({ ...valid, title: value }), 'test.md'),
      value,
    );
    assert.throws(
      () =>
        validatePost(
          markdown({
            ...valid,
            sources: [{ ...valid.sources[0], name: value }],
          }),
          'test.md',
        ),
      value,
    );
  }
});

test('standard IOC digests, including SHA-512, cannot reach public metadata or prose', () => {
  for (const length of [32, 40, 56, 64, 96, 128]) {
    const digest = 'a'.repeat(length);
    assert.throws(() => validatePost(markdown(valid, digest), 'hash.md'));
    assert.throws(() =>
      validatePost(markdown({ ...valid, summary: digest }), 'hash.md'),
    );
  }
});

test('Markdown destinations, HTML and embedded media cannot hide indicators or executable content', () => {
  for (const body of [
    '[Fuente](https://example.org)',
    '[Acciones](%23qu%C3%A9-hacer)',
    '[Acciones](%23qué-hacer)',
    '[Fuente][ref]\n\n[ref]: https://example.org',
    '<https://example.org>',
    '<script>alert(1)</script>',
    '<img src="/hidden">',
    '![Imagen](/hidden)',
    '![Imagen][ref]\n\n[ref]: /hidden',
    '[x](javascript:alert%281%29)',
    '`192.0.2.1`',
    '```text\n2001:db8::1\n```',
  ])
    assert.throws(() => validatePost(markdown(valid, body), 'hidden.md'), body);
});

test('defensive prose, versions, scores, aggregates and source links remain publishable', async () => {
  validatePost(
    markdown(
      valid,
      'CVSS 9.8. FortiOS 7.0.17. ASP.NET Core, Node.js y Vue.js. 1.250 indicadores agregados.\n\n[Qué hacer](#qué-hacer)',
    ),
    'valid.md',
  );
  await validatePosts();
});

test('recognized product names still block lowercase, defanged, subdomain, email and URL forms', () => {
  for (const value of [
    'asp.net',
    'sub.ASP.NET',
    'ASP.NET/path',
    'https://ASP.NET/',
    'ASP.NET:443',
    'user@ASP.NET',
    'ASP[.]NET',
    'ASP(.)NET',
  ]) {
    assert.throws(() => assertNoIndicators(value, 'test'), value);
  }
});

test('Spanish and encoded local fragments survive publication validation', () => {
  for (const fragment of [
    '#qué-hacer',
    '#qu%C3%A9-hacer',
    '#análisis',
    '#2025-prioridades',
  ])
    assert.doesNotThrow(() =>
      validatePost(
        markdown(valid, `## Qué hacer\n\n[Acciones](${fragment})`),
        'spanish.md',
      ),
    );
});

test('technical terms link their first occurrence to base-aware glossary entries', () => {
  const tree = {
    type: 'root',
    children: [
      {
        type: 'paragraph',
        children: [
          {
            type: 'text',
            value: 'CVE CVE CVSS KEV IOC patch exploit RCE bypass SSL VPN',
          },
        ],
      },
    ],
  };
  glossaryLinks()(tree);
  const links = tree.children[0].children.filter(
    (child) => child.type === 'link',
  );
  assert.equal(links.length, 9);
  assert.equal(links[0].url, '/zerodayradar/glosario/#cve');
  assert.equal(links.at(-1).url, '/zerodayradar/glosario/#ssl-vpn');
});
