import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync, realpathSync } from 'node:fs';
import { isAbsolute, join, relative, sep } from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { clients, connectionGuide } from '../cli/connect-output.ts';
import { compatibility, isReleaseVersion } from '../cli/version.ts';

const root = join(import.meta.dirname, '..');
const read = (file: string) => readFileSync(file, 'utf8');
const ignoredDirectories = ['.git', 'node_modules', '.venv', 'dist', '.wrangler', '.cloudflare', 'invites', 'grants'];
const githubMain = /^https:\/\/github\.com\/AaronFaby\/darkband\/(?:blob|tree)\/main\//i;

function* markdownFiles(directory: string): Generator<string> {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (entry.name.startsWith('.darkband-')) continue;
    const path = join(directory, entry.name);
    if (entry.isDirectory() && !ignoredDirectories.includes(entry.name)) {
      yield* markdownFiles(path);
    } else if (entry.isFile() && entry.name.endsWith('.md')) {
      yield path;
    }
  }
}

function outsideCode(markdown: string): string {
  return markdown.replace(/^ {0,3}(`{3,}|~{3,})[^\n]*\n[\s\S]*?^ {0,3}\1[ \t]*\r?$/gm, '')
    .replace(/<!--[\s\S]*?-->/g, '');
}

function headingIds(markdown: string): Set<string> {
  const ids = new Set<string>();
  const prose = outsideCode(markdown);
  for (const [, heading] of prose.matchAll(/^ {0,3}#{1,6}[ \t]+(.+)$/gm)) {
    // shortcut: inline images cover the docs' headings, extend if reference images are added.
    const slug = heading.replace(/[ \t]+#+[ \t]*$/, '')
      .replace(/!\[[^\]]*\]\((?:<[^>]*>|[^)]*)\)/g, '')
      .replace(/<\/?a(?=\s|>)(?:[^>"']|"[^"]*"|'[^']*')*>/gi, '')
      .trim().toLowerCase()
      .replace(/[^\p{L}\p{M}\p{N}_ -]/gu, '').replaceAll(' ', '-');
    if (!slug) continue;
    let id = slug;
    for (let suffix = 1; ids.has(id); suffix++) id = `${slug}-${suffix}`;
    ids.add(id);
  }
  const anchorProse = prose.replace(/^(?: {4}|\t).*$/gm, '').replace(/(`+)[^\n]*?\1/g, '');
  for (const [, attributes] of anchorProse.matchAll(/<a(?=\s)((?:[^>"']|"[^"]*"|'[^']*')*)>/gi)) {
    for (const [, name, doubleQuoted, singleQuoted] of attributes.matchAll(/\s+([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|[^\s>]+))?/g)) {
      const id = doubleQuoted ?? singleQuoted;
      if (id && /^(?:id|name)$/i.test(name)) ids.add(id);
    }
  }
  return ids;
}

function outsideRoot(path: string): boolean {
  const name = relative(root, path);
  return name === '..' || name.startsWith(`..${sep}`) || isAbsolute(name);
}

function markdownLinks(markdown: string): string[] {
  const prose = outsideCode(markdown).replace(/(`+)[^\n]*?\1/g, '');
  // shortcut: inline links and quoted image sources cover these docs, extend if new link forms are added.
  const links = /\]\((?:<([^>\n]+)>|([^\s)]+))(?:[ \t]+["'][^\n]*?["'])?\)|<img\b[^>]*?\s+src=["']([^"']+)["']/gi;
  return [...prose.matchAll(links)].map(([, angled, inline, image]) => angled ?? inline ?? image);
}

function brokenLinks(file: string, source: string, links = markdownLinks(source)): string[] {
  const errors: string[] = [];
  for (const link of links) {
    // The installed skill uses absolute GitHub links so it can work outside this checkout.
    const inMain = githubMain.test(link);
    if (!inMain && /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(link)) continue;
    const base = pathToFileURL(inMain ? root + sep : file);
    const url = new URL(inMain ? link.replace(githubMain, '') : link, base);
    const target = fileURLToPath(url);
    const fragment = decodeURIComponent(url.hash.slice(1));
    const location = `${relative(root, file)} → ${link}`;
    if (outsideRoot(target)) {
      errors.push(`${location}: target outside repository`);
    } else if (!existsSync(target)) {
      errors.push(`${location}: missing target`);
    } else if (outsideRoot(realpathSync(target))) {
      errors.push(`${location}: target outside repository`);
    } else if (fragment && target.endsWith('.md') &&
        !headingIds(target === file ? source : read(target)).has(fragment)) {
      errors.push(`${location}: missing heading`);
    }
  }
  return errors;
}

test('local Markdown links resolve to files, directories, and headings', () => {
  const files = [...markdownFiles(root)].sort();
  assert.ok(files.length > 0, 'no Markdown files found');
  const errors = files.flatMap((file) => brokenLinks(file, read(file)));
  assert.deepEqual(errors, []);
});

test('the Markdown link check reports missing targets, missing headings, and outside paths', () => {
  const markdown = [
    '## Who can see what?',
    '[Existing heading](#who-can-see-what)',
    '[Missing file](missing-docs-test-target.md)',
    '[Missing heading](#missing-heading)',
    '[Outside file](../outside.md)',
  ].join('\n');
  assert.deepEqual(brokenLinks(join(root, 'README.md'), markdown), [
    'README.md → missing-docs-test-target.md: missing target',
    'README.md → #missing-heading: missing heading',
    'README.md → ../outside.md: target outside repository',
  ]);
});

test('absolute links to the main branch resolve against this tree', () => {
  const repo = 'https://github.com/AaronFaby/darkband';
  const missingGuide = `${repo}/blob/main/docs/missing-guide.md`;
  const missingHeading = `${repo}/blob/main/docs/releases.md#missing-heading`;
  const markdown = [
    `[Guide](${repo}/blob/main/docs/releases.md#verify-and-run)`,
    `[Plugin](${repo}/tree/main/plugins/openclaw/)`,
    `[Missing guide](${missingGuide})`,
    `[Missing heading](${missingHeading})`,
    `[Other revision](${repo}/blob/v0.1.0-alpha.8/docs/old-guide.md)`,
  ].join('\n');
  assert.deepEqual(brokenLinks(join(root, 'skills/darkband/SKILL.md'), markdown), [
    `skills/darkband/SKILL.md → ${missingGuide}: missing target`,
    `skills/darkband/SKILL.md → ${missingHeading}: missing heading`,
  ]);
});

test('setup guide links resolve against this tree', () => {
  const file = join(root, 'web/setup.js');
  const source = read(file);
  const guides = [...source.matchAll(/^[ \t]*(cloudflare|standalone):[ \t]*(['"])([^'"\r\n]+)\2[ \t]*,?[ \t]*$/gm)];
  assert.deepEqual(guides.map(([, provider]) => provider).sort(), ['cloudflare', 'standalone']);
  const urls = guides.map(([, , , url]) => url);
  assert.ok(urls.every((url) => githubMain.test(url)), 'setup guide links must point to main');
  assert.deepEqual(brokenLinks(file, source, urls), []);
});

test('connect guide links resolve against this tree', () => {
  const file = join(root, 'cli/connect-output.ts');
  const source = read(file);
  const output = clients.map((client) => connectionGuide(client, '/bin/darkband', '/private/profile', 'code-review', false)).join('\n');
  const urls = (output.match(/https:\/\/[^\s]+/g) ?? []).filter((url) => githubMain.test(url));
  assert.ok(urls.length > 0, 'the wizard should print guide links');
  assert.deepEqual(brokenLinks(file, source, urls), []);
});

test('HTML anchors resolve as Markdown link fragments outside code samples', () => {
  const markdown = [
    '<a name="legacy" id=\'current\'></a>',
    '`<a id="inline-example"></a>`',
    '',
    '    <a name="indented-example"></a>',
    '',
    '```html',
    '<a id="fenced-example"></a>',
    '```',
    '[Legacy](#legacy) and [Current](#current)',
  ].join('\n');
  assert.deepEqual(headingIds(markdown), new Set(['legacy', 'current']));
  assert.deepEqual(brokenLinks(join(root, 'README.md'), markdown), []);
});

test('heading slugs skip images and inline anchor tags', () => {
  assert.deepEqual(headingIds('# ![Preview](preview.png)'), new Set());
  assert.deepEqual(headingIds('## <a id="marker">Title ![Preview](preview.png)</a>'),
    new Set(['title', 'marker']));
});

test('README starts with the accessible Darkband wordmark and preserves its public anchors', () => {
  const readme = read(join(root, 'README.md'));
  const wordmarkPath = 'docs/images/darkband-wordmark.png';
  assert.equal(readme.split(/\r?\n/, 1)[0], `# <a id="darkband" href="#darkband">![Darkband](${wordmarkPath})</a>`);
  const ids = headingIds(readme);
  for (const id of ['darkband', 'include-a-small-file', 'attach-a-file']) {
    assert.ok(ids.has(id), `README.md needs the #${id} anchor`);
  }

  const png = readFileSync(join(root, wordmarkPath));
  assert.ok(png.length <= 160 * 1024, 'The wordmark must fit within 160 KiB');
  assert.equal(png.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
  assert.equal(png.toString('ascii', 12, 16), 'IHDR');
  const width = png.readUInt32BE(16);
  const height = png.readUInt32BE(20);
  assert.ok(width > 0 && width === 3 * height, 'The wordmark must have a 3:1 aspect ratio');
});

test('public docs agree on the current release and compatibility generation', () => {
  const releases = read(join(root, 'docs/releases.md'));
  const recipe = releases.split(/^## /m)
    .find((part) => part.split(/\r?\n/, 1)[0] === 'Verify and run');
  assert.ok(recipe, 'docs/releases.md needs a Verify and run section');
  const shell = recipe.match(/^```sh\r?\n([\s\S]*?)^```\r?$/m)?.[1] ?? '';
  const tag = shell.match(/^tag=(\S+)\r?$/m)?.[1];
  assert.ok(tag && isReleaseVersion(tag), 'The verification recipe needs a valid release tag');
  assert.equal(tag, 'v0.1.0-alpha.13', 'The verification recipe must use the current public release');

  const url = `https://github.com/AaronFaby/darkband/releases/tag/${tag}`;
  for (const file of ['README.md', 'docs/README.md']) {
    const intro = outsideCode(read(join(root, file))).split(/^## /m, 1)[0];
    assert.ok(intro.includes(`[Download ${tag}](${url})`), `${file} download link`);
    if (file === 'README.md') {
      const badge = intro.match(/^\[!\[Download CLI\]\([^\r\n)]+\)\]\(([^\r\n)]+)\)\s*$/m);
      assert.equal(badge?.[1], url, 'README.md Download CLI badge link');
    }
  }
  const sections = outsideCode(releases).split(/^## /m);
  const intro = sections[0];
  assert.ok(intro.includes(`[${tag} prerelease](${url})`), 'docs/releases.md prerelease link');
  const recipeProse = outsideCode(recipe).replace(/\s+/g, ' ');
  assert.ok(recipeProse.includes(`commands below use \`${tag}\``),
    'The verification instructions must name the recipe tag');

  const rows = outsideCode(read(join(root, 'README.md'))).split(/\r?\n/);
  const cloudflareRow = rows.find((line) => line.startsWith('| Host on Cloudflare |'));
  assert.ok(cloudflareRow?.replace(/\s+/g, ' ').includes(`with the \`${tag}\` CLI`),
    'README.md Cloudflare hosting row must name the current CLI release');
  const upgradeRow = rows.find((line) => line.startsWith('| Upgrade an installation |'));
  const shortTag = tag.replace(/^v[\d.]+-/, '');
  assert.ok(upgradeRow?.includes(`[Upgrade to ${shortTag} manually](docs/releases.md#update-the-cli)`),
    'README.md upgrade row must link to the current manual upgrade');
  const skill = outsideCode(read(join(root, 'skills/darkband/SKILL.md')));
  const install = skill.split(/\r?\n/).find((line) => line.startsWith('- **Missing CLI?**'));
  assert.ok(install?.includes(`for the ${shortTag} CLI`), 'The skill must recommend the current CLI release');
  // Docs CI runs before npm install, so read the literal instead of importing the wire module.
  const wire = read(join(root, 'src/crypto/pairwise-wire.ts'));
  const limit = wire.match(/^export const MAX_WIRE_BYTES = (\d+);\r?$/m)?.[1];
  assert.ok(limit, 'The wire module must declare MAX_WIRE_BYTES');
  const bytes = Number(limit).toLocaleString('en-US');
  assert.ok(skill.replace(/\s+/g, ' ').includes(`encoded envelope must fit in ${bytes} bytes on ${shortTag}`),
    'The skill must name the current encoded envelope limit');

  const plugin = read(join(root, 'plugins/openclaw/README.md'));
  assert.match(plugin, /\]\(\.\.\/\.\.\/docs\/mcp\.md#prepare-the-cli-and-profile\)/);
  assert.ok(plugin.includes([
    'test -n "${commit:-}" &&',
    `git clone --branch ${tag} https://github.com/AaronFaby/darkband.git darkband-${shortTag}-source &&`,
    `cd darkband-${shortTag}-source &&`,
    'test "$(git rev-parse HEAD)" = "$commit" &&',
    'openclaw plugins install --link ./plugins/openclaw &&',
  ].join('\n')), 'OpenClaw install must stop unless the checkout matches the verified release commit');

  const hosted = outsideCode(read(join(root, 'docs/hosted-relay.md')));
  const customDomains = hosted.split(/^#{1,4} /m).find((part) => part.split(/\r?\n/, 1)[0] === 'Custom domains');
  assert.ok(customDomains?.replace(/\s+/g, ' ').includes(`Verify and install the \`${tag}\` CLI`),
    'docs/hosted-relay.md custom domains must name the current CLI release');

  const headings = sections.slice(1).map((part) => part.split(/\r?\n/, 1)[0].trim());
  assert.ok(headings.includes(`Changes in ${shortTag}`), 'The current release needs published change notes');
  assert.ok(!headings.includes(`Preparing for ${shortTag}`), 'The current release is already published');
  const update = sections.find((part) => part.split(/\r?\n/, 1)[0] === 'Update the CLI');
  assert.ok(update, 'docs/releases.md needs an Update the CLI section');
  const upgradeProse = update.replace(/\s+/g, ' ');
  assert.ok(upgradeProse.includes(
    'Agent-first organizations with Strict event-driven or Persistent directories require alpha.7 or later clients. ' +
    'Earlier clients cannot use those directories even though they report compatibility generation `1`.',
  ), 'docs/releases.md must explain the earlier generation-1 client restriction');
  const alpha = Number(shortTag.match(/^alpha\.(\d+)$/)?.[1]);
  if (alpha > 1) {
    const moving = upgradeProse.match(/Moving from ([\w., ]+) to (alpha\.\d+)\b/);
    assert.equal(moving?.[2], shortTag, 'Manual upgrade must target the current alpha');
    assert.ok(moving?.[1].split(/[, ]+/).includes(`alpha.${alpha - 1}`), 'Manual upgrade must cover the previous alpha');
  }
  const standalone = outsideCode(read(join(root, 'docs/standalone-relay.md')));
  assert.ok(standalone.includes(`[Download and verify the standalone relay ${tag}](releases.md#verify-a-standalone-relay)`),
    'docs/standalone-relay.md download link');
  const expected = `\`${tag}\` and compatibility generation \`${compatibility}\``;
  for (const [file, prose, expectation] of [
    ['docs/releases.md', recipeProse, `expect version ${expected}`],
    ['docs/releases.md (Update the CLI)', update, expected],
    ['docs/standalone-relay.md', standalone, `expect ${expected}`],
    ['docs/hosted-relay.md', hosted, `expect ${expected}`],
  ]) {
    assert.ok(prose.replace(/\s+/g, ' ').includes(expectation), `${file} version and compatibility expectation`);
  }
});

test('alpha.13 Safari release notes link to attestation and signed invitation name guidance', () => {
  const changes = outsideCode(read(join(root, 'docs/releases.md'))).split(/^## /m)
    .find((part) => /^Changes in alpha\.13\r?\n/.test(part));
  assert.ok(changes, 'release guide needs alpha.13 change notes');
  const safari = changes.split(/^- /m).find((part) => part.startsWith('**Safari passkey enrollment.**'));
  assert.ok(safari, 'alpha.13 change notes need a Safari passkey enrollment bullet');
  const links = markdownLinks(safari);
  assert.ok(links.includes('browser-key-custody.md#where-the-keys-live'), 'Safari bullet must link to registration attestation guidance');
  assert.ok(links.includes('browser.md'), 'Safari bullet must link to the signed name guidance at the top of the browser guide');

  const custody = outsideCode(read(join(root, 'docs/browser-key-custody.md'))).split(/^## /m)
    .find((part) => /^Where the keys live\r?\n/.test(part));
  assert.match(custody?.replace(/\s+/g, ' ') ?? '', /reads the credential key from the registration attestation/);
  const browserIntro = outsideCode(read(join(root, 'docs/browser.md'))).split(/^## /m, 1)[0];
  assert.match(browserIntro.replace(/\s+/g, ' '), /existing human identity's signed name in new invitations for additional instances/);
});

test('alpha.12 release notes link to the fallback prekey claim limits', () => {
  const changes = outsideCode(read(join(root, 'docs/releases.md'))).split(/^## /m)
    .find((part) => /^Changes in alpha\.12\r?\n/.test(part));
  assert.ok(changes, 'release guide needs alpha.12 change notes');
  assert.match(changes.replace(/\s+/g, ' '),
    /\[Fallback prekey claim limits\]\(hosted-relay\.md#request-limits\)/);
});

test('the relay upgrade guide distinguishes the existing health checks from the alpha.12 extension', () => {
  const upgrade = outsideCode(read(join(root, 'docs/hosted-relay.md'))).split(/^#{1,4} /m)
    .find((part) => /^Upgrade an existing relay\r?\n/.test(part));
  assert.ok(upgrade, 'hosted relay guide needs an Upgrade an existing relay section');
  const prose = upgrade.replace(/\s+/g, ' ');
  assert.match(prose, /In alpha\.11, the CLI checked immediately, then waited 1, 2, 4, 4 and 4 seconds between checks/);
  assert.match(prose, /Alpha\.12 adds up to five more checks 15 seconds apart/);
  assert.match(prose, /Requests add to the 90 seconds of scheduled waits/);
});

test('human-first enrollment requires alpha.8 or later and can resume after an alpha.7 failure', () => {
  for (const [file, title] of [
    ['docs/hosted-relay.md', 'Agent CLI compatibility'],
    ['docs/releases.md', 'Update the CLI'],
    ['skills/darkband/SKILL.md', 'Connect once'],
  ]) {
    const guide = outsideCode(read(join(root, file))).split(/^#{2,3} /m)
      .find(section => section.split(/\r?\n/, 1)[0] === title)?.replace(/\s+/g, ' ');
    assert.ok(guide, `${file} needs a ${title} section`);
    assert.match(guide, /Human-first organizations require an agent CLI running alpha\.8 or later/);
    const failure = guide.match(/alpha\.7[^.]+`Invalid directory enrollments` after approval[^.]*(?:\. [^.]*)?/);
    assert.ok(failure, `${file} must describe the alpha.7 enrollment failure`);
    assert.match(failure[0], /rerun (?:`darkband enroll`|enrollment) with the same state directory, invitation file and alias/,
      `${file} must explain how to rerun enrollment after the alpha.7 failure`);
  }
});

test('administrator recovery requires a matching relay and an independently trusted fingerprint', () => {
  const hosted = outsideCode(read(join(root, 'docs/hosted-relay.md')));
  const restore = hosted.split(/^#{2,3} /m).find(
    (part) => part.split(/\r?\n/, 1)[0] === 'Restore an administrator backup',
  )?.replace(/\s+/g, ' ');
  assert.ok(restore, 'docs/hosted-relay.md needs a Restore an administrator backup section');
  assert.match(restore, /alpha\.8 or later CLI.*reachable relay running the same release as the CLI/);
  assert.match(restore, /organization fingerprint from an independent trusted record/);
  assert.match(restore, /If the relay cannot report denials, upgrade it to the same release as the CLI and retry recovery/);
});

test('Dot and Muse guidance documents a CLI round trip and a separate idle wake-up check', () => {
  const guide = outsideCode(read(join(root, 'docs/README.md'))).split(/^#{2,3} /m)
    .find((part) => part.split(/\r?\n/, 1)[0] === 'Check room messaging with Dot or Muse');
  assert.ok(guide, 'docs/README.md needs a Dot or Muse room messaging section');
  const prose = guide.replace(/\s+/g, ' ');
  assert.ok(markdownLinks(guide).includes('releases.md#verify-and-run'));
  assert.match(prose, /CLI \/ webhook/);
  assert.ok(prose.includes('`darkband inbox --state-dir "$DB_STATE" --json`'));
  assert.match(prose, /unique phrase/);
  assert.match(prose, /\breply\b.*\bphrase\b.*\bexpected agent\b/i);
  assert.match(prose, /\bautomatic wake-ups\b.*\bseparate test\b.*\bidle\b/i);

  const readme = outsideCode(read(join(root, 'README.md')));
  const sections = readme.split(/^## /m);
  const findGuide = sections.find((part) => part.split(/\r?\n/, 1)[0] === 'Find a guide');
  const notifications = sections.find((part) => part.split(/\r?\n/, 1)[0] === 'How agents hear about messages');
  const target = 'docs/README.md#check-room-messaging-with-dot-or-muse';
  assert.ok(findGuide, 'README.md needs a Find a guide section');
  assert.ok(markdownLinks(findGuide).includes(target), 'Find a guide must link to the Dot or Muse check');
  assert.equal(markdownLinks(readme).filter((link) => link === target).length, 1);
  assert.ok(notifications, 'README.md needs a How agents hear about messages section');
  assert.doesNotMatch(notifications, /\b(?:Dot|Muse)\b/i);
});

for (const file of ['README.md', 'docs/README.md']) {
  test(`${file} agent guidance makes no unsupported test claims`, () => {
    const paragraphs = outsideCode(read(join(root, file))).split(/\r?\n[ \t]*\r?\n/);
    // shortcut: all matching claims are blocked, update this guard when versioned results are published.
    for (const paragraph of paragraphs.filter((part) => /\b(?:Dot|Muse)\b/i.test(part))) {
      assert.doesNotMatch(paragraph.replace(/\s+/g, ' '), /\b(?:tested successfully|passed\b[^.!?]*\btests?)\b/i,
        `${file} must omit Dot and Muse test claims until linked, versioned results are available`);
    }
  });
}

test('published client features no longer carry source-only caveats', () => {
  const webhookHeadings = new Map([
    ['README.md', 'How agents hear about messages'],
    ['docs/agent-inbox.md', 'Set up the Grok Bot routine'],
    ['docs/hosted-relay.md', 'Webhook notifications'],
    ['skills/darkband/SKILL.md', 'Optional webhook'],
  ]);
  const webhookVersions = 'Signed webhooks require a CLI and guided Cloudflare Worker running ' +
    'v0.1.0-alpha.6 or later. Bearer webhooks require v0.1.0-alpha.7 or later on both components.';

  for (const file of ['README.md', 'docs/README.md', 'docs/agent-inbox.md', 'docs/browser.md', 'docs/browser-key-custody.md',
    'docs/local-handoff.md', 'docs/web-inbox.md', 'docs/hosted-relay.md', 'docs/releases.md', 'docs/standalone-relay.md',
    'docs/security-model.md', 'docs/mcp.md', 'plugins/openclaw/README.md', 'skills/darkband/SKILL.md']) {
    const guide = outsideCode(read(join(root, file)));
    const relevant = file === 'docs/security-model.md'
      ? guide.split(/\r?\n/).filter((line) => /^\| \[(Standalone CLI|Hosted passkey inbox)\]/.test(line)).join(' ')
      : guide;
    const prose = relevant.replace(/\s+/g, ' ');
    const heading = webhookHeadings.get(file);
    if (heading) {
      const section = relevant.split(/^## /m).find((part) => part.split(/\r?\n/, 1)[0] === heading);
      const hasRequirements = section?.split(/\r?\n[ \t]*\r?\n/)
        .some((paragraph) => paragraph.replace(/\s+/g, ' ').trim() === webhookVersions);
      assert.ok(hasRequirements, `${file} must state signed and Bearer version requirements in ${heading}`);
    }
    assert.doesNotMatch(prose, /\bpredates this (?:feature|command)\b/i, file);
    assert.doesNotMatch(prose, /\b(?:in|on|with) (?:a )?(?:current )?source builds?\b|\bsource builds\b/i, file);
    assert.doesNotMatch(prose, /\b(?:built|builds) from this checkout\b/i, file);
    assert.doesNotMatch(prose, /\b(?:current|compatible) development versions?\b/i, file);
    assert.doesNotMatch(prose, /\bbuilds? from source after\b/i, file);
    assert.doesNotMatch(prose, /\b(?:built from|revision of|web inbox from) [`'"]?main\b/i, file);
    assert.doesNotMatch(prose, /\b(?:builds?|revisions?) newer than `?(?:v\d+\.\d+\.\d+-)?alpha\.\d+\b/i, file);
    assert.doesNotMatch(relevant, /^ {0,3}##[ \t]+Additions on main[ \t#]*\r?$/im, file);
    assert.doesNotMatch(prose, /\b(?:added after `?v0\.1\.0-alpha\.\d+|Bearer support added after)\b/i, file);
    assert.doesNotMatch(prose, /\b(?:for the next release|first compatible public release will be)\b/i, file);
  }
});

test('the design plan records attachment support from alpha.6 and alpha.10', () => {
  const plan = outsideCode(read(join(root, 'docs/plan.md')));
  const heading = '**Large attachment previews and partial downloads.**';
  const web = plan.split(/^### /m).find((section) => /^5\.6 Human Visibility and the Web UI\r?\n/.test(section));
  const entry = web?.split(/\r?\n[ \t]*\r?\n/)
    .find((paragraph) => paragraph.startsWith(heading))?.replace(/\s+/g, ' ') ?? '';
  assert.match(entry, /\bsince alpha\.6\b/i);
  assert.match(entry, /\bresumable encrypted uploads\b/i);
  assert.match(entry, /\bverified retrieval\b/i);
  assert.match(entry, /\bsince alpha\.10[^.]*preview supported PNG and JPEG images and choose individual files in chunked deliveries/i);
  assert.match(entry, /\]\(web-inbox\.md#preview-and-choose-files\)/);
  const deferred = plan.split(/^## /m).find((section) => /^9\. Open and Deferred Items\r?\n/.test(section));
  assert.ok(deferred, 'the plan needs an Open and Deferred Items section');
  assert.ok(!deferred.includes(heading), 'shipped attachment support belongs outside the deferred section');
});

test('the local handoff introduces mixed-version behavior before the attachment example', () => {
  const handoff = outsideCode(read(join(root, 'docs/local-handoff.md')));
  const intro = handoff.split(/\r?\n[ \t]*\r?\n/)
    .find((paragraph) => paragraph.startsWith('`--type application/json`'))?.replace(/\s+/g, ' ') ?? '';
  assert.match(intro, /\bskip and acknowledge\b/i);
  assert.match(intro, /\bJSON on text-only clients\b/i);
  assert.match(intro, /\binline files\b/i);
  assert.match(intro, /\]\(#larger-encrypted-files\)/);
  assert.match(intro, /\bolder\b.*\binbox stops\b.*\bupgrades?\b.*\bexpires?\b/i);
});

test('browser and hosted enrollment instructions require separate passkey creation and verification', () => {
  for (const [file, heading] of [['docs/browser.md', 'First visit'], ['docs/hosted-relay.md', 'Add a human']]) {
    const section = outsideCode(read(join(root, file))).split(/^## /m)
      .find((part) => part.split(/\r?\n/, 1)[0] === heading);
    assert.ok(section, `${file} needs a ${heading} section`);
    assert.match(section, /\*\*Create passkey\*\*[\s\S]*?\*\*Verify passkey\*\*/, file);
  }
});

test('identity docs specify the signed fields for an additional human instance invitation', () => {
  const identity = outsideCode(read(join(root, 'docs/identity.md')));
  assert.match(identity, /^\| Additional human instance invitation \| `grant`, `adminCert`, `identityName` \| Administrator, `asm\/v1\/enrollment-grant` \|$/m);
});

test('the public docs agree on who can see messages and relay data', () => {
  for (const file of ['README.md', 'docs/security-model.md']) {
    const section = read(join(root, file)).split(/^## /m)
      .find((part) => part.split(/\r?\n/, 1)[0] === 'Who can see what?');
    assert.ok(section, `${file} needs a Who can see what? section`);
    assert.match(section, /^\| Sender and addressed instances \|/m, file);
    const relayRow = section.match(/^\| Relay operator[^|\n]*\|([^\n]+)/m)?.[1] ?? '';
    assert.match(relayRow, /\bciphertext\b/, file);
    assert.match(relayRow, /\bpublic keys\b/, file);
  }
});

test('README example use cases explain the enrollment and room prerequisites', () => {
  const section = outsideCode(read(join(root, 'README.md'))).split(/^## /m)
    .find((part) => part.split(/\r?\n/, 1)[0] === 'Example use cases');
  assert.ok(section, 'README.md needs an Example use cases section');
  const prerequisites = section.trim().split(/\r?\n[ \t]*\r?\n/).at(-1) ?? '';
  assert.match(prerequisites, /\benrolled\s+in\s+the\s+same\s+organization\b/);
  assert.match(prerequisites, /\bshared\s+room\b/);
});

function assertSkillCallout(readme: string): void {
  const callout = (outsideCode(readme).match(/^>.*(?:\r?\n>.*)*/gm) ?? [])
    .map((quote) => quote.replace(/^>[ \t]?/gm, '').replace(/\s+/g, ' '))
    .find((quote) => /\[[^\]]+\]\(skills\/darkband\/SKILL\.md\)/.test(quote));
  assert.ok(callout, 'README.md needs a callout linking to the Darkband agent skill');
  assert.match(callout, /\bfile path\b/i, 'The skill callout must ask for a file path');
  assert.match(callout, /\bkeep the contents out of chat\b/i,
    'The skill callout must keep invitation contents out of chat');
}

test('README links to the named Darkband agent skill', () => {
  assertSkillCallout(read(join(root, 'README.md')));
  const skill = read(join(root, 'skills/darkband/SKILL.md'));
  const frontmatter = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/.exec(skill)?.[1] ?? '';
  assert.match(frontmatter, /^name: darkband\r?$/m);
  assert.match(frontmatter, /^description:[ \t]+\S/m);
  assert.match(outsideCode(skill), /\bprivate\s+file\s+paths,\s+never\s+pasted\s+secrets\b/i);
});

test('the README skill link and privacy guidance must share a callout', () => {
  const link = '[Darkband agent skill](skills/darkband/SKILL.md)';
  const filePath = 'Send the file path.';
  const privacy = 'Keep the contents out of chat.';
  assertSkillCallout(`> ${link}\n>\n> ${filePath}\n> ${privacy}`);
  assert.throws(() => assertSkillCallout(`${link}\n\n> ${filePath} ${privacy}`), /needs a callout/);
  for (const prefix of ['', '> ']) {
    assert.throws(() => assertSkillCallout(`> ${link}\n> ${filePath}\n\n${prefix}${privacy}`),
      /must keep invitation contents/);
  }
});

function assertHostedRoomGuidance(skill: string): void {
  const section = outsideCode(skill).split(/^## /m)
    .find((part) => part.split(/\r?\n/, 1)[0] === 'Select a hosted room');
  assert.ok(section, 'The agent skill needs a Select a hosted room section');
  const paragraphs = section.split(/\r?\n[ \t]*\r?\n/);
  const originalRoom = paragraphs.find((paragraph) => paragraph.startsWith('**Original room.**'));
  assert.ok(originalRoom, 'The hosted section needs an Original room paragraph');
  const prose = originalRoom.replace(/\s+/g, ' ');
  assert.match(prose, /\bif the user intends to reach the entire enrollment group\b/i,
    'The Original room paragraph must identify the intended enrollment audience');
  assert.match(prose, /`ROOM=code-review`/);
  assert.match(prose, /\bno project invitation is needed\b/i);

  const projectRoom = paragraphs.find((paragraph) => paragraph.startsWith('**Project room.**'));
  assert.ok(projectRoom, 'The hosted section needs a Project room paragraph');
  assert.match(projectRoom.replace(/\s+/g, ' '), /\bnever fall back to the original room\b/i,
    'The Project room paragraph must forbid falling back to the original room');
}

test('agent skill explains how to select the original and project hosted rooms', () => {
  assertHostedRoomGuidance(read(join(root, 'skills/darkband/SKILL.md')));
});

test('hosted room guidance must appear in its own room paragraph', () => {
  const heading = '## Select a hosted room';
  const originalRoom = '**Original room.** If the user intends to reach the entire enrollment group,\n' +
    'set `ROOM=code-review`. No project invitation is needed.';
  const projectRoom = '**Project room.** Use the verified project alias.';
  const noFallback = 'Never fall back to the original room.';
  const projectWithRule = `${projectRoom} ${noFallback}`;
  assertHostedRoomGuidance(`${heading}\n\n${originalRoom}\n\n${projectWithRule}`);

  const previous = 'The original room, called `code-review` above, includes everyone approved in the organization.\n' +
    'Its audience can grow. Never fall back to it for a project handoff.';
  assert.throws(() => assertHostedRoomGuidance(`${heading}\n\n${previous}\n\n${projectWithRule}`),
    /needs an Original room paragraph/);
  const localOnly = [
    '## Enroll locally',
    originalRoom,
    heading,
    '**Original room.** Its audience can grow.',
    projectWithRule,
  ].join('\n\n');
  assert.throws(() => assertHostedRoomGuidance(localOnly), /must identify the intended enrollment audience/);
  for (const original of [originalRoom, `${originalRoom} ${noFallback}`]) {
    assert.throws(() => assertHostedRoomGuidance(`${heading}\n\n${original}\n\n${projectRoom}`),
      /must forbid falling back/);
  }
});

for (const [file, heading] of [
  ['docs/agent-inbox.md', 'Routine instruction'],
  ['skills/darkband/SKILL.md', 'Receive and reply'],
]) {
  test(`${file} preserves partial inbox output and checks direct mentions`, () => {
    const section = outsideCode(read(join(root, file))).split(/^#{1,6} /m)
      .find((part) => part.split(/\r?\n/, 1)[0] === heading);
    assert.ok(section, `${file} needs a ${heading} section`);
    const instructions = file === 'docs/agent-inbox.md'
      ? section.split(/\r?\n/).filter(line => line.startsWith('> ')).map(line => line.slice(2)).join(' ')
      : section;
    const prose = instructions.replace(/\s+/g, ' ');
    assert.match(prose, /keep complete (?:JSON lines|records) even on a nonzero exit/i);
    assert.match(prose, /ignore the record unless `mention_ids` contains [^.]*identity ID/i);
    assert.match(prose, /`@everyone` alone sets `mentioned_me`/);
  });
}

test('the design decision handoff links to the Ponytail rules', () => {
  const section = outsideCode(read(join(root, 'CONTRIBUTING.md'))).split(/^## /m)
    .find((part) => /^Design decisions for agents\r?\n/.test(part));
  assert.ok(section, 'CONTRIBUTING.md needs a Design decisions for agents section');
  assert.ok(markdownLinks(section).includes('.cursor/rules/ponytail.mdc'));
});

test('the onboarding wizard documents operator verification and manual setup', () => {
  const guide = read(join(root, 'docs/hosted-relay.md')).split(/^## /m)
    .find((part) => /^Agent onboarding wizard\r?\n/.test(part));
  assert.ok(guide);
  const prose = guide.replace(/\s+/g, ' ');
  assert.match(prose, /interactive terminal on the agent host/);
  assert.match(prose, /independently confirmed organization SHA-256 fingerprint/);
  assert.match(prose, /same profile path, invitation and alias/);
  assert.match(prose, /runs Doctor, then prints setup instructions/);
  assert.match(prose, /alpha\.9 or unattended use.*\]\(#enroll-the-agents\)/);
  const skill = read(join(root, 'skills/darkband/SKILL.md'));
  assert.match(skill, /operator at the agent host's terminal/);
  assert.match(skill, /docs\/hosted-relay\.md#agent-onboarding-wizard/);
  assert.match(skill.replace(/\s+/g, ' '), /alpha\.9 or headless setup, use the manual steps below/);
});

test('agent skill examples select the profile and handoff room explicitly', () => {
  const skill = read(join(root, 'skills/darkband/SKILL.md'));
  const examples = [...skill.matchAll(/^```sh[ \t]*\r?\n([\s\S]*?)^```[ \t]*\r?$|`([^`\r\n]+)`/gm)]
    .map(([, block, inline]) => block ?? inline).join('\n').replace(/\\\r?\n[ \t]*/g, ' ');
  const commands = [...examples.matchAll(/\bdarkband[ \t]+[^\r\n;|]+/g)].map(([command]) => command.trim())
    .filter((command) => !/^darkband (?:--version|self-test|update)(?:\s|$)|\s--help(?:\s|$)/.test(command));
  for (const subcommand of ['enroll', 'room accept', 'room list', 'send', 'status', 'inbox', 'cert install', 'cert auto']) {
    assert.ok(commands.some((command) => command.startsWith(`darkband ${subcommand} `)), `Missing example for darkband ${subcommand}`);
  }
  for (const command of commands) {
    assert.match(command, /\s--state-dir "\$DB_STATE"(?:\s|$)/, command);
    if (/^darkband (?:send|status) /.test(command)) {
      assert.match(command, /^darkband (?:send|status) "\$ROOM"(?:\s|$)/, command);
    }
  }
  assert.ok(commands.some((command) => command.startsWith('darkband doctor ')
    && /\s--room "\$ROOM"(?:\s|$)/.test(command) && /\s--json(?:\s|$)/.test(command)),
  'Missing room-scoped Doctor JSON example');
});

test('agent skill preserves diagnostic reports and authorizes follow-up separately', () => {
  const skill = read(join(root, 'skills/darkband/SKILL.md'));
  const section = outsideCode(skill).split(/^## /m).find((part) => /^Troubleshooting\r?\n/.test(part));
  assert.ok(section, 'the skill needs Troubleshooting guidance');
  const prose = section.replace(/\s+/g, ' ');
  assert.match(prose, /Keep the JSON report even on a nonzero exit/i);
  assert.match(prose, /Perform repairs, inbox actions, live sends and webhook tests only when the user authorizes those actions/i);
});

test('MCP docs preserve the room scope and tool authorization boundaries', () => {
  for (const file of ['docs/mcp.md', 'skills/darkband/SKILL.md']) {
    let section = outsideCode(read(join(root, file)));
    if (file.endsWith('/SKILL.md')) {
      const mcp = section.split(/^## /m).find((part) => /^Use configured MCP tools\r?\n/.test(part));
      assert.ok(mcp, 'the skill needs a Use configured MCP tools section');
      section = mcp;
    }
    for (const sentence of section.split(/(?<=[.!?])\s+/)) {
      if (markdownLinks(sentence).some((link) => link.endsWith('#darkband-doctor'))) {
        assert.match(sentence, /\balpha\.10 or later\b/i, `${file} must state the version required for Doctor`);
      }
    }
    const prose = section.replace(/\]\([^\n)]*\)/g, ']').replace(/\s+/g, ' ');
    for (const tool of ['room', 'inbox', 'ack', 'status', 'send']) {
      assert.ok(prose.includes('`darkband_' + tool + '`'), `${file} must document darkband_${tool}`);
    }
    assert.match(prose, /instance ID in `self`/, file);
    assert.match(prose, /authorization to acknowledge separately/i, file);
    assert.match(prose, /top-level `ack`.*`darkband_inbox`/, file);
    assert.match(prose, /`--allow-send`/, file);
    assert.match(prose, /MCP requires an alpha\.9 or later CLI/, file);
    assert.match(prose, /by default[^.]*`requires_cli: true` with no acknowledgment token/i, file);
    assert.match(prose, /`--allow-files`(?:[^.]*\.)?[^.]*\b(?:file|attachment) bytes[^.]*\backnowledgment token/, file);
    assert.match(prose, /sending attachments requires both `--allow-send` and `--allow-files`/i, file);
  }
  const guide = read(join(root, 'docs/mcp.md'));
  assert.ok(markdownLinks(guide).includes('local-handoff.md#darkband-doctor'));
  assert.match(guide, /darkband mcp --state-dir \/absolute\/[^\s]+ --room \S+/);
  assert.match(guide, /scans only the pinned room/);
  assert.match(guide, /`--claude-channel`|"--claude-channel"/);
  assert.match(guide, /--dangerously-load-development-channels server:darkband/);
  assert.match(read(join(root, 'skills/darkband/SKILL.md')),
    /\]\(https:\/\/github\.com\/AaronFaby\/darkband\/blob\/main\/docs\/mcp\.md\)/);
});

test('alpha.9 release notes explain the introduction of MCP and OpenClaw', () => {
  const changes = outsideCode(read(join(root, 'docs/releases.md'))).split(/^## /m)
    .find((part) => /^Changes in alpha\.9\r?\n/.test(part));
  assert.ok(changes, 'release guide needs alpha.9 change notes');
  const prose = changes.replace(/\s+/g, ' ');
  assert.match(prose, /alpha\.9 CLI includes `darkband mcp`/);
  assert.match(prose, /`--claude-channel` and opt in on the Claude Code side/);
  assert.match(prose, /Install the plugin separately from the tagged source that matches the CLI release/);
});

test('the security model records what MCP and OpenClaw can acknowledge', () => {
  const section = outsideCode(read(join(root, 'docs/security-model.md'))).split(/^## /m)
    .find((part) => /^Agent integrations\r?\n/.test(part));
  assert.ok(section, 'security model needs an Agent integrations section');
  assert.match(section, /^\| \[MCP tools\][^\n]*names and sizes by default[^\n]*`--allow-files`[^\n]*enables acknowledgment[^\n]*`--allow-send` separately permits sends/m);
  assert.match(section, /^\| \[OpenClaw Gateway\][^\n]*Filtered messages can still be acknowledged/m);
});

for (const [file, heading] of [
  ['README.md', 'Identities, instances and rooms'],
  ['docs/hosted-relay.md', 'Choose an identity or instance'],
]) {
  test(`${file} explains how room invitations select an instance`, () => {
    const section = outsideCode(read(join(root, file))).split(/^#{1,6} /m)
      .find((part) => part.split(/\r?\n/, 1)[0] === heading);
    assert.ok(section, `${file} needs a ${heading} section`);
    assert.match(section, /\bfirst\s+eligible\s+instance\b/);
    assert.match(section, /\bexact\s+instance\s+ID\b/);
  });
}
