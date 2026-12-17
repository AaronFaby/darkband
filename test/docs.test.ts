import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync, realpathSync } from 'node:fs';
import { isAbsolute, join, relative, sep } from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = join(import.meta.dirname, '..');
const read = (file: string) => readFileSync(file, 'utf8');
const ignoredDirectories = ['.git', 'node_modules', '.venv', 'dist', '.wrangler', '.cloudflare', 'invites', 'grants'];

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
    const slug = heading.replace(/[ \t]+#+[ \t]*$/, '').trim().toLowerCase()
      .replace(/[^\p{L}\p{M}\p{N}_ -]/gu, '').replaceAll(' ', '-');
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

function brokenLinks(file: string, markdown: string): string[] {
  const errors: string[] = [];
  const prose = outsideCode(markdown).replace(/(`+)[^\n]*?\1/g, '');
  // shortcut: inline links and quoted image sources cover these docs, extend if new link forms are added.
  const links = /\]\((?:<([^>\n]+)>|([^\s)]+))(?:[ \t]+["'][^\n]*?["'])?\)|<img\b[^>]*?\s+src=["']([^"']+)["']/gi;
  for (const [, angled, inline, image] of prose.matchAll(links)) {
    const link = angled ?? inline ?? image;
    if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(link)) continue;
    const url = new URL(link, pathToFileURL(file));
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
        !headingIds(target === file ? markdown : read(target)).has(fragment)) {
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

test('README links to the named Darkband agent skill', () => {
  const readme = outsideCode(read(join(root, 'README.md')));
  const callout = (readme.match(/^>.*(?:\r?\n>.*)*/gm) ?? [])
    .map((quote) => quote.replace(/^>[ \t]?/gm, '').replace(/\s+/g, ' '))
    .find((quote) => /\[[^\]]+\]\(skills\/darkband\/SKILL\.md\)/.test(quote));
  assert.ok(callout, 'README.md needs a callout linking to the Darkband agent skill');
  assert.match(callout, /\bfile path\b/i);
  assert.match(callout, /\bkeep the contents out of chat\b/i);
  const skill = read(join(root, 'skills/darkband/SKILL.md'));
  const frontmatter = /^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/.exec(skill)?.[1] ?? '';
  assert.match(frontmatter, /^name: darkband\r?$/m);
  assert.match(frontmatter, /^description:[ \t]+\S/m);
  assert.match(outsideCode(skill), /\bprivate\s+file\s+paths,\s+never\s+pasted\s+secrets\b/i);
});

test('agent skill explains how to use the original hosted room', () => {
  const section = outsideCode(read(join(root, 'skills/darkband/SKILL.md'))).split(/^## /m)
    .find((part) => part.split(/\r?\n/, 1)[0] === 'Select a hosted room');
  assert.ok(section, 'The agent skill needs a Select a hosted room section');
  const originalRoom = section.split(/\r?\n[ \t]*\r?\n/)
    .find((paragraph) => paragraph.startsWith('**Original room.**'));
  assert.ok(originalRoom, 'The hosted section needs an Original room paragraph');
  const prose = originalRoom.replace(/\s+/g, ' ');
  assert.match(prose, /\bif the user intends to reach the entire enrollment group\b/i);
  assert.match(prose, /`ROOM=code-review`/);
  assert.match(prose, /\bno project invitation is needed\b/i);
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
