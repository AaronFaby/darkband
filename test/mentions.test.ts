import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { mentionFields } from '../src/mentions.ts';
// @ts-expect-error Shared CLI fixture.
import { alias, cli, fixture, successful } from './fixtures/send.mjs';

test('CLI mention parsing and web highlighting use the same token pattern', () => {
  const cliSource = readFileSync(new URL('../src/mentions.ts', import.meta.url), 'utf8');
  const webSource = readFileSync(new URL('../web/app.js', import.meta.url), 'utf8');
  const cliPattern = cliSource.match(/payload\.body\.matchAll\((\/.+\/[a-z]*)\)/)?.[1];
  const webPattern = webSource.match(/^const mentionPattern = (\/.+\/[a-z]*);$/m)?.[1];
  assert.ok(cliPattern && webPattern, 'Expected a token pattern literal in each source file');
  assert.equal(webPattern, cliPattern);
});

test('mention tokens match whole verified names in plain text and never trust JSON metadata', async t => {
  const [author, reviewer] = await fixture(t);
  const read = (body: string) => mentionFields(reviewer.context, { type: 'text/plain', body }, 1);
  assert.deepEqual(read('mail@reviewer @@reviewer @reviewer-bot @Reviewer @reviewer_2 @revieweré @unknown'), {});
  assert.deepEqual(read('(@reviewer), @reviewer! @everyone.'), {
    mentions: ['reviewer', 'everyone'], mention_ids: [reviewer.context.enrollment.proof.grant.agentId], mentioned_me: true,
  });
  assert.deepEqual(read('@author'), {
    mentions: ['author'], mention_ids: [author.context.enrollment.proof.grant.agentId], mentioned_me: false,
  });
  assert.deepEqual(mentionFields(reviewer.context, { type: 'application/json', body: {
    mentions: ['reviewer'], mentioned_me: true, text: '@everyone',
  } }, 1), {});
});

test('CLI mentions bind retries, filter output and query retained incoming mentions without consuming', { timeout: 60_000 }, async t => {
  const [author, reviewer] = await fixture(t);
  const send = (args: string[], body: string) => cli(author.state, ['send', alias, '--json', ...args], body);
  const read = async (...args: string[]) => successful(await cli(reviewer.state, args)).split('\n').filter(Boolean)
    .map((line: string) => JSON.parse(line));
  const id = reviewer.context.enrollment.proof.grant.agentId;
  const tags = ['--mention', 'reviewer', '--mention', 'everyone'];
  const first = ['--request-id', 'one'];
  assert.match((await send([...first, '--mention', 'absent'], 'hello')).stderr, /eligible recipient/);
  assert.match((await send([...first, ...tags, '--type', 'application/json'], '{}')).stderr, /text\/plain/);
  const receipt = successful(await send([...first, ...tags], 'hello'));
  assert.equal(successful(await send(['--retry', 'one', ...tags], 'hello')), receipt);
  assert.match((await send(['--retry', 'one', '--mention', 'reviewer'], 'hello')).stderr, /changed/);
  assert.match((await send(['--retry', 'one'], '@reviewer @everyone hello')).stderr, /changed/);
  successful(await send(['--request-id', 'two'], 'ordinary message'));
  successful(await send(['--request-id', 'three'], '@author self'));
  successful(await send(['--request-id', 'four'], '@everyone release'));
  assert.deepEqual(await read('mentions'), []);
  const records = await read('inbox', '--json', '--mentions-only');
  assert.deepEqual(records.map((r: { body: string }) => r.body), ['@reviewer @everyone hello', '@everyone release']);
  assert.deepEqual(records[0].mention_ids, [id]);
  assert.deepEqual(records[0].mentions, ['reviewer', 'everyone']);
  assert.equal(records[0].mentioned_me, true);
  assert.deepEqual(records[1].mention_ids, []);
  assert.deepEqual(await read('inbox'), []);
  const history = await read('history', alias);
  assert.equal(history.length, 4);
  assert.equal(Object.hasOwn(history[1], 'mentions'), false);
  assert.equal(history[2].mentioned_me, false);
  const mentions = await read('mentions');
  assert.deepEqual(mentions, [history[0], history[3]]);
  assert.deepEqual(await read('mentions', alias), mentions);
  assert.equal(successful(await cli(author.state, ['mentions'])), '');
  await read('history', '--retention', 'off');
  assert.deepEqual(await read('mentions'), []);
});
