import { spawn } from 'node:child_process';
import { isAbsolute } from 'node:path';

const PROTOCOL = '2025-11-25';
const NOTICE = 'Darkband inbox activity. Use darkband_inbox only if authorized.';
const FRAME_LIMIT = 36 * 1024 * 1024; // 25 MiB of base64url-encoded attachments plus JSON overhead.
const REQUEST_LIMIT = 2 * 1024 * 1024;
const REQUEST_TIMEOUT = 60_000;
const FILE_REQUEST_TIMEOUT = 300_000;
const tools = ['darkband_room', 'darkband_inbox', 'darkband_ack', 'darkband_status'];
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const absolutePath = value => typeof value === 'string' && isAbsolute(value) && !value.includes('\0');

export async function connectDarkband({ binary, stateDir, room, allowSend = false, allowFiles = false }, signal) {
  if (!absolutePath(binary) || !absolutePath(stateDir) || typeof room !== 'string'
    || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(room)
    || typeof allowSend !== 'boolean' || typeof allowFiles !== 'boolean') {
    throw new Error('Invalid Darkband MCP configuration');
  }
  if (signal?.aborted) throw new Error('Darkband MCP connection aborted');

  const args = ['mcp', '--state-dir', stateDir, '--room', room, '--claude-channel'];
  if (allowSend) args.push('--allow-send');
  if (allowFiles) args.push('--allow-files');
  const env = {};
  for (const name of ['PATH', 'HOME', 'TMPDIR']) {
    if (process.env[name] !== undefined) env[name] = process.env[name];
  }
  let child;
  try { child = spawn(binary, args, { env, shell: false, stdio: ['pipe', 'pipe', 'ignore'] }); }
  catch { throw new Error('Darkband MCP process failed'); }
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const pending = new Map();
  const fragments = [];
  let size = 0;
  let nextID = 0;
  let failure;
  let exited = false;
  let termination;
  let kill;
  let initialized = false;
  let notified = false;
  let waiter;

  const closed = new Promise(resolve => child.once('close', () => {
    exited = true;
    clearTimeout(termination);
    clearTimeout(kill);
    stop('Darkband MCP process closed');
    resolve();
  }));

  function abort() {
    stop('Darkband MCP connection aborted');
  }

  function stop(message) {
    if (failure) return failure;
    failure = new Error(message);
    signal?.removeEventListener('abort', abort);
    for (const { reject, timer } of pending.values()) {
      clearTimeout(timer);
      reject(failure);
    }
    pending.clear();
    fragments.length = 0;
    waiter?.reject(failure);
    waiter = undefined;
    child.stdin.destroy();
    child.stdout.destroy();
    if (!exited) {
      // Let EOF release the profile lock before forcing a stalled server to exit.
      termination = setTimeout(() => child.kill('SIGTERM'), 1000).unref();
      kill = setTimeout(() => child.kill('SIGKILL'), 2000).unref();
    }
    return failure;
  }

  function receive(frame) {
    const message = JSON.parse(decoder.decode(frame));
    if (!isObject(message) || message.jsonrpc !== '2.0') throw new Error();
    if (!Object.hasOwn(message, 'id')) {
      if (typeof message.method !== 'string') throw new Error();
      if (initialized && message.method === 'notifications/claude/channel' && Object.keys(message).length === 3
        && isObject(message.params) && Object.keys(message.params).length === 1 && message.params.content === NOTICE) {
        if (waiter) {
          waiter.resolve();
          waiter = undefined;
        } else {
          notified = true;
        }
      }
      return;
    }
    const request = pending.get(message.id);
    const hasResult = Object.hasOwn(message, 'result');
    if (!request || Object.hasOwn(message, 'method') || hasResult === Object.hasOwn(message, 'error')
      || (!hasResult && (!isObject(message.error) || !Number.isInteger(message.error.code) || typeof message.error.message !== 'string'))) {
      throw new Error();
    }
    clearTimeout(request.timer);
    pending.delete(message.id);
    if (hasResult) request.resolve(message.result);
    else request.reject(new Error('Darkband MCP request failed'));
  }

  child.stdout.on('data', chunk => {
    try {
      let start = 0;
      while (!failure && start < chunk.length) {
        const newline = chunk.indexOf(10, start);
        const end = newline === -1 ? chunk.length : newline;
        size += end - start;
        if (size > FRAME_LIMIT) {
          stop('Darkband MCP response exceeds the frame limit');
          return;
        }
        if (end > start) fragments.push(chunk.subarray(start, end));
        if (newline === -1) return;
        const frame = fragments.length === 1 ? fragments[0] : Buffer.concat(fragments, size);
        fragments.length = 0;
        size = 0;
        receive(frame);
        start = end + 1;
      }
    } catch {
      stop('Invalid Darkband MCP response');
    }
  });
  child.stdout.on('end', () => stop('Darkband MCP output closed'));
  child.stdout.on('error', () => stop('Darkband MCP output failed'));
  child.stdin.on('error', () => stop('Darkband MCP input failed'));
  child.on('error', () => stop('Darkband MCP process failed'));
  signal?.addEventListener('abort', abort, { once: true });

  function encode(message) {
    let frame;
    try { frame = JSON.stringify({ jsonrpc: '2.0', ...message }) + '\n'; }
    catch { throw new Error('Invalid Darkband MCP arguments'); }
    if (Buffer.byteLength(frame) - 1 > (allowSend && allowFiles ? FRAME_LIMIT : REQUEST_LIMIT)) {
      throw new Error('Darkband MCP request exceeds the frame limit');
    }
    return frame;
  }

  function write(frame) {
    try {
      child.stdin.write(frame, error => { if (error) stop('Darkband MCP input failed'); });
    } catch {
      stop('Darkband MCP input failed');
    }
  }

  async function request(method, params) {
    if (failure) throw failure;
    const id = ++nextID;
    const frame = encode({ id, method, params });
    if (failure) throw failure;
    const timeout = method === 'tools/call' && allowFiles ? FILE_REQUEST_TIMEOUT : REQUEST_TIMEOUT;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => stop('Darkband MCP request timed out'), timeout).unref();
      pending.set(id, { resolve, reject, timer });
      write(frame);
    });
  }

  let supportsReplies = false;
  const permittedTools = allowSend ? [...tools, 'darkband_send'] : tools;
  try {
    const info = await request('initialize', {
      protocolVersion: PROTOCOL, capabilities: {}, clientInfo: { name: 'darkband-openclaw', version: '0.1.0' },
    });
    if (info?.protocolVersion !== PROTOCOL || info.serverInfo?.name !== 'darkband'
      || !isObject(info.capabilities?.tools) || !isObject(info.capabilities?.experimental?.['claude/channel'])) {
      throw stop('Incompatible Darkband MCP server');
    }
    if (failure) throw failure;
    initialized = true;
    write(encode({ method: 'notifications/initialized' }));
    const listed = await request('tools/list', {});
    if (!Array.isArray(listed?.tools) || listed.tools.length !== permittedTools.length
      || !permittedTools.every(name => listed.tools.some(tool => tool?.name === name))) {
      throw stop('Unexpected Darkband MCP tools');
    }
    supportsReplies = Boolean(listed.tools.find(tool => tool?.name === 'darkband_send')?.inputSchema?.properties?.reply_to);
    if (failure) throw failure;
  } catch (error) {
    stop('Darkband MCP initialization failed');
    await closed;
    throw error;
  }

  return {
    supportsReplies,
    async call(name, args = {}) {
      if (failure) throw failure;
      if (!permittedTools.includes(name) || !isObject(args)) throw new Error('Invalid Darkband MCP tool or arguments');
      const result = await request('tools/call', { name, arguments: args });
      if (failure) throw failure;
      if (result?.isError === true) throw new Error('Darkband MCP tool failed');
      const content = result?.content;
      if (!isObject(result) || (result.isError !== undefined && result.isError !== false)
        || !Array.isArray(content) || content.length !== 1 || content[0]?.type !== 'text' || typeof content[0].text !== 'string') {
        throw stop('Invalid Darkband MCP tool response');
      }
      try { return JSON.parse(content[0].text); }
      catch { throw stop('Invalid Darkband MCP tool response'); }
    },
    async wait() {
      if (failure) throw failure;
      if (notified) {
        notified = false;
        return;
      }
      waiter ??= Promise.withResolvers();
      await waiter.promise;
      if (failure) throw failure;
    },
    close() {
      stop('Darkband MCP connection closed');
      return closed;
    },
  };
}
