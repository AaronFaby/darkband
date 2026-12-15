import { Receiver } from '../../src/crypto/pairwise.ts';

const boundary = new URL(import.meta.url).searchParams.get('at');
const crash = () => process.kill(process.pid, 'SIGKILL');

if (boundary === 'recovery') {
  Receiver.prototype.openPayload = () => { throw new Error('Inbox recovery attempted to decrypt an envelope'); };
} else if (boundary === 'stdout') {
  const write = process.stdout.write;
  process.stdout.write = function (line, callback) {
    if (typeof line !== 'string' || !line.endsWith('\n') || typeof callback !== 'function') {
      return write.apply(this, arguments);
    }
    return write.call(this, line, (error) => {
      if (error) callback(error);
      else crash();
    });
  };
} else {
  const fetchRelay = globalThis.fetch;
  globalThis.fetch = (url, init) => {
    if (new URL(url).pathname.endsWith(`/${boundary}`)) {
      crash();
      return new Promise(() => {});
    }
    return fetchRelay(url, init);
  };
}
