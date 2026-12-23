// Only the child CLI in the disposable browser test uses pipe-backed terminal input.
Object.defineProperty(process.stderr, 'isTTY', { value: true });
Object.defineProperty(process.stdin, 'isTTY', { value: true });
process.stdin.setRawMode = enabled => { process.stdin.isRaw = enabled; };
