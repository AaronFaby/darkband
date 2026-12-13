import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";

export async function python(operation, input = {}) {
  const script = fileURLToPath(new URL("../interop.py", import.meta.url));
  try {
    const body = JSON.stringify(input);
    const options = {
      encoding: "utf8",
      env: {
        ...process.env,
        PYTHONPATH: fileURLToPath(new URL("../../python", import.meta.url)),
        PYTHONDONTWRITEBYTECODE: "1",
      },
      timeout: 30_000,
    };
    const stdout = await new Promise((resolve, reject) => {
      const child = execFile(process.env.PYTHON || "python3", [script, operation], options,
        (error, output) => error ? reject(error) : resolve(output));
      child.stdin.once("error", reject);
      child.stdin.end(body);
    });
    return JSON.parse(stdout);
  } catch (error) {
    // Child process and JSON errors can include the captured key material.
    const status = error.code ?? (error.killed ? "timeout" : error.signal ?? error.name);
    throw new Error(`Python interoperability ${operation} failed (${status})`);
  }
}
