import { decode } from "../src/local.ts";

export class HttpError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
  }
}

export function require(condition, status, code) {
  if (!condition) throw new HttpError(status, code);
}

export async function verified(check, status, code) {
  try {
    return await check();
  } catch {
    throw new HttpError(status, code);
  }
}

export function json(text) {
  require(typeof text === "string", 400, "invalid_request");
  try {
    return JSON.parse(text);
  } catch {
    throw new HttpError(400, "invalid_json");
  }
}

export function decodeInput(value, length) {
  try {
    return decode(value, length);
  } catch {
    throw new HttpError(400, "invalid_encoding");
  }
}
