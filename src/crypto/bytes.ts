const typedArrayPrototype: object = Object.getPrototypeOf(Uint8Array.prototype);

export function isBytes(value: unknown, length?: number): value is Uint8Array {
  // The intrinsic checks the actual typed-array brand across realms.
  return Reflect.get(typedArrayPrototype, Symbol.toStringTag, value) === 'Uint8Array'
    && (length === undefined || Reflect.get(typedArrayPrototype, 'byteLength', value) === length);
}

export function requireBytes(value: Uint8Array, length: number | undefined, name: string): void {
  if (!isBytes(value, length)) {
    const size = length === undefined ? '' : `${length}-byte `;
    throw new TypeError(`${name} must be a ${size}Uint8Array`);
  }
}
