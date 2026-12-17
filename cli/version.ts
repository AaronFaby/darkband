declare const DARKBAND_BUILD_VERSION: string;

export const version = typeof DARKBAND_BUILD_VERSION === 'undefined' ? 'dev' : DARKBAND_BUILD_VERSION;
export const compatibility = 1;

export function isReleaseVersion(value: string): boolean {
  if (value.length > 100) return false;
  const match = /^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/.exec(value);
  return match !== null && !match[1]?.split('.').some((part) => /^0\d+$/.test(part));
}

function compareIdentifier(left: string, right: string): number {
  if (left === right) return 0;
  const leftNumeric = /^\d+$/.test(left);
  const rightNumeric = /^\d+$/.test(right);
  if (leftNumeric !== rightNumeric) return leftNumeric ? -1 : 1;
  if (leftNumeric && left.length !== right.length) return left.length - right.length;
  return left < right ? -1 : 1;
}

export function compareReleaseVersions(left: string, right: string): number {
  const [leftCore, leftPrerelease] = left.slice(1).split(/-(.+)/);
  const [rightCore, rightPrerelease] = right.slice(1).split(/-(.+)/);
  const leftNumbers = leftCore.split('.');
  const rightNumbers = rightCore.split('.');
  for (let i = 0; i < leftNumbers.length; i++) {
    const difference = compareIdentifier(leftNumbers[i], rightNumbers[i]);
    if (difference) return difference;
  }
  if (!leftPrerelease || !rightPrerelease) return Number(!leftPrerelease) - Number(!rightPrerelease);
  const leftParts = leftPrerelease.split('.');
  const rightParts = rightPrerelease.split('.');
  for (let i = 0; i < Math.min(leftParts.length, rightParts.length); i++) {
    const difference = compareIdentifier(leftParts[i], rightParts[i]);
    if (difference) return difference;
  }
  return leftParts.length - rightParts.length;
}
