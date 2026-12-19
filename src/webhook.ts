// DNS resolution and IP-range enforcement must also happen at the outbound edge.
export function webhookURL(input: unknown, relay: string): URL {
  if (typeof input === 'string' && input.length <= 2048 && URL.canParse(input)) {
    const url = new URL(input);
    const host = url.hostname;
    if (url.protocol === 'https:' && url.origin !== relay && !url.port && !url.username && !url.password
      && !/[?#]/.test(input) && (input === url.href || input === url.origin)
      && host.length <= 253 && /\.[a-z]+$/.test(host)
      && host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
      && !/\.(?:localhost|local|internal|home|lan|invalid|test|example|arpa|onion)$/.test(host)) return url;
  }
  throw new Error('Use a public HTTPS webhook URL on port 443 without credentials, query or fragment');
}
