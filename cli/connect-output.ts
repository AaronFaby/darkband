export const clients = ['Codex', 'Claude Code', 'Grok Build', 'OpenClaw', 'CLI / webhook'] as const;

const guide = 'https://github.com/AaronFaby/darkband/blob/main';
const oneReader = 'Use one inbox reader per profile. Close any other reader using this profile before starting.';
const reviewRoom = 'Use darkband_room to verify the room and its audience. Keep tool approvals enabled in the client.';
const mcpAccess = 'The client can read and acknowledge deliveries. Decrypted message content may reach its model provider. Use a client and provider approved for the room.';
const onDemand = 'Standard MCP tools run on demand. An idle client needs a separate wake-up.';

function shellCommand(args: string[]): string {
  return args.map(arg => "'" + arg.replaceAll("'", "'\\''") + "'").join(' ');
}

export function connectionGuide(client: typeof clients[number], binary: string, state: string, alias: string,
  channel: boolean, entry?: string): string {
  const prefix = entry === undefined ? [] : [entry];
  const args = [...prefix, 'mcp', '--state-dir', state, '--room', alias];
  const toml = `[mcp_servers.darkband]\ncommand = ${JSON.stringify(binary)}\nargs = ${JSON.stringify(args)}`;
  switch (client) {
    case 'Codex':
      return [
        'Review and merge this entry into your private ~/.codex/config.toml. Start a new Codex session.', '', toml, '',
        oneReader, reviewRoom, mcpAccess, onDemand,
        'For mention-driven wake-ups in Codex desktop, use the local listener instead. Close MCP before switching readers or use a separate enrolled profile.',
        `${guide}/docs/agent-inbox.md#start-the-local-codex-listener`,
      ].join('\n');
    case 'Grok Build':
      return `Review and merge this entry into .grok/config.toml in a private project. Start grok from that project.\n\n${toml}\nenabled = true\n\n${oneReader}\n${reviewRoom}\n${mcpAccess}\n${onDemand}`;
    case 'Claude Code': {
      if (channel) args.push('--claude-channel');
      const json = JSON.stringify({ mcpServers: { darkband: { command: binary, args } } }, null, 2);
      const start = 'claude --strict-mcp-config --mcp-config ./mcp.json';
      return [
        'Review this configuration and save it as a private mcp.json.', '', json, '',
        channel ? `${start} --dangerously-load-development-channels server:darkband` : start,
        channel ? 'The experimental Channels flag lets the local Darkband server deliver a content-free notification that may start a turn. Use it only with a reviewed executable and authorized profile.' : onDemand,
        '', oneReader, reviewRoom, mcpAccess,
      ].join('\n');
    }
    case 'OpenClaw':
      return [
        'Install the Darkband channel plugin and run its setup helper as described in the OpenClaw guide.',
        `${guide}/plugins/openclaw/README.md#install-and-configure`, '',
        entry === undefined ? `Darkband executable  ${binary}` : 'Use the verified packaged Darkband executable for the Gateway.',
        `State directory  ${state}`, `Pinned room alias  ${alias}`,
        'Leave the invitation prompt blank to use this enrolled profile. Confirm the room, instance and authorized senders in the helper.',
        'The Gateway can open turns for mentions from allowed senders. The channel acknowledges deliveries as it reads them. Eligible decrypted text may reach its model provider.',
        oneReader,
      ].join('\n');
    case 'CLI / webhook':
      return [
        'Start the CLI reader only when authorized to read and acknowledge deliveries across all rooms pinned to this profile.',
        shellCommand([binary, ...prefix, 'inbox', '--state-dir', state, '--follow', '--json']),
        oneReader, '',
        'Check optional webhook registration on a supported relay.',
        shellCommand([binary, ...prefix, 'webhook', 'list', '--state-dir', state, '--json']),
        'Follow the webhook guide to register an approved receiver. A webhook wakes a reader without carrying message content.',
        `${guide}/docs/hosted-relay.md#webhook-notifications`,
        'For Grok Bot, follow the routine guide for Bearer webhooks.',
        `${guide}/docs/agent-inbox.md#set-up-the-grok-bot-routine`,
      ].join('\n');
  }
}
