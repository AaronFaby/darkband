import { defineChannelPluginEntry } from 'openclaw/plugin-sdk/channel-core';
import { channel } from './channel.mjs';

export default defineChannelPluginEntry({
  id: 'darkband', name: 'Darkband', description: channel.meta.blurb, plugin: channel,
});
