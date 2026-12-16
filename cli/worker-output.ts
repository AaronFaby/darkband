import { getAsset } from 'node:sea';

declare const DARKBAND_EMBED_WORKER: boolean;

type RelayConfig = {
  name: string;
  compatibilityDate: string;
  compatibilityFlags?: string[];
  observability: {
    enabled: boolean;
    redactQueryString: boolean;
    logs: { enabled: boolean };
    traces: { enabled: boolean };
  };
  previewUrls: boolean;
  env: {
    ROOMS: { type: 'durable-object'; worker: string; exportName: 'Room' };
    DARKBAND_MASTER_SHA256: { type: 'text'; value: string };
  };
  exports: { Room: { type: 'durable-object'; storage: 'sqlite' } };
  manifest: { type: 'partial'; mainModule: 'index.js'; modules: Record<string, never> };
};

export type WorkerOutput = { config: RelayConfig; bundle: string };

export async function workerOutput(workerName: string, masterHash: string): Promise<WorkerOutput> {
  const template = typeof DARKBAND_EMBED_WORKER !== 'undefined' && DARKBAND_EMBED_WORKER
    ? getAsset('worker-output', 'utf8')
    : await (await import('../scripts/worker-output.ts')).buildWorkerOutput();
  const { config, bundle }: WorkerOutput = JSON.parse(template);
  config.name = workerName;
  config.env.ROOMS.worker = workerName;
  config.env.DARKBAND_MASTER_SHA256.value = masterHash;
  return { config, bundle };
}
