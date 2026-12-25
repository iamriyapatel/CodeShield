import type { AnalysisResult, Language } from '../types.ts';
import { Engine, type EngineBinaries } from './engine.ts';

/**
 * Source code is only handled here. This worker makes no requests: the page passes
 * the WASM files in, and in production it is served with `connect-src 'none'`.
 */
export type Request =
  | { type: 'init'; binaries: EngineBinaries }
  | { type: 'scan'; id: number; file: string; source: string; language: Language };

export type Response =
  | { type: 'ready' }
  | { type: 'failed' }
  | { type: 'result'; id: number; result: AnalysisResult }
  | { type: 'scan-failed'; id: number };

const reply = (message: Response) => self.postMessage(message);
let engine: Engine | null = null;

self.onmessage = async ({ data }: MessageEvent<Request>) => {
  if (data.type === 'init') {
    try {
      engine = await Engine.create(data.binaries);
      reply({ type: 'ready' });
    } catch {
      reply({ type: 'failed' });
    }
    return;
  }
  try {
    if (!engine) throw new Error('not ready');
    reply({ type: 'result', id: data.id, result: engine.scan(data.file, data.source, data.language) });
  } catch {
    // Error text could quote source code, so it is not passed on.
    reply({ type: 'scan-failed', id: data.id });
  }
};
