import runtimeUrl from 'web-tree-sitter/web-tree-sitter.wasm?url';
import tsxUrl from './grammars/tree-sitter-tsx.wasm?url';
import typescriptUrl from './grammars/tree-sitter-typescript.wasm?url';
import type { AnalysisResult, Language } from '../types.ts';
import type { EngineBinaries } from './engine.ts';
import type { Request, Response } from './worker.ts';

const SCAN_TIMEOUT_MS = 10_000;

let binaries: Promise<EngineBinaries> | null = null;
let ready: Promise<Worker> | null = null;
let nextId = 0;

async function download(url: string): Promise<Uint8Array> {
  const response = await fetch(url);
  if (!response.ok) throw new Error('download failed');
  return new Uint8Array(await response.arrayBuffer());
}

function loadBinaries(): Promise<EngineBinaries> {
  binaries ??= Promise.all([runtimeUrl, typescriptUrl, tsxUrl].map(download)).then(
    ([runtime, typescript, tsx]) => ({ runtime, grammars: { typescript, tsx } }),
  );
  binaries.catch(() => { binaries = null; });
  return binaries;
}

async function startWorker(): Promise<Worker> {
  const loaded = await loadBinaries();
  const worker = new Worker(new URL('./worker.ts', import.meta.url), { type: 'module', name: 'codeshield-scanner' });
  await new Promise<void>((resolve, reject) => {
    const fail = () => { worker.terminate(); reject(new Error('worker failed')); };
    worker.onerror = fail;
    worker.onmessage = ({ data }: MessageEvent<Response>) => (data.type === 'ready' ? resolve() : fail());
    worker.postMessage({ type: 'init', binaries: loaded } satisfies Request);
  });
  return worker;
}

/** Load everything up front, so scanning needs no network afterwards. */
export function prepareScanner(): Promise<Worker> {
  if (!ready) {
    ready = startWorker();
    ready.catch(() => { ready = null; });
  }
  return ready;
}

/** Run one scan. Callers must wait for it to settle before starting another. */
export async function scan(file: string, source: string, language: Language): Promise<AnalysisResult> {
  let worker: Worker;
  try {
    worker = await prepareScanner();
  } catch {
    throw new Error('The scanner could not be loaded. Check your connection and try again.');
  }
  const id = ++nextId;
  return new Promise((resolve, reject) => {
    const abandon = (message: string) => {
      clearTimeout(timer);
      worker.terminate();
      ready = null;
      reject(new Error(message));
    };
    const timer = setTimeout(() => abandon('The scan took longer than 10 seconds and was stopped.'), SCAN_TIMEOUT_MS);
    worker.onerror = () => abandon('The scanner stopped unexpectedly.');
    worker.onmessage = ({ data }: MessageEvent<Response>) => {
      if (!('id' in data) || data.id !== id) return;
      if (data.type === 'scan-failed') return abandon('This code could not be scanned.');
      clearTimeout(timer);
      if (data.type === 'result') resolve(data.result);
    };
    worker.postMessage({ type: 'scan', id, file, source, language } satisfies Request);
  });
}
