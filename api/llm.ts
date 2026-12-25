/**
 * Vercel serverless function: POST /api/llm → optional AI guidance via OpenRouter.
 *
 * Request body: { findings: [{ ruleId: "CS003", count: 2 }] }
 *
 * The prompt is built only from the rule titles below and the counts. Any other
 * field in the request is rejected, so source code, file names and secrets can't
 * be forwarded, and the endpoint can't be used as a general-purpose AI proxy.
 *
 * This file stays self-contained for Vercel function discovery. A test keeps
 * RULE_TITLES in step with the scanner's rules.
 */

export const RULE_TITLES: Record<string, string> = {
  CS001: 'Potential hardcoded secret',
  CS002: 'Dynamic code execution',
  CS003: 'Potential command injection',
  CS004: 'Potential SQL injection',
  CS005: 'Unsafe HTML rendering',
};

const MAX_COUNT = 500;
const REQUESTS_PER_MINUTE = 5;
const ATTEMPT_TIMEOUT_MS = 20_000;
/** Must stay below maxDuration in vercel.json. */
const TOTAL_TIMEOUT_MS = 50_000;

/**
 * Tried in order after OPENROUTER_MODEL. The first two are free, aimed at quick
 * answers, and allow reasoning to be turned off. Free models get retired and are
 * often busy, so the last entry is OpenRouter's router, which picks an available one.
 */
const QUICK_MODELS = ['google/gemma-4-26b-a4b-it:free', 'nvidia/nemotron-3.5-lightning:free'];
const FALLBACK_MODELS = [...QUICK_MODELS, 'openrouter/free'];

const SYSTEM_PROMPT = 'You are a defensive application-security educator. You have not seen the code, only issue types and counts. For each type, give the usual root cause, the impact, and a safe pattern with one short generic example, in under 100 words. Do not claim to know details of this code. Return concise Markdown.';

interface VercelLikeRequest {
  method?: string;
  headers?: Record<string, string | string[] | undefined>;
  body?: unknown;
}

interface VercelLikeResponse {
  status(code: number): VercelLikeResponse;
  json(body: unknown): void;
  send(body: string): void;
}

/** Best effort only: each serverless instance has its own memory. */
const recent = new Map<string, number[]>();

function isRateLimited(client: string): boolean {
  const now = Date.now();
  for (const [key, times] of recent) {
    if (times.every((t) => now - t > 60_000)) recent.delete(key);
  }
  const times = (recent.get(client) ?? []).filter((t) => now - t <= 60_000);
  if (times.length >= REQUESTS_PER_MINUTE) return true;
  recent.set(client, [...times, now]);
  return false;
}

function header(request: VercelLikeRequest, name: string): string | undefined {
  const value = request.headers?.[name];
  return Array.isArray(value) ? value[0] : value;
}

/** Returns the prompt, or null if the body is anything but rule ids and counts. */
function buildPrompt(body: unknown): string | null {
  const findings = (body as { findings?: unknown } | null | undefined)?.findings;
  if (!Array.isArray(findings) || findings.length === 0 || findings.length > Object.keys(RULE_TITLES).length) return null;
  const lines: string[] = [];
  for (const item of findings as unknown[]) {
    if (typeof item !== 'object' || item === null) return null;
    if (Object.keys(item).some((key) => key !== 'ruleId' && key !== 'count')) return null;
    const { ruleId, count } = item as { ruleId?: unknown; count?: unknown };
    if (typeof ruleId !== 'string' || !Object.hasOwn(RULE_TITLES, ruleId)) return null;
    if (typeof count !== 'number' || !Number.isInteger(count) || count < 1 || count > MAX_COUNT) return null;
    lines.push(`- ${RULE_TITLES[ruleId]}: ${count}`);
  }
  return `A static scan of JavaScript/TypeScript code reported these issue types and counts:\n${lines.join('\n')}`;
}

export default async function handler(request: VercelLikeRequest, response: VercelLikeResponse): Promise<void> {
  if (request.method !== 'POST') {
    response.status(405).send('Method not allowed');
    return;
  }

  const site = header(request, 'sec-fetch-site');
  if (site && site !== 'same-origin') {
    response.status(403).json({ error: 'Cross-site requests are not allowed' });
    return;
  }

  const prompt = buildPrompt(request.body);
  if (!prompt) {
    response.status(400).json({ error: 'findings must be a list of { ruleId, count }' });
    return;
  }

  const key = process.env.OPENROUTER_API_KEY;
  if (!key) {
    response.status(200).json({ skipped: true, reason: 'AI guidance is not configured on this server' });
    return;
  }

  const client = header(request, 'x-real-ip') ?? header(request, 'x-forwarded-for')?.split(',')[0].trim() ?? 'unknown';
  if (isRateLimited(client)) {
    response.status(429).json({ error: 'Too many requests. Try again in a minute.' });
    return;
  }

  const result = await ask(key, prompt);
  if ('content' in result) response.status(200).json(result);
  else response.status(502).json(result);
}

async function ask(key: string, prompt: string): Promise<{ content: string } | { error: string }> {
  const configured = process.env.OPENROUTER_MODEL?.trim();
  const models = [...new Set([...(configured ? [configured] : []), ...FALLBACK_MODELS])];
  const total = AbortSignal.timeout(TOTAL_TIMEOUT_MS);
  let busy = false;

  for (const model of models) {
    if (total.aborted) break;
    try {
      const upstream = await fetch('https://openrouter.ai/api/v1/chat/completions', {
        method: 'POST',
        signal: AbortSignal.any([total, AbortSignal.timeout(ATTEMPT_TIMEOUT_MS)]),
        headers: {
          Authorization: `Bearer ${key}`,
          'Content-Type': 'application/json',
          'HTTP-Referer': process.env.APP_URL ?? 'https://codeshield.vercel.app',
          'X-Title': 'CodeShield',
        },
        body: JSON.stringify({
          model,
          temperature: 0.2,
          // Other models may be unable to turn reasoning off, and it counts towards max_tokens.
          ...(QUICK_MODELS.includes(model) ? { max_tokens: 1500, reasoning: { enabled: false } } : { max_tokens: 3000 }),
          messages: [
            { role: 'system', content: SYSTEM_PROMPT },
            { role: 'user', content: prompt },
          ],
        }),
      });
      const data = await upstream.json().catch(() => null) as { choices?: { message?: { content?: unknown } }[] } | null;
      const content = data?.choices?.[0]?.message?.content;
      if (upstream.ok && typeof content === 'string' && content.trim()) return { content };

      // Status only: provider messages can include account details.
      console.error(`AI guidance: ${model} returned ${upstream.status}${upstream.ok ? ' without an answer' : ''}`);
      if (upstream.status === 401) return { error: 'The AI key on this server was rejected' };
      if (upstream.status === 429) busy = true;
    } catch {
      console.error(`AI guidance: ${model} timed out or could not be reached`);
    }
  }
  return { error: busy ? 'The AI models are busy. Try again in a few minutes.' : 'The AI provider could not answer' };
}
