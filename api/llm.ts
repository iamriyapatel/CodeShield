/**
 * Vercel serverless function: POST /api/llm { findings } → optional AI RCA via OpenRouter.
 *
 * Uses the classic (req, res) handler signature for maximum runtime compatibility.
 * Validation order: method → request body → API key, so malformed requests are
 * rejected before any credential logic. Only finding metadata is forwarded to the
 * AI provider — never repository source code or discovered secret values.
 */

interface VercelLikeRequest {
  method?: string;
  body?: { findings?: unknown } | null;
}

interface VercelLikeResponse {
  status(code: number): VercelLikeResponse;
  json(body: unknown): void;
  send(body: string): void;
}

export default async function handler(request: VercelLikeRequest, response: VercelLikeResponse): Promise<void> {
  if (request.method !== 'POST') {
    response.status(405).send('Method not allowed');
    return;
  }

  const body = (request.body ?? null) as { findings?: unknown } | null;
  if (!body?.findings) {
    response.status(400).json({ error: 'findings are required' });
    return;
  }

  const key = process.env.OPENROUTER_API_KEY;
  if (!key) {
    response.status(200).json({ skipped: true, reason: 'OPENROUTER_API_KEY is not configured' });
    return;
  }

  try {
    const upstream = await fetch('https://openrouter.ai/api/v1/chat/completions', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${key}`,
        'Content-Type': 'application/json',
        'HTTP-Referer': process.env.APP_URL ?? 'https://codeshield.vercel.app',
        'X-Title': 'CodeShield',
      },
      body: JSON.stringify({
        model: process.env.OPENROUTER_MODEL ?? 'thinkingmachines/inkling:free',
        temperature: 0.2,
        messages: [
          { role: 'system', content: 'You are a defensive application-security reviewer. For each finding, explain the root cause (RCA), impact, and provide a concrete safe fix. Do not claim certainty beyond the evidence. Return concise Markdown.' },
          { role: 'user', content: JSON.stringify(body.findings) },
        ],
      }),
    });
    const data = await upstream.json().catch(() => null) as unknown;
    if (!data) {
      response.status(502).json({ error: 'AI provider returned an invalid response' });
      return;
    }
    response.status(upstream.status).json(data);
  } catch {
    response.status(502).json({ error: 'AI provider request failed' });
  }
}
