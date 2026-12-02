import React, { useState } from 'react';
import { createRoot } from 'react-dom/client';
import './styles.css';
import { analyze } from './analyzer';
import { Map3D } from './Map3D';
import type { AnalysisResult, Finding } from './types';

const sample = `import { exec } from 'child_process';\nconst password = 'super-secret-value';\nexport function search(input) {\n  const query = "SELECT * FROM users WHERE name = '" + input;\n  eval(input);\n  return query;\n}`;

type LlmResponse = {
  choices?: { message?: { content?: string } }[];
  skipped?: boolean;
  reason?: string;
  error?: string;
};

type AiOutcome = { content?: string; note?: string; tone: 'info' | 'error' };

/**
 * Ask the /api/llm serverless function for an AI root-cause review.
 * Every failure shape (network, non-200, skipped, empty) resolves into a
 * visible note instead of failing silently.
 */
async function requestAiReview(findings: Finding[]): Promise<AiOutcome> {
  try {
    const response = await fetch('/api/llm', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ findings }),
    });
    const data = (await response.json().catch(() => null)) as LlmResponse | null;
    if (!response.ok) {
      return { note: data?.error ?? `AI review failed (HTTP ${response.status}).`, tone: 'error' };
    }
    if (data?.skipped) {
      return { note: data.reason ?? 'AI review skipped by the server.', tone: 'info' };
    }
    const content = data?.choices?.[0]?.message?.content;
    if (content) return { content, tone: 'info' };
    return { note: 'AI review returned no content.', tone: 'error' };
  } catch {
    return { note: 'AI review could not be reached (network error).', tone: 'error' };
  }
}

function ThreatMapPanel({ findings }: { findings: Finding[] }) {
  return (
    <div className="panel">
      <div className="panel-title">3D THREAT MAP</div>
      <Map3D findings={findings} />
      <div className="legend"><i className="critical"/>Critical <i className="high"/>High <i className="medium"/>Medium <i className="low"/>Low</div>
    </div>
  );
}

function App() {
  const [source, setSource] = useState(sample);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [ai, setAi] = useState('');
  const [aiNote, setAiNote] = useState<{ text: string; tone: 'info' | 'error' } | null>(null);
  const [busy, setBusy] = useState(false);

  const scan = async () => {
    setBusy(true);
    setAi('');
    setAiNote(null);
    const local = analyze({ 'pasted-code.ts': source });
    setResult(local);
    const outcome = await requestAiReview(local.findings);
    if (outcome.content) setAi(outcome.content);
    else if (outcome.note) setAiNote({ text: outcome.note, tone: outcome.tone });
    setBusy(false);
  };

  return (
    <main>
      <header>
        <div>
          <div className="eyebrow">SECURE CODE ANALYSIS</div>
          <h1>Code<span>Shield</span></h1>
        </div>
        <div className="badge">MVP · JS / TS · LOCAL</div>
      </header>
      <section className="hero">
        <div>
          <h2>See risk before it ships.</h2>
          <p>Paste source code and CodeShield will identify security indicators with evidence and remediation guidance.</p>
        </div>
        <div className={`posture ${result?.posture?.replace(' ', '-').toLowerCase() ?? 'idle'}`}>{result?.posture ?? 'Ready to scan'}</div>
      </section>
      <section className="workspace">
        <div className="panel editor">
          <div className="panel-title">SOURCE CODE <button onClick={()=>setSource('')}>Clear</button></div>
          <textarea value={source} onChange={e=>setSource(e.target.value)} spellCheck={false}/>
          <button className="scan" onClick={scan} disabled={busy}>{busy?'Analyzing…':'Analyze source'}</button>
        </div>
        <ThreatMapPanel findings={result?.findings ?? []} />
      </section>
      {result && (
        <section className="panel findings">
          <div className="panel-title">FINDINGS <small>{result.findings.length} detected · {result.filesAnalyzed} file</small></div>
          {result.findings.length===0
            ? <p className="empty">No indicators detected.</p>
            : result.findings.map(f=>(
              <article key={f.id}>
                <div className={`severity ${f.severity.toLowerCase()}`}>{f.severity}</div>
                <div className="finding-body">
                  <h3>{f.title}</h3>
                  <p>{f.description}</p>
                  <code>{f.file}:{f.line} · {f.evidence}</code>
                  <strong>Remediation:</strong> {f.remediation}
                </div>
              </article>
            ))}
        </section>
      )}
      {ai && (
        <section className="panel findings">
          <div className="panel-title">AI RCA & FIXES</div>
          <div className="finding-body ai-output">{ai}</div>
        </section>
      )}
      {aiNote && (
        <section className="panel findings">
          <div className="panel-title">AI RCA & FIXES</div>
          <div className={`finding-body ai-note ${aiNote.tone}`}>{aiNote.text}</div>
        </section>
      )}
    </main>
  );
}

createRoot(document.getElementById('root')!).render(<React.StrictMode><App/></React.StrictMode>);
