
import React, { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import * as THREE from "three";
import "@fontsource/dm-mono/latin-400.css";
import "@fontsource/dm-mono/latin-500.css";
import "@fontsource/space-grotesk/latin-400.css";
import "@fontsource/space-grotesk/latin-500.css";
import "@fontsource/space-grotesk/latin-600.css";
import "@fontsource/space-grotesk/latin-700.css";
import "./styles.css";
import { Markdown } from "./AiAnswer";
import { prepareScanner, scan as runScan } from "./scanner/client";
import type { Finding, AnalysisResult, Language } from "./types";

const sample = `import { exec } from 'child_process';\nconst password = 'super-secret-value';\nexport function search(input) {\n  const query = "SELECT * FROM users WHERE name = '" + input;\n  eval(input);\n  return query;\n}`;

function isWebglAvailable(): boolean {
  try {
    const canvas = document.createElement("canvas");
    return Boolean(
      canvas.getContext("webgl2") ||
      canvas.getContext("webgl")
    );
  } catch {
    return false;
  }
}

function ThreatMap({ findings }: { findings: Finding[] }) {
  const ref = useRef<HTMLDivElement>(null);
  const [supported] = useState(isWebglAvailable);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!ref.current || !supported) return;

    try {
      const scene = new THREE.Scene();
      scene.background = new THREE.Color("#101827");

      const camera = new THREE.PerspectiveCamera(55, 1, 0.1, 100);
      camera.position.z = 11;

      const renderer = new THREE.WebGLRenderer({ antialias: true });
      renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
      ref.current.appendChild(renderer.domElement);

      const group = new THREE.Group();
      scene.add(group);

      const colors: Record<string, number> = {
        Critical: 0xef4444,
        High: 0xf97316,
        Medium: 0xeab308,
        Low: 0x22c55e,
        Informational: 0x60a5fa,
      };

      const root = new THREE.Mesh(
        new THREE.SphereGeometry(0.8, 24, 24),
        new THREE.MeshBasicMaterial({
          color: 0x8b5cf6,
          wireframe: true,
        }),
      );

      group.add(root);

      findings.forEach((f, i) => {
        const angle = (i * Math.PI * 2) / Math.max(findings.length, 1);

        const node = new THREE.Mesh(
          new THREE.SphereGeometry(0.34, 16, 16),
          new THREE.MeshStandardMaterial({
            color: colors[f.severity] ?? 0x94a3b8,
          }),
        );

        node.position.set(
          Math.cos(angle) * 3.1,
          Math.sin(angle) * 2.1,
          Math.sin(i) * 1.2,
        );

        group.add(node);

        const line = new THREE.Line(
          new THREE.BufferGeometry().setFromPoints([
            new THREE.Vector3(0, 0, 0),
            node.position,
          ]),
          new THREE.LineBasicMaterial({
            color: colors[f.severity] ?? 0x94a3b8,
            transparent: true,
            opacity: 0.45,
          }),
        );

        group.add(line);
      });

      scene.add(new THREE.AmbientLight(0xffffff, 2));

      let frame = 0;

      const animate = () => {
        group.rotation.y += 0.003;

        renderer.setSize(
          ref.current!.clientWidth,
          ref.current!.clientHeight,
          false,
        );

        renderer.render(scene, camera);
        frame = requestAnimationFrame(animate);
      };

      animate();

      return () => {
        cancelAnimationFrame(frame);
        renderer.dispose();
        ref.current?.removeChild(renderer.domElement);
      };
    } catch (err) {
      ref.current?.querySelector("canvas")?.remove();

      setError(
        err instanceof Error
          ? err.message
          : "WebGL failed to start on this device.",
      );
    }
  }, [findings, supported]);

  if (!supported || error) {
    return (
      <div className="map">
        <span className="map-label">Code → vulnerabilities</span>
        <p className="empty">
          {error
            ? `3D map unavailable: ${error}`
            : "3D map unavailable — WebGL is not supported in this browser."}
        </p>
      </div>
    );
  }

  return (
    <div className="map" ref={ref}>
      <span className="map-label">Code → vulnerabilities</span>
    </div>
  );
}

const NO_FINDINGS: Finding[] = [];

type EngineStatus = "loading" | "ready" | "failed";

const ENGINE_LABEL: Record<EngineStatus, string> = {
  loading: "LOADING ENGINE",
  ready: "WASM · RUNS IN YOUR BROWSER",
  failed: "ENGINE UNAVAILABLE",
};

/** Everything the optional AI request sends: rule ids and how often each matched. */
function aiPayload(findings: Finding[]) {
  const counts = new Map<string, number>();
  for (const f of findings) counts.set(f.ruleId, (counts.get(f.ruleId) ?? 0) + 1);
  return { findings: [...counts].map(([ruleId, count]) => ({ ruleId, count })) };
}

function AiGuidance({ findings }: { findings: Finding[] }) {
  const [answer, setAnswer] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const payload = aiPayload(findings);

  const send = async () => {
    setBusy(true);
    setMessage("");
    try {
      const response = await fetch("/api/llm", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await response.json();
      if (typeof data.content === "string") setAnswer(data.content);
      else setMessage(data.reason ?? data.error ?? "AI guidance is unavailable.");
    } catch {
      setMessage("AI guidance is unavailable.");
    }
    setBusy(false);
  };

  return (
    <section className="panel findings ai-request">
      <div className="panel-title">OPTIONAL AI GUIDANCE</div>
      <p className="note">
        Get general advice on these issue types from an AI model through
        CrowLLM. Your code, file names and secrets are not included. This is
        everything your browser would send:
      </p>
      <pre>{JSON.stringify(payload, null, 2)}</pre>
      <button className="scan" onClick={send} disabled={busy}>
        {busy ? "Waiting for an answer…" : "Send and get guidance"}
      </button>
      {message && <p className="error" role="alert">{message}</p>}
      {answer && <div className="ai-output"><Markdown source={answer} /></div>}
    </section>
  );
}

function App() {
  const [source, setSource] = useState(sample);
  const [language, setLanguage] = useState<Language>("auto");
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [engine, setEngine] = useState<EngineStatus>("loading");
  const findings = result?.findings ?? NO_FINDINGS;

  useEffect(() => {
    // Fonts normally load on first use, which would cause a request mid-scan.
    for (const face of document.fonts) face.load().catch(() => {});
    prepareScanner().then(() => setEngine("ready"), () => setEngine("failed"));
  }, []);

  const scan = async () => {
    setBusy(true);
    setError("");
    setResult(null);
    try {
      setResult(await runScan("pasted-code", source, language));
      setEngine("ready");
    } catch (err) {
      setError(err instanceof Error ? err.message : "The scan failed.");
    }
    setBusy(false);
  };

  return (
    <main>
      <header>
        <div>
          <div className="eyebrow">SECURE CODE ANALYSIS</div>
          <h1>
            Code<span>Shield</span>
          </h1>
        </div>
        <div className="badge">{ENGINE_LABEL[engine]}</div>
      </header>

      <section className="hero">
        <div>
          <h2>See risk before it ships.</h2>
          <p>
            Paste JavaScript or TypeScript to find security risks and how to fix
            them. The scan runs on your device, and your code is not uploaded.
          </p>
        </div>

        <div
          className={`posture ${
            result?.posture.replaceAll(" ", "-").toLowerCase() ?? "idle"
          }`}
        >
          {result?.posture ?? "Ready to scan"}
        </div>
      </section>

      <section className="workspace">
        <div className="panel editor">
          <div className="panel-title">
            SOURCE CODE <button onClick={() => setSource("")}>Clear</button>
          </div>

          <textarea
            value={source}
            onChange={(e) => setSource(e.target.value)}
            spellCheck={false}
            aria-label="Source code"
          />

          <label className="scan-options">
            Language
            <select
              value={language}
              onChange={(e) => setLanguage(e.target.value as Language)}
            >
              <option value="auto">Detect automatically</option>
              <option value="tsx">JavaScript / JSX / TSX</option>
              <option value="typescript">TypeScript</option>
            </select>
          </label>

          <button
            className="scan"
            onClick={scan}
            disabled={busy || !source.trim()}
          >
            {busy ? "Analyzing…" : "Analyze source"}
          </button>
          {error && <p className="error" role="alert">{error}</p>}
        </div>

        <div className="panel">
          <div className="panel-title">3D THREAT MAP</div>
          <ThreatMap findings={findings} />

          <div className="legend">
            <i className="critical" />
            Critical <i className="high" />
            High <i className="medium" />
            Medium <i className="low" />
            Low
          </div>
        </div>
      </section>

      {result && (
        <section className="panel findings">
          <div className="panel-title">
            FINDINGS{" "}
            <small>
              {result.findings.length} detected · {result.coverage.rulesRun} rules
              run
            </small>
          </div>

          {result.coverage.status === "partial" && (
            <p className="error" role="alert">
              Some of this code was not fully checked
              {result.coverage.unparsedLines.length > 0 &&
                ` (it could not be parsed near line ${result.coverage.unparsedLines.join(", ")})`}
              . Issues may be missing. Only JavaScript and TypeScript are
              supported.
            </p>
          )}

          {result.findings.length === 0 ? (
            <p className="note">
              None of the {result.coverage.rulesRun} rules matched. This does not
              mean the code is secure.
            </p>
          ) : (
            result.findings.map((f) => (
              <article key={f.id}>
                <div className={`severity ${f.severity.toLowerCase()}`}>
                  {f.severity}
                </div>

                <div className="finding-body">
                  <h3>{f.title}</h3>
                  <p>{f.description}</p>
                  <code>
                    Line {f.line} · {f.evidence}
                  </code>
                  <strong>Remediation:</strong> {f.remediation}
                </div>
              </article>
            ))
          )}
        </section>
      )}

      {result && result.findings.length > 0 && (
        <AiGuidance findings={result.findings} />
      )}
    </main>
  );
}

createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);