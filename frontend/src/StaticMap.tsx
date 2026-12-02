import type { Finding, Severity } from './types';

export const SEVERITY_HEX: Record<Severity, string> = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#22c55e',
  Informational: '#60a5fa',
};

/**
 * Dependency-free SVG stand-in for the 3D map. Rendered whenever WebGL is
 * unavailable, the renderer fails to start, or the lazy 3D chunk is loading.
 */
export function StaticMap({ findings }: { findings: Finding[] }) {
  const nodes = findings.map((finding, index) => {
    const angle = (index * Math.PI * 2) / Math.max(findings.length, 1) - Math.PI / 2;
    return { finding, x: 255 + Math.cos(angle) * 168, y: 172 + Math.sin(angle) * 104 };
  });
  const colorOf = (severity: Severity) => SEVERITY_HEX[severity] ?? '#94a3b8';
  return (
    <svg
      className="static-map"
      viewBox="0 0 510 328"
      role="img"
      aria-label={findings.length === 0 ? 'Threat map: no findings' : `Static threat map with ${findings.length} findings`}
    >
      {nodes.map(({ finding, x, y }) => (
        <line key={`edge-${finding.id}`} x1={255} y1={172} x2={x} y2={y} stroke={colorOf(finding.severity)} strokeOpacity={0.4} />
      ))}
      <circle cx={255} cy={172} r={26} fill="none" stroke="#8b5cf6" strokeWidth={1.5} strokeDasharray="4 3" />
      {nodes.map(({ finding, x, y }) => (
        <circle key={finding.id} cx={x} cy={y} r={11} fill={colorOf(finding.severity)}>
          <title>{`${finding.severity} · ${finding.title}`}</title>
        </circle>
      ))}
    </svg>
  );
}
