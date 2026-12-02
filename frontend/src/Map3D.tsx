import { Component, Suspense, lazy, useState } from 'react';
import type { ReactNode } from 'react';
import type { Finding } from './types';
import { StaticMap } from './StaticMap';

// three.js is only pulled in by this lazy chunk, keeping it out of the
// initial bundle.
const ThreatMap = lazy(() => import('./ThreatMap'));

/** Detect WebGL support without throwing in restrictive environments. */
function webglSupported(): boolean {
  try {
    const canvas = document.createElement('canvas');
    return Boolean(canvas.getContext('webgl2') ?? canvas.getContext('webgl'));
  } catch {
    return false;
  }
}

function MapUnavailable({ findings, label, detail }: { findings: Finding[]; label: string; detail?: string }) {
  return (
    <div className="map map-fallback">
      <span className="map-label">Code → vulnerabilities</span>
      <StaticMap findings={findings} />
      <div className="map-error">
        <strong>{label}</strong>
        {detail && <code>{detail}</code>}
      </div>
    </div>
  );
}

interface BoundaryProps {
  findings: Finding[];
  children: ReactNode;
}

/** Contain any crash inside the 3D map so it can never blank the whole app. */
class ThreatMapErrorBoundary extends Component<BoundaryProps, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    if (this.state.error) {
      return (
        <MapUnavailable
          findings={this.props.findings}
          label="3D map crashed and was replaced with a static view."
          detail={this.state.error.message}
        />
      );
    }
    return this.props.children;
  }
}

export function Map3D({ findings }: { findings: Finding[] }) {
  const [supported] = useState(webglSupported);
  if (!supported) {
    return (
      <MapUnavailable
        findings={findings}
        label="WebGL is not available in this browser — showing a static threat map."
      />
    );
  }
  return (
    <ThreatMapErrorBoundary findings={findings}>
      <Suspense
        fallback={
          <div className="map map-fallback">
            <span className="map-label">Code → vulnerabilities</span>
            <StaticMap findings={findings} />
          </div>
        }
      >
        <ThreatMap findings={findings} />
      </Suspense>
    </ThreatMapErrorBoundary>
  );
}
