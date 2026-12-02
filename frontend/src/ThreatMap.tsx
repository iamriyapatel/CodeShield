import { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import type { Finding } from './types';
import { StaticMap } from './StaticMap';

const SEVERITY_COLORS: Record<string, number> = {
  Critical: 0xef4444,
  High: 0xf97316,
  Medium: 0xeab308,
  Low: 0x22c55e,
  Informational: 0x60a5fa,
};

/** Release GPU resources held by a group's children, then empty it. */
function disposeGroup(group: THREE.Group): void {
  group.traverse((child) => {
    const mesh = child as THREE.Mesh;
    mesh.geometry?.dispose();
    const material = mesh.material as THREE.Material | THREE.Material[] | undefined;
    if (Array.isArray(material)) material.forEach((m) => m.dispose());
    else material?.dispose();
  });
  group.clear();
}

/**
 * Owns the WebGL canvas lifecycle. Rendered only while the map is healthy:
 * when it fails (or the context is lost) the parent swaps to the static map,
 * which unmounts this component and runs the full teardown below.
 */
function ThreatMapGL({ findings, onFailure }: { findings: Finding[]; onFailure: (message: string) => void }) {
  const containerRef = useRef<HTMLDivElement>(null);
  const mapRef = useRef<{ renderer: THREE.WebGLRenderer; group: THREE.Group } | null>(null);
  const onFailureRef = useRef(onFailure);
  onFailureRef.current = onFailure;

  // Mount/unmount: full renderer lifecycle.
  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    let frame = 0;
    const onContextLost = (event: Event) => {
      event.preventDefault();
      onFailureRef.current('The WebGL context was lost.');
    };

    try {
      const scene = new THREE.Scene();
      scene.background = new THREE.Color('#101827');

      const camera = new THREE.PerspectiveCamera(55, 1, 0.1, 100);
      camera.position.z = 11;

      const renderer = new THREE.WebGLRenderer({ antialias: true });
      renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
      renderer.domElement.addEventListener('webglcontextlost', onContextLost);
      container.appendChild(renderer.domElement);

      const group = new THREE.Group();
      scene.add(group);
      scene.add(new THREE.AmbientLight(0xffffff, 2));

      const resize = () => {
        const width = container.clientWidth;
        const height = container.clientHeight;
        if (width === 0 || height === 0) return;
        renderer.setSize(width, height, false);
        camera.aspect = width / height;
        camera.updateProjectionMatrix();
      };
      resize();
      const resizeObserver = new ResizeObserver(resize);
      resizeObserver.observe(container);

      const animate = () => {
        group.rotation.y += 0.003;
        renderer.render(scene, camera);
        frame = requestAnimationFrame(animate);
      };
      animate();

      mapRef.current = { renderer, group };

      return () => {
        cancelAnimationFrame(frame);
        resizeObserver.disconnect();
        renderer.domElement.removeEventListener('webglcontextlost', onContextLost);
        disposeGroup(group);
        scene.clear();
        renderer.dispose();
        renderer.forceContextLoss();
        renderer.domElement.remove();
        mapRef.current = null;
      };
    } catch (err) {
      container.replaceChildren();
      onFailureRef.current(err instanceof Error ? err.message : 'WebGL failed to start on this device.');
      return undefined;
    }
  }, []);

  // Findings change: rebuild the node group in place (no new renderer/context).
  useEffect(() => {
    const map = mapRef.current;
    if (!map) return;
    const { group } = map;
    disposeGroup(group);

    const root = new THREE.Mesh(
      new THREE.SphereGeometry(0.8, 24, 24),
      new THREE.MeshBasicMaterial({ color: 0x8b5cf6, wireframe: true }),
    );
    group.add(root);

    findings.forEach((finding, index) => {
      const angle = (index * Math.PI * 2) / Math.max(findings.length, 1);
      const color = SEVERITY_COLORS[finding.severity] ?? 0x94a3b8;
      const node = new THREE.Mesh(
        new THREE.SphereGeometry(0.34, 16, 16),
        new THREE.MeshStandardMaterial({ color }),
      );
      node.position.set(Math.cos(angle) * 3.1, Math.sin(angle) * 2.1, Math.sin(index) * 1.2);
      group.add(node);

      const line = new THREE.Line(
        new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(0, 0, 0), node.position]),
        new THREE.LineBasicMaterial({ color, transparent: true, opacity: 0.45 }),
      );
      group.add(line);
    });
  }, [findings]);

  return <div className="map-gl" ref={containerRef} />;
}

/**
 * 3D threat map with a static SVG fallback. Any runtime failure (renderer
 * creation, WebGL context loss) swaps the canvas out for the static map
 * instead of breaking the panel or the page.
 */
export default function ThreatMap({ findings }: { findings: Finding[] }) {
  const [error, setError] = useState<string | null>(null);

  if (error) {
    return (
      <div className="map map-fallback">
        <span className="map-label">Code → vulnerabilities</span>
        <StaticMap findings={findings} />
        <div className="map-error">
          <strong>3D map unavailable — static view shown.</strong>
          <code>{error}</code>
        </div>
      </div>
    );
  }

  return (
    <div className="map">
      <span className="map-label">Code → vulnerabilities</span>
      <ThreatMapGL findings={findings} onFailure={setError} />
    </div>
  );
}
