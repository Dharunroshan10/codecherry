import { useEffect, useRef } from 'react';

const PARTICLE_COUNT = 1860;
const PHASE_HOLD_SEC = 3.8;
const PHASE_MORPH_SEC = 1.9;
const PHASE_TOTAL_SEC = PHASE_HOLD_SEC + PHASE_MORPH_SEC;
const CYCLE_SEC = PHASE_TOTAL_SEC * 3;

interface Vec3 {
  x: number;
  y: number;
  z: number;
}

interface WhalePoint {
  x: number; // normalized -1..1
  y: number; // normalized -1..1
  b: number; // brightness 0.35..1
}

function seededRandom(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 4294967296;
  };
}

function easeInOutCubic(t: number): number {
  return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
}

/**
 * Generates deterministic 3D vertices and edges matching the stippled dot-node
 * & dotted-line constellation mesh from the reference artwork.
 */
function buildNetworkGeometry(count: number) {
  const rand = seededRandom(4207);

  // Outer faceted vertices + internal constellation hubs
  const nodes: Array<{ pos: Vec3; radius: number }> = [
    { pos: { x: -0.32, y: -0.78, z: 0.25 }, radius: 0.055 },
    { pos: { x: 0.36, y: -0.72, z: -0.22 }, radius: 0.052 },
    { pos: { x: -0.84, y: -0.34, z: 0.14 }, radius: 0.056 },
    { pos: { x: 0.78, y: -0.44, z: 0.24 }, radius: 0.054 },
    { pos: { x: 0.88, y: -0.04, z: -0.32 }, radius: 0.052 },
    { pos: { x: 0.92, y: 0.34, z: 0.26 }, radius: 0.055 },
    { pos: { x: -0.78, y: 0.32, z: -0.22 }, radius: 0.054 },
    { pos: { x: 0.44, y: 0.86, z: 0.16 }, radius: 0.058 },
    { pos: { x: -0.24, y: 0.76, z: -0.38 }, radius: 0.048 },
    { pos: { x: 0.14, y: 0.64, z: 0.56 }, radius: 0.05 },
    // Inner structural hubs
    { pos: { x: -0.48, y: -0.46, z: -0.48 }, radius: 0.046 },
    { pos: { x: 0.18, y: -0.34, z: 0.44 }, radius: 0.054 },
    { pos: { x: -0.14, y: -0.12, z: -0.18 }, radius: 0.058 },
    { pos: { x: 0.34, y: -0.06, z: 0.18 }, radius: 0.056 },
    { pos: { x: -0.36, y: 0.14, z: 0.42 }, radius: 0.05 },
    { pos: { x: 0.08, y: 0.26, z: -0.34 }, radius: 0.052 },
    { pos: { x: 0.54, y: 0.22, z: -0.12 }, radius: 0.05 },
    { pos: { x: -0.04, y: -0.48, z: -0.16 }, radius: 0.044 },
  ];

  // Connect every node to its nearest neighbors to create the intricate dot-line lattice
  const edges: Array<[number, number]> = [];
  const edgeSet = new Set<string>();
  const addEdge = (a: number, b: number) => {
    const key = a < b ? `${a}-${b}` : `${b}-${a}`;
    if (a === b || edgeSet.has(key)) return;
    edgeSet.add(key);
    edges.push([a, b]);
  };

  for (let i = 0; i < nodes.length; i++) {
    const dists = nodes
      .map((n, j) => {
        const dx = nodes[i].pos.x - n.pos.x;
        const dy = nodes[i].pos.y - n.pos.y;
        const dz = nodes[i].pos.z - n.pos.z;
        return { j, d: Math.hypot(dx, dy, dz) };
      })
      .filter((item) => item.j !== i)
      .sort((a, b) => a.d - b.d);

    for (let k = 0; k < 4; k++) {
      if (dists[k]) addEdge(i, dists[k].j);
    }
  }

  const pts: Array<{ pos: Vec3; b: number; isNode: boolean }> = [];
  const nodeBudget = Math.floor(count * 0.38);
  const edgeBudget = count - nodeBudget;

  // 1. Stippled dot-cluster spheres at each vertex node
  for (let i = 0; i < nodeBudget; i++) {
    const node = nodes[i % nodes.length];
    const u = rand();
    const v = rand();
    const theta = u * Math.PI * 2;
    const phi = Math.acos(2 * v - 1);
    const r = node.radius * Math.cbrt(rand());
    pts.push({
      pos: {
        x: node.pos.x + r * Math.sin(phi) * Math.cos(theta),
        y: node.pos.y + r * Math.sin(phi) * Math.sin(theta),
        z: node.pos.z + r * Math.cos(phi),
      },
      b: 0.72 + rand() * 0.28,
      isNode: true,
    });
  }

  // 2. Crisp dotted lines connecting nodes
  for (let i = 0; i < edgeBudget; i++) {
    const [aIdx, bIdx] = edges[i % edges.length];
    const a = nodes[aIdx].pos;
    const b = nodes[bIdx].pos;
    // Slight discrete stepping along each edge so lines read as rhythmic dot-dot-dot
    const steps = 22;
    const tRaw = (Math.floor(rand() * steps) + 0.5) / steps;
    const jitter = 0.011;
    pts.push({
      pos: {
        x: a.x + (b.x - a.x) * tRaw + (rand() - 0.5) * jitter,
        y: a.y + (b.y - a.y) * tRaw + (rand() - 0.5) * jitter,
        z: a.z + (b.z - a.z) * tRaw + (rand() - 0.5) * jitter,
      },
      b: 0.42 + rand() * 0.54,
      isNode: false,
    });
  }

  return pts;
}

/**
 * Fallback mathematical whale silhouette used briefly before `/codewhale-mark.png` decodes.
 */
function buildFallbackWhalePoints(count: number): WhalePoint[] {
  const rand = seededRandom(991);
  const pts: WhalePoint[] = [];
  let guard = 0;

  while (pts.length < count && guard < count * 30) {
    guard++;
    const x = (rand() * 2 - 1) * 0.92;
    const y = (rand() * 2 - 1) * 0.62;

    // Body ellipse (left-heavy whale head tapering right)
    const bodyDx = (x + 0.14) / 0.62;
    const bodyDy = (y - 0.05) / 0.28;
    const inBody = bodyDx * bodyDx + bodyDy * bodyDy <= 1 && y > -0.22;

    // Tail stock & raised fluke on right
    const inTailStock = x >= 0.35 && x <= 0.66 && Math.abs(y - (0.04 - (x - 0.35) * 0.75)) < 0.09;
    const inFlukeLeft = x >= 0.42 && x <= 0.62 && y >= -0.44 && y <= -0.18 && Math.abs((x - 0.52) * 1.4 + (y + 0.3)) < 0.15;
    const inFlukeRight = x >= 0.58 && x <= 0.84 && y >= -0.42 && y <= -0.18 && Math.abs((x - 0.71) * 1.1 - (y + 0.3)) < 0.14;
    // Lower pectoral fin
    const inFin = x >= -0.12 && x <= 0.16 && y >= 0.22 && y <= 0.48 && Math.abs((x - 0.02) - (y - 0.24) * 0.45) < 0.09;

    if (inBody || inTailStock || inFlukeLeft || inFlukeRight || inFin) {
      // Snap to subtle pixel grid
      const gx = Math.round(x * 36) / 36;
      const gy = Math.round(y * 36) / 36;
      pts.push({ x: gx, y: gy, b: 0.68 + rand() * 0.32 });
    }
  }

  while (pts.length < count) {
    pts.push(pts[pts.length % Math.max(1, pts.length)] ?? { x: 0, y: 0, b: 0.8 });
  }
  return pts;
}

/**
 * Samples the actual `/codewhale-mark.png` logo pixels on a crisp dot-matrix grid
 * so the morphing dots assemble into our EXACT CodeWhale logo silhouette.
 */
function sampleCodeWhaleLogo(count: number, onReady: (pts: WhalePoint[]) => void) {
  const img = new Image();
  img.crossOrigin = 'anonymous';
  img.onload = () => {
    const off = document.createElement('canvas');
    const w = 160;
    const h = Math.max(60, Math.round((img.height / Math.max(1, img.width)) * w));
    off.width = w;
    off.height = h;
    const ctx = off.getContext('2d');
    if (!ctx) return;

    ctx.clearRect(0, 0, w, h);
    ctx.drawImage(img, 0, 0, w, h);
    const data = ctx.getImageData(0, 0, w, h).data;

    const raw: WhalePoint[] = [];
    const step = 2;
    let minX = w;
    let maxX = 0;
    let minY = h;
    let maxY = 0;

    for (let y = 0; y < h; y += step) {
      for (let x = 0; x < w; x += step) {
        const idx = (y * w + x) * 4;
        const r = data[idx];
        const g = data[idx + 1];
        const b = data[idx + 2];
        const a = data[idx + 3];
        const luma = (0.299 * r + 0.587 * g + 0.114 * b) / 255;
        if (a > 45 && luma > 0.22) {
          if (x < minX) minX = x;
          if (x > maxX) maxX = x;
          if (y < minY) minY = y;
          if (y > maxY) maxY = y;
          raw.push({ x, y, b: Math.min(1, 0.35 + luma * 0.7) });
        }
      }
    }

    if (raw.length < 40) return;

    const spanX = Math.max(1, maxX - minX);
    const spanY = Math.max(1, maxY - minY);
    const scale = Math.max(spanX, spanY) * 0.56;
    const cx = (minX + maxX) * 0.5;
    const cy = (minY + maxY) * 0.5;

    const normalized = raw.map((p) => ({
      x: (p.x - cx) / scale,
      y: (p.y - cy) / scale,
      b: p.b,
    }));

    const rand = seededRandom(2026);
    const sampled: WhalePoint[] = [];
    for (let i = 0; i < count; i++) {
      const src = normalized[i % normalized.length];
      // Tiny sub-grid spread when count > raw.length so dots stay crisp and even
      const jitter = i >= normalized.length ? 0.012 : 0;
      sampled.push({
        x: src.x + (rand() - 0.5) * jitter,
        y: src.y + (rand() - 0.5) * jitter,
        b: src.b,
      });
    }

    // Sort slightly by x so morph sweep flows smoothly left-to-right
    sampled.sort((a, b) => a.x - b.x + (a.y - b.y) * 0.2);
    onReady(sampled);
  };
  img.src = '/codewhale-mark.png';
}

export function LoginDotMorphCanvas() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const rand = seededRandom(1337);

    // Precompute State 0: 3D Dotted Constellation Network
    const networkPts = buildNetworkGeometry(PARTICLE_COUNT);
    // Precompute State 1: Whale Logo (upgrades seamlessly once /codewhale-mark.png loads)
    let whalePts: WhalePoint[] = buildFallbackWhalePoints(PARTICLE_COUNT);
    sampleCodeWhaleLogo(PARTICLE_COUNT, (loaded) => {
      whalePts = loaded;
    });

    // Precompute State 2: Ocean Grid Coordinates (62 cols x 30 rows = 1860 particles)
    const oceanCols = 62;
    const oceanRows = Math.ceil(PARTICLE_COUNT / oceanCols);
    const oceanMeta = Array.from({ length: PARTICLE_COUNT }, (_, i) => {
      const col = i % oceanCols;
      const row = Math.floor(i / oceanCols);
      return {
        u: (col / (oceanCols - 1)) * 2 - 1, // -1..1
        v: row / Math.max(1, oceanRows - 1), // 0 (horizon)..1 (foreground)
      };
    });

    // Per-particle morph stagger & swirl phase
    const stagger = Float32Array.from({ length: PARTICLE_COUNT }, () => rand() * 0.26);
    const swirlAngle = Float32Array.from({ length: PARTICLE_COUNT }, () => rand() * Math.PI * 2);

    let width = 0;
    let height = 0;
    let dpr = 1;
    let pointerX = 0;
    let pointerY = 0;
    let smoothX = 0;
    let smoothY = 0;
    let rafId = 0;

    const resize = () => {
      const rect = canvas.getBoundingClientRect();
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = Math.max(1, Math.floor(rect.width));
      height = Math.max(1, Math.floor(rect.height));
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    const onPointerMove = (e: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      pointerX = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
      pointerY = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
    };

    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(canvas);
    window.addEventListener('pointermove', onPointerMove, { passive: true });

    const startMs = performance.now();

    const evalState = (
      stateIdx: number,
      i: number,
      t: number,
      rotY: number,
      rotX: number,
      cx: number,
      cy: number,
      unit: number,
    ): { x: number; y: number; size: number; alpha: number } => {
      if (stateIdx === 0) {
        // State 0: 3D Dotted Constellation Network (Screenshot 1)
        const p = networkPts[i];
        const cosY = Math.cos(rotY);
        const sinY = Math.sin(rotY);
        const cosX = Math.cos(rotX);
        const sinX = Math.sin(rotX);

        const x1 = p.pos.x * cosY - p.pos.z * sinY;
        const z1 = p.pos.x * sinY + p.pos.z * cosY;
        const y2 = p.pos.y * cosX - z1 * sinX;
        const z2 = p.pos.y * sinX + z1 * cosX;

        const fov = 2.6;
        const persp = fov / (fov + z2 + 0.65);
        const sx = cx + x1 * unit * 0.92 * persp;
        const sy = cy + y2 * unit * 0.92 * persp;
        const depthFade = Math.max(0.2, Math.min(1, 0.72 - z2 * 0.42));
        return {
          x: sx,
          y: sy,
          size: p.isNode ? 2.15 * persp : 1.75 * persp,
          alpha: p.b * depthFade,
        };
      }

      if (stateIdx === 1) {
        // State 1: Exact CodeWhale Pixel Logo with subtle living swim motion
        const wp = whalePts[i];
        const swimY = Math.sin(t * 2.1 - wp.x * 3.4) * 0.022;
        const breathe = 1 + Math.sin(t * 1.4) * 0.015;
        const sx = cx + wp.x * unit * 0.96 * breathe + smoothX * 14;
        const sy = cy + (wp.y + swimY) * unit * 0.96 * breathe + smoothY * 10;
        const shimmer = 0.82 + 0.18 * Math.sin(t * 3.2 + wp.x * 6 + wp.y * 4);
        return {
          x: sx,
          y: sy,
          size: 2.15,
          alpha: Math.min(1, wp.b * shimmer),
        };
      }

      // State 2: Rolling 3D Stippled Monochrome Ocean
      const om = oceanMeta[i];
      const worldX = om.u * 1.65;
      const z = (1 - om.v) * 2.2 + 0.35;
      const persp = 2.4 / (2.4 + z * 0.8);

      const wave1 = Math.sin(worldX * 2.7 + t * 1.9 - z * 1.85);
      const wave2 = Math.cos(worldX * 1.5 - z * 2.8 + t * 1.35);
      const wave3 = Math.sin((worldX - z) * 4.1 + t * 2.4) * 0.35;
      const elev = (wave1 * 0.52 + wave2 * 0.42 + wave3 * 0.28) * (0.28 + om.v * 0.72);
      const crest = Math.max(0, Math.min(1, (elev + 0.8) / 1.6));

      const horizonY = height * 0.28;
      const depthY = horizonY + Math.pow(om.v, 1.15) * (height * 0.64);
      const sx = cx + (worldX * width * 0.46 + smoothX * 18) * persp;
      const sy = depthY - elev * 46 * persp + smoothY * 8 * om.v;

      const edgeFade = Math.max(0, 1 - Math.pow(Math.abs(om.u) * 0.92, 2.8));
      const rowFade = Math.sin(Math.min(1, om.v * 1.25) * Math.PI * 0.5);
      const alpha = rowFade * edgeFade * (0.14 + Math.pow(crest, 1.5) * 0.84);
      const size = (1.35 + Math.pow(crest, 1.6) * 1.15) * (0.72 + om.v * 0.45);
      return { x: sx, y: sy, size, alpha };
    };

    const draw = (now: number) => {
      const t = reducedMotion ? 0.5 : (now - startMs) * 0.001;
      smoothX += (pointerX - smoothX) * 0.045;
      smoothY += (pointerY - smoothY) * 0.045;

      ctx.clearRect(0, 0, width, height);

      const cx = width * 0.5;
      const cy = height * 0.5;
      const unit = Math.min(width, height) * 0.42;

      const rotY = t * 0.24 + smoothX * 0.32;
      const rotX = 0.22 + Math.sin(t * 0.19) * 0.14 + smoothY * 0.22;

      const cycleT = t % CYCLE_SEC;
      const currentState = Math.floor(cycleT / PHASE_TOTAL_SEC) % 3;
      const nextState = (currentState + 1) % 3;
      const localT = cycleT - currentState * PHASE_TOTAL_SEC;
      const morphRaw =
        localT <= PHASE_HOLD_SEC
          ? 0
          : Math.min(1, (localT - PHASE_HOLD_SEC) / PHASE_MORPH_SEC);

      for (let i = 0; i < PARTICLE_COUNT; i++) {
        let px: number;
        let py: number;
        let pSize: number;
        let pAlpha: number;

        if (morphRaw <= 0.0001) {
          const a = evalState(currentState, i, t, rotY, rotX, cx, cy, unit);
          px = a.x;
          py = a.y;
          pSize = a.size;
          pAlpha = a.alpha;
        } else {
          const delay = stagger[i];
          const localProgress = Math.max(
            0,
            Math.min(1, (morphRaw - delay) / Math.max(0.01, 1 - delay)),
          );
          const e = easeInOutCubic(localProgress);
          const a = evalState(currentState, i, t, rotY, rotX, cx, cy, unit);
          const b = evalState(nextState, i, t, rotY, rotX, cx, cy, unit);

          // Gentle mid-flight organic arc so dots flow smoothly like particles in water
          const arc = Math.sin(e * Math.PI) * 18;
          const ang = swirlAngle[i];
          px = a.x + (b.x - a.x) * e + Math.cos(ang) * arc;
          py = a.y + (b.y - a.y) * e + Math.sin(ang) * arc;
          pSize = a.size + (b.size - a.size) * e;
          pAlpha = a.alpha + (b.alpha - a.alpha) * e;
        }

        if (pAlpha < 0.03 || px < -8 || px > width + 8 || py < -8 || py > height + 8) {
          continue;
        }

        // Crisp dithered square pixel dot matching the reference screenshots
        const s = Math.max(1.2, pSize);
        ctx.fillStyle = `rgba(244, 245, 248, ${pAlpha.toFixed(3)})`;
        ctx.fillRect(Math.round(px - s * 0.5), Math.round(py - s * 0.5), s, s);
      }

      if (!reducedMotion) {
        rafId = window.requestAnimationFrame(draw);
      }
    };

    rafId = window.requestAnimationFrame(draw);

    return () => {
      window.cancelAnimationFrame(rafId);
      ro.disconnect();
      window.removeEventListener('pointermove', onPointerMove);
    };
  }, []);

  return <canvas ref={canvasRef} className="login-art__canvas" aria-hidden="true" />;
}
