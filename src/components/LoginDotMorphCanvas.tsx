import { useEffect, useRef } from 'react';

export const LOGIN_SCENE_COUNT = 5;

interface LoginDotMorphCanvasProps {
  activeScene: number;
}

const PARTICLE_COUNT = 2200;

interface Vec3 {
  x: number;
  y: number;
  z: number;
}

interface GlyphPoint {
  x: number;
  y: number;
  b: number;
  ch?: string;
}

function seededRandom(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 4294967296;
  };
}

/**
 * Scene 0: 3D Dotted Constellation Network (dot clusters + dotted edges).
 */
function buildNetworkGeometry(count: number) {
  const rand = seededRandom(4207);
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
    { pos: { x: -0.48, y: -0.46, z: -0.48 }, radius: 0.046 },
    { pos: { x: 0.18, y: -0.34, z: 0.44 }, radius: 0.054 },
    { pos: { x: -0.14, y: -0.12, z: -0.18 }, radius: 0.058 },
    { pos: { x: 0.34, y: -0.06, z: 0.18 }, radius: 0.056 },
    { pos: { x: -0.36, y: 0.14, z: 0.42 }, radius: 0.05 },
    { pos: { x: 0.08, y: 0.26, z: -0.34 }, radius: 0.052 },
    { pos: { x: 0.54, y: 0.22, z: -0.12 }, radius: 0.05 },
    { pos: { x: -0.04, y: -0.48, z: -0.16 }, radius: 0.044 },
  ];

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
      .map((n, j) => ({
        j,
        d: Math.hypot(nodes[i].pos.x - n.pos.x, nodes[i].pos.y - n.pos.y, nodes[i].pos.z - n.pos.z),
      }))
      .filter((item) => item.j !== i)
      .sort((a, b) => a.d - b.d);

    for (let k = 0; k < 4; k++) {
      if (dists[k]) addEdge(i, dists[k].j);
    }
  }

  const pts: Array<{ pos: Vec3; b: number; isNode: boolean }> = [];
  const nodeBudget = Math.floor(count * 0.36);
  const edgeBudget = count - nodeBudget;

  for (let i = 0; i < nodeBudget; i++) {
    const node = nodes[i % nodes.length];
    const theta = rand() * Math.PI * 2;
    const phi = Math.acos(2 * rand() - 1);
    const r = node.radius * Math.cbrt(rand());
    pts.push({
      pos: {
        x: node.pos.x + r * Math.sin(phi) * Math.cos(theta),
        y: node.pos.y + r * Math.sin(phi) * Math.sin(theta),
        z: node.pos.z + r * Math.cos(phi),
      },
      b: 0.74 + rand() * 0.26,
      isNode: true,
    });
  }

  for (let i = 0; i < edgeBudget; i++) {
    const [aIdx, bIdx] = edges[i % edges.length];
    const a = nodes[aIdx].pos;
    const b = nodes[bIdx].pos;
    const steps = 24;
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
 * Scene 1: Fallback pixel-cherry silhouette until `/codecherry-mark.png` decodes.
 */
function buildFallbackCherryPoints(count: number): GlyphPoint[] {
  const rand = seededRandom(991);
  const pts: GlyphPoint[] = [];
  let guard = 0;

  while (pts.length < count && guard < count * 35) {
    guard++;
    const x = (rand() * 2 - 1) * 0.85;
    const y = (rand() * 2 - 1) * 0.9;

    // Twin cherry bowls at bottom
    const dLeft = Math.hypot((x + 0.28) / 0.28, (y - 0.34) / 0.26);
    const dRight = Math.hypot((x - 0.28) / 0.28, (y - 0.34) / 0.26);
    const inLeft = dLeft <= 1 && dLeft >= 0.72;
    const inRight = dRight <= 1 && dRight >= 0.72;
    // Curved stems meeting near (0.0, -0.45)
    const inStemL = y >= -0.48 && y <= 0.14 && Math.abs(x - (-0.02 - (y + 0.48) * 0.42)) < 0.038;
    const inStemR = y >= -0.48 && y <= 0.14 && Math.abs(x - (0.02 + (y + 0.48) * 0.42)) < 0.038;
    // Leaf on top-right
    const inLeaf = x >= 0.02 && x <= 0.38 && y >= -0.66 && y <= -0.38 && Math.hypot((x - 0.2) / 0.18, (y + 0.52) / 0.1) <= 1;

    if (inLeft || inRight || inStemL || inStemR || inLeaf) {
      pts.push({ x: Math.round(x * 36) / 36, y: Math.round(y * 36) / 36, b: 0.7 + rand() * 0.3 });
    }
  }
  while (pts.length < count) {
    pts.push(pts[pts.length % Math.max(1, pts.length)] ?? { x: 0, y: 0, b: 0.8 });
  }
  return pts;
}

function sampleCodeCherryLogo(count: number, onReady: (pts: GlyphPoint[]) => void) {
  const img = new Image();
  img.crossOrigin = 'anonymous';
  img.onload = () => {
    const off = document.createElement('canvas');
    const w = 168;
    const h = Math.max(64, Math.round((img.height / Math.max(1, img.width)) * w));
    off.width = w;
    off.height = h;
    const ctx = off.getContext('2d');
    if (!ctx) return;

    ctx.clearRect(0, 0, w, h);
    ctx.drawImage(img, 0, 0, w, h);
    const data = ctx.getImageData(0, 0, w, h).data;

    const raw: GlyphPoint[] = [];
    const step = 2;
    let minX = w;
    let maxX = 0;
    let minY = h;
    let maxY = 0;

    for (let y = 0; y < h; y += step) {
      for (let x = 0; x < w; x += step) {
        const idx = (y * w + x) * 4;
        const luma = (0.299 * data[idx] + 0.587 * data[idx + 1] + 0.114 * data[idx + 2]) / 255;
        if (data[idx + 3] > 45 && luma > 0.22) {
          if (x < minX) minX = x;
          if (x > maxX) maxX = x;
          if (y < minY) minY = y;
          if (y > maxY) maxY = y;
          raw.push({ x, y, b: Math.min(1, 0.35 + luma * 0.7) });
        }
      }
    }

    if (raw.length < 40) return;

    const scale = Math.max(Math.max(1, maxX - minX), Math.max(1, maxY - minY)) * 0.56;
    const cx = (minX + maxX) * 0.5;
    const cy = (minY + maxY) * 0.5;
    const normalized = raw.map((p) => ({ x: (p.x - cx) / scale, y: (p.y - cy) / scale, b: p.b }));

    const rand = seededRandom(2026);
    const sampled: GlyphPoint[] = [];
    for (let i = 0; i < count; i++) {
      const src = normalized[i % normalized.length];
      const jitter = i >= normalized.length ? 0.011 : 0;
      sampled.push({
        x: src.x + (rand() - 0.5) * jitter,
        y: src.y + (rand() - 0.5) * jitter,
        b: src.b,
      });
    }
    sampled.sort((a, b) => a.x - b.x + (a.y - b.y) * 0.2);
    onReady(sampled);
  };
  img.src = '/codecherry-mark.png';
}

/**
 * Scene 2: ASCII Thinker silhouette + subtle starfield (matching uploaded Thinker reference).
 */
const THINKER_ASCII = [
  '                .sTHsN.                 ',
  '              .sTHINKTHIN.              ',
  '             HINKTHINKTHIb              ',
  '            .KTHINKTP**KD`D.   ...      ',
  '          .*:""` .sKs..:KTHINKTHINKTs.  ',
  '                   **"H`NKTHINKTHINKTHI.',
  '               b."ssNY  `:"THINKTHINKTH ',
  '              .s`::.  `   .ANKTHINKTHINYA',
  '             :YKTHIP:      INK:HINKTY.*. ',
  '             `:INKP `       `"`jKTHI.. " ',
  '              `*HIl          .HINKTH`,,, ',
  '               ::HA`         dKTHIP`` *:.',
  '               KYHb          HINKTH   ,-:',
  '               I`KT          :THINY   `,:',
  '               ` INb  ..sTHINKTl      .`.',
  '                 ..HsNKTHINKTssNY  :ss*`:',
  '              ..sTHINKP***"""""`   -":sHINKT:',
  '          .sHINLAHC"` .`         :KTHINKTHIP`',
  '        .THINKTHINP"HINKTHINs.    "****` .s:',
  '      dHINKTH``K:H.``THIP""""""" `       `""',
  '      *::.    `  ""     `sI:"`           `" ',
  '                          sIN.      ......sssssKTs.',
  '                          `s:`Y. "YNKTH*NPTH:.KT""`',
  '                            `.   ` `r-.s:I"sT:- *""',
  '                                     .`-s7s.: `""` ',
  '                                     .:, "":.  *.` ',
  '                                     "` .s."``."`  ',
  '                                        `s*-`;.*.  ',
  '                                         :-..:`"`  ',
  '                                  :.  `K:.sN.... ; ',
  '                               .. .db..`INKTHIs:*` ',
  '                       .:       .THIPKTPJNKTHI"ss-`NK`',
  '                       dl   sdINKTHP,KTHINKTbs-,Tr.`',
  '                      SI. sINKTHIN`dHINKTHINP.7.vr..',
  '                    s.dTHs:.THY*ssHINKTHIslT-.N;s.`s.',
  '                    sTYdNKPHsNPTH:NKTHINKTHIlKTs:NKs`INb.',
  '                  s:IP*I*7NKTHINKTHINKTHINK`sINKA  ,"-**`',
  '                  `- l*; -*NsT.`*KTHINKTHINK:Hs-**:s`-.` ',
  '                    *  --sI-..`.  `-YNKTHIbds*"s*`"  `   ',
  '                        .s"**""`-s-THINs""`` `           ',
];

function buildThinkerPoints(count: number): GlyphPoint[] {
  const rand = seededRandom(7701);
  const glyphPts: GlyphPoint[] = [];
  const rows = THINKER_ASCII.length;
  const maxCols = Math.max(...THINKER_ASCII.map((r) => r.length));

  for (let r = 0; r < rows; r++) {
    const line = THINKER_ASCII[r];
    for (let c = 0; c < line.length; c++) {
      const ch = line[c];
      if (ch === ' ') continue;
      const nx = ((c / maxCols) * 2 - 1) * 0.92;
      const ny = ((r / rows) * 2 - 1) * 0.88;
      const isHeavy = /[A-Z0-9#*]/.test(ch);
      glyphPts.push({
        x: nx,
        y: ny,
        b: isHeavy ? 0.94 : 0.62,
        ch,
      });
    }
  }

  const pts: GlyphPoint[] = [];
  // 88% form the crisp ASCII Thinker silhouette; 12% form the sparse ambient starfield
  const figureBudget = Math.floor(count * 0.88);
  for (let i = 0; i < figureBudget; i++) {
    const src = glyphPts[i % glyphPts.length];
    const jitter = i >= glyphPts.length ? 0.008 : 0;
    pts.push({
      x: src.x + (rand() - 0.5) * jitter,
      y: src.y + (rand() - 0.5) * jitter,
      b: src.b,
      ch: src.ch,
    });
  }
  for (let i = figureBudget; i < count; i++) {
    pts.push({
      x: (rand() * 2 - 1) * 1.35,
      y: (rand() * 2 - 1) * 1.05,
      b: 0.28 + rand() * 0.55,
      ch: '.',
    });
  }

  return pts;
}

/**
 * Scene 3: Stippled Organic Tree (gnarled trunk, branching boughs, dense foliage canopy + ground scatter)
 * matching the uploaded stippled tree reference.
 */
function buildTreePoints(count: number): GlyphPoint[] {
  const rand = seededRandom(5519);
  const pts: GlyphPoint[] = [];

  // Helper: sample points along a tapered curved branch segment
  const sampleSegment = (
    x0: number,
    y0: number,
    x1: number,
    y1: number,
    w0: number,
    w1: number,
    n: number,
    brightness: number,
  ) => {
    const dx = x1 - x0;
    const dy = y1 - y0;
    const len = Math.max(0.001, Math.hypot(dx, dy));
    const nx = -dy / len;
    const ny = dx / len;
    for (let i = 0; i < n; i++) {
      const t = rand();
      const w = w0 + (w1 - w0) * t;
      // Concentrate slightly more dots along bark edges for dramatic chiaroscuro highlight
      const edgeBias = (rand() < 0.55 ? (rand() < 0.5 ? -1 : 1) * (0.65 + rand() * 0.35) : (rand() * 2 - 1) * 0.7);
      const offset = edgeBias * w;
      const curve = Math.sin(t * Math.PI) * 0.025;
      pts.push({
        x: x0 + dx * t + nx * (offset + curve),
        y: y0 + dy * t + ny * (offset + curve),
        b: brightness * (0.6 + Math.abs(edgeBias) * 0.4),
      });
    }
  };

  // 1. Gnarled main trunk + roots
  sampleSegment(-0.02, 0.58, 0.03, 0.16, 0.115, 0.068, 260, 0.92);
  sampleSegment(-0.05, 0.58, -0.22, 0.63, 0.05, 0.015, 55, 0.82);
  sampleSegment(0.04, 0.58, 0.22, 0.62, 0.05, 0.015, 55, 0.82);

  // 2. Primary twisted limbs radiating upward/outward
  const limbs: Array<[number, number, number, number, number, number, number]> = [
    [0.01, 0.2, -0.34, -0.02, 0.052, 0.018, 90],
    [0.02, 0.18, -0.18, -0.26, 0.048, 0.016, 85],
    [0.04, 0.17, 0.16, -0.3, 0.05, 0.016, 85],
    [0.05, 0.21, 0.42, -0.04, 0.046, 0.016, 80],
    [-0.24, 0.04, -0.52, -0.08, 0.024, 0.01, 45],
    [0.24, -0.08, 0.56, -0.16, 0.024, 0.01, 45],
  ];
  for (const [x0, y0, x1, y1, w0, w1, n] of limbs) {
    sampleSegment(x0, y0, x1, y1, w0, w1, n, 0.86);
  }

  // 3. Dense organic stippled foliage canopy clusters (cloud-like layered crown)
  const clusters: Array<{ cx: number; cy: number; rx: number; ry: number; weight: number }> = [
    { cx: -0.52, cy: -0.05, rx: 0.28, ry: 0.22, weight: 1.0 },
    { cx: -0.34, cy: -0.26, rx: 0.29, ry: 0.24, weight: 1.1 },
    { cx: -0.06, cy: -0.46, rx: 0.34, ry: 0.26, weight: 1.3 },
    { cx: 0.22, cy: -0.44, rx: 0.3, ry: 0.25, weight: 1.25 },
    { cx: 0.44, cy: -0.22, rx: 0.31, ry: 0.24, weight: 1.15 },
    { cx: 0.56, cy: 0.02, rx: 0.26, ry: 0.21, weight: 0.95 },
    { cx: -0.16, cy: -0.18, rx: 0.26, ry: 0.2, weight: 0.85 },
    { cx: 0.22, cy: -0.12, rx: 0.28, ry: 0.2, weight: 0.85 },
    { cx: 0.06, cy: -0.62, rx: 0.24, ry: 0.16, weight: 0.9 },
  ];

  const groundBudget = 240;
  const canopyBudget = Math.max(200, count - pts.length - groundBudget);

  for (let i = 0; i < canopyBudget; i++) {
    const cl = clusters[Math.floor(rand() * clusters.length)];
    const angle = rand() * Math.PI * 2;
    const dist = Math.pow(rand(), 0.58);
    const x = cl.cx + Math.cos(angle) * cl.rx * dist;
    const y = cl.cy + Math.sin(angle) * cl.ry * dist;
    // Highlight upper-left & outer rim of foliage like dramatic moonlight stippling
    const rimBoost = dist > 0.65 ? 0.32 : 0;
    const topLight = Math.max(0, (-y + 0.35) * 0.38);
    pts.push({
      x,
      y,
      b: Math.min(0.95, 0.24 + rand() * 0.36 + rimBoost + topLight),
    });
  }

  // 4. Scattered glowing ground particles beneath the roots
  while (pts.length < count) {
    const angle = rand() * Math.PI * 2;
    const r = Math.pow(rand(), 0.62);
    const x = Math.cos(angle) * 0.78 * r;
    const y = 0.62 + Math.sin(angle) * 0.13 * r;
    pts.push({
      x,
      y,
      b: 0.22 + (1 - r) * 0.56 * rand(),
    });
  }

  return pts.slice(0, count);
}

export function LoginDotMorphCanvas({ activeScene }: LoginDotMorphCanvasProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const sceneRef = useRef<number>(activeScene);

  useEffect(() => {
    sceneRef.current = ((activeScene % LOGIN_SCENE_COUNT) + LOGIN_SCENE_COUNT) % LOGIN_SCENE_COUNT;
  }, [activeScene]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const rand = seededRandom(1337);

    // Precompute all 5 formations
    const networkPts = buildNetworkGeometry(PARTICLE_COUNT);
    let logoPts: GlyphPoint[] = buildFallbackCherryPoints(PARTICLE_COUNT);
    sampleCodeCherryLogo(PARTICLE_COUNT, (loaded) => {
      logoPts = loaded;
    });
    const thinkerPts = buildThinkerPoints(PARTICLE_COUNT);
    const treePts = buildTreePoints(PARTICLE_COUNT);

    // Scene 4: Ocean Grid (64 x 35 ~ 2200 particles)
    const oceanCols = 64;
    const oceanRows = Math.ceil(PARTICLE_COUNT / oceanCols);
    const oceanMeta = Array.from({ length: PARTICLE_COUNT }, (_, i) => ({
      u: ((i % oceanCols) / (oceanCols - 1)) * 2 - 1,
      v: Math.floor(i / oceanCols) / Math.max(1, oceanRows - 1),
    }));

    // Interruptible spring presentation state per particle (Apple Fluid Interfaces: animate from current value + velocity)
    const curX = new Float32Array(PARTICLE_COUNT);
    const curY = new Float32Array(PARTICLE_COUNT);
    const velX = new Float32Array(PARTICLE_COUNT);
    const velY = new Float32Array(PARTICLE_COUNT);
    const curSize = new Float32Array(PARTICLE_COUNT);
    const curAlpha = new Float32Array(PARTICLE_COUNT);
    const stiffnessVar = Float32Array.from({ length: PARTICLE_COUNT }, () => 22 + rand() * 14);
    let initialized = false;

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
    let prevMs = startMs;

    const computeTarget = (
      sceneIdx: number,
      i: number,
      t: number,
      rotY: number,
      rotX: number,
      cx: number,
      cy: number,
      unit: number,
    ): { x: number; y: number; size: number; alpha: number; ch?: string } => {
      // Scene 0: 3D Dotted Constellation Network
      if (sceneIdx === 0) {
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
        return {
          x: cx + x1 * unit * 0.92 * persp,
          y: cy + y2 * unit * 0.92 * persp,
          size: p.isNode ? 2.2 * persp : 1.75 * persp,
          alpha: p.b * Math.max(0.2, Math.min(1, 0.72 - z2 * 0.42)),
        };
      }

      // Scene 1: Exact CodeCherry Pixel Logo
      if (sceneIdx === 1) {
        const cp = logoPts[i];
        const floatY = Math.sin(t * 1.9 - cp.x * 2.8) * 0.018;
        const breathe = 1 + Math.sin(t * 1.4) * 0.014;
        return {
          x: cx + cp.x * unit * 0.96 * breathe + smoothX * 14,
          y: cy + (cp.y + floatY) * unit * 0.96 * breathe + smoothY * 10,
          size: 2.15,
          alpha: Math.min(1, cp.b * (0.82 + 0.18 * Math.sin(t * 3.0 + cp.x * 6))),
        };
      }

      // Scene 2: ASCII Thinker
      if (sceneIdx === 2) {
        const tp = thinkerPts[i];
        const sway = Math.sin(t * 1.1 + tp.y * 2.2) * 0.006;
        const twinkle =
          tp.ch === '.' ? 0.45 + 0.55 * Math.sin(t * 2.4 + i * 0.7) : 0.88 + 0.12 * Math.sin(t * 1.8 + tp.x * 5);
        return {
          x: cx + (tp.x + sway) * unit * 0.95 + smoothX * 12,
          y: cy + tp.y * unit * 0.95 + smoothY * 8,
          size: tp.ch === '.' ? 1.6 : 2.1,
          alpha: Math.min(1, tp.b * twinkle),
          ch: tp.ch,
        };
      }

      // Scene 3: Stippled Organic Tree
      if (sceneIdx === 3) {
        const tr = treePts[i];
        // Gentle breeze sway stronger near canopy top
        const canopyFactor = Math.max(0, 0.55 - tr.y);
        const breeze = Math.sin(t * 1.55 + tr.x * 2.8) * 0.018 * canopyFactor;
        const rustle = Math.cos(t * 2.4 + tr.y * 5.0 + i * 0.13) * 0.005 * canopyFactor;
        return {
          x: cx + (tr.x + breeze) * unit * 1.04 + smoothX * 14,
          y: cy + (tr.y + rustle) * unit * 1.04 + smoothY * 9,
          size: tr.y > 0.55 ? 1.55 : 1.85,
          alpha: tr.b,
        };
      }

      // Scene 4: Rolling 3D Stippled Monochrome Ocean
      const om = oceanMeta[i];
      const worldX = om.u * 1.65;
      const z = (1 - om.v) * 2.2 + 0.35;
      const persp = 2.4 / (2.4 + z * 0.8);
      const wave1 = Math.sin(worldX * 2.7 + t * 1.85 - z * 1.85);
      const wave2 = Math.cos(worldX * 1.5 - z * 2.8 + t * 1.3);
      const wave3 = Math.sin((worldX - z) * 4.1 + t * 2.35) * 0.35;
      const elev = (wave1 * 0.52 + wave2 * 0.42 + wave3 * 0.28) * (0.28 + om.v * 0.72);
      const crest = Math.max(0, Math.min(1, (elev + 0.8) / 1.6));

      const horizonY = height * 0.22;
      const depthY = horizonY + Math.pow(om.v, 1.15) * (height * 0.52);
      const edgeFade = Math.max(0, 1 - Math.pow(Math.abs(om.u) * 0.92, 2.8));
      const rowFade = Math.sin(Math.min(1, om.v * 1.25) * Math.PI * 0.5);

      return {
        x: cx + (worldX * width * 0.46 + smoothX * 18) * persp,
        y: depthY - elev * 42 * persp + smoothY * 8 * om.v,
        size: (1.35 + Math.pow(crest, 1.6) * 1.15) * (0.72 + om.v * 0.45),
        alpha: rowFade * edgeFade * (0.14 + Math.pow(crest, 1.5) * 0.84),
      };
    };

    const draw = (now: number) => {
      const dt = Math.min(0.04, Math.max(0.004, (now - prevMs) * 0.001));
      prevMs = now;
      const t = reducedMotion ? 0.5 : (now - startMs) * 0.001;

      smoothX += (pointerX - smoothX) * 0.05;
      smoothY += (pointerY - smoothY) * 0.05;

      ctx.clearRect(0, 0, width, height);

      // Anchor artwork slightly above vertical center to leave serene room for the bottom live code showcase card
      const cx = width * 0.5;
      const cy = height * 0.4;
      const unit = Math.min(width * 0.44, height * 0.34);

      const rotY = t * 0.24 + smoothX * 0.32;
      const rotX = 0.22 + Math.sin(t * 0.19) * 0.14 + smoothY * 0.22;
      const sceneIdx = sceneRef.current;

      const drawAscii = sceneIdx === 2;
      if (drawAscii) {
        ctx.font = '600 9.5px "IBM Plex Mono", ui-monospace, monospace';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
      }

      const isLight = document.documentElement.dataset.theme === 'light';
      const dotRgb = isLight ? '15, 15, 18' : '244, 245, 248';

      for (let i = 0; i < PARTICLE_COUNT; i++) {
        const target = computeTarget(sceneIdx, i, t, rotY, rotX, cx, cy, unit);

        if (!initialized || reducedMotion) {
          curX[i] = target.x;
          curY[i] = target.y;
          velX[i] = 0;
          velY[i] = 0;
          curSize[i] = target.size;
          curAlpha[i] = target.alpha;
        } else {
          // Critically damped spring (dampingRatio = 1.0 -> c = 2 * sqrt(k)) for zero-overshoot Apple fluid feel
          const k = stiffnessVar[i];
          const damping = 2 * Math.sqrt(k) * 0.96;
          const ax = (target.x - curX[i]) * k - velX[i] * damping;
          const ay = (target.y - curY[i]) * k - velY[i] * damping;
          velX[i] += ax * dt;
          velY[i] += ay * dt;
          curX[i] += velX[i] * dt;
          curY[i] += velY[i] * dt;
          curSize[i] += (target.size - curSize[i]) * Math.min(1, dt * 8);
          curAlpha[i] += (target.alpha - curAlpha[i]) * Math.min(1, dt * 7);
        }

        const alpha = curAlpha[i];
        const px = curX[i];
        const py = curY[i];
        if (alpha < 0.03 || px < -12 || px > width + 12 || py < -12 || py > height + 12) {
          continue;
        }

        const scaledAlpha = isLight ? Math.min(0.82, alpha * 0.72) : alpha;
        ctx.fillStyle = `rgba(${dotRgb}, ${scaledAlpha.toFixed(3)})`;
        if (drawAscii && target.ch && target.ch !== '.' && i % 2 === 0) {
          ctx.fillText(target.ch, px, py);
        } else {
          const s = Math.max(1.2, curSize[i]);
          ctx.fillRect(Math.round(px - s * 0.5), Math.round(py - s * 0.5), s, s);
        }
      }

      initialized = true;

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
