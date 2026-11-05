/*!
 * Virscidian hero microplate
 * Vanilla Three.js rebuild of the Spline scene prod.spline.design/HMdpCTcXRyNmdea6
 * (Spline file "Virscidian Wells Hero (Domatics)"). Scaler Marketing.
 *
 * Usage (Webflow): put an empty div with  data-hero-plate  inside the sticky hero background
 * and load this file as a module:
 *   <script type="module" src="https://cdn.jsdelivr.net/gh/Scaler-Marketing/virscidian@0.0.7/hero-plate.min.js"></script>
 *
 * Optional attributes on that div:
 *   data-scroll-target=".section_spline-hero"   element whose scroll progress drives the camera
 *                                                (default: closest header/section)
 *   data-load-trigger=".load-trigger"           element clicked once after the first frame
 *                                                (fires the existing "Hero Spline Loaded" fade-in);
 *                                                set to "none" to disable
 *
 * Rendering notes (matched against the Spline runtime pixel for pixel):
 *   - Spline's "Classic" colour pipeline shades on raw sRGB values (no linearisation, no tone mapping),
 *     so all colour maths here runs on raw values and the renderer writes them out untouched.
 *   - Spline tags its canvas as Display-P3. We do the same where the browser supports it and
 *     otherwise convert P3 -> sRGB in the shaders, so the saturation matches either way.
 */
import * as THREE from 'https://cdn.jsdelivr.net/npm/three@0.170.0/build/three.module.min.js';

export function heroPlateFactory(THREE) {
  /* ------------------------------------------------------------------ */
  /* Scene data pulled from the Spline file                              */
  /* ------------------------------------------------------------------ */
  const BG = '#0c343e';
  const PALETTE = { D: '#152430', G: '#1f8667', Y: '#74dbbc', R: '#c6c39e' };
  // Spline "Lighting" layer opacity per well type
  const LIGHT_MIX = { D: 0.4, G: 0.4, Y: 0.4, R: 1.0 };
  // Colour loop per type: 2s ease-in-out transition, 2s hold, repeat (12s loop, all wells in sync)
  const CYCLE = { G: 'GRY', R: 'RYG', Y: 'YGR' };
  const STEP = 2;
  const PERIOD = 12;
  // 12 plate columns (world x, right to left) x 8 rows (world y, bottom to top)
  const LAYOUT = [
    'DYDGDDDD', 'DYDGDDGD', 'DYDDDDGD', 'GDDDRDDD', 'GDGDRDRR', 'DYGDDYDD',
    'DYDDDYDD', 'DDDGDDDD', 'GDDGDDYD', 'GDRDDGYD', 'GDRDRGDR', 'DDDDRDDR'
  ];
  const WELL = { x0: 1569.7, y0: -902.6, z: -90.6, pitch: 244.855, scale: 4.0338 };
  const PLATE = { pos: [-1710.7892, 1275.6916, -181.1966], scale: 2.3593 };

  // The Spline board is only 12 x 8, so on tall screens the camera sees past its far edge (and on very
  // wide screens past its sides). We grow the board in those directions so no edge is ever on screen.
  // The front lip stays exactly where it was. Plate-local hole grid: columns i, rows j (j < 0 = far side).
  const GRID = { i0: -3, i1: 15, j0: -15, j1: 7 };
  const EXTRA_COLOUR = 0.3; // share of coloured wells in the added area (the original plate is ~35%)
  // well type for column c / row r (original 12 x 8 from LAYOUT, the rest from a fixed hash)
  function wellType(c, r) {
    if (c >= 0 && c < 12 && r >= 0 && r < 8) return LAYOUT[c][r];
    const h = (n) => { const s = Math.sin(n) * 43758.5453; return s - Math.floor(s); };
    if (h(c * 12.9898 + r * 78.233) >= EXTRA_COLOUR) return 'D';
    return 'GYR'[Math.floor(h(c * 39.346 + r * 11.135) * 3)];
  }

  // Camera keyframes from the Webflow scroll interactions (progress 0..1).
  // desktop = Webflow main/medium/small breakpoints, mobile = tiny (< 480px)
  const CAM = {
    desktop: { smoothing: 0.9, a: [0.05, [2700, -2400, 3100], [0.610865, 0.523599, -0.261799]], b: [0.45, [200, -4900, 2900], [1.0472, 0, 0]] },
    mobile: { smoothing: 0.5, a: [0.05, [3400, -3000, 5500], [0.610865, 0.523599, -0.261799]], b: [0.45, [200, -6500, 4500], [1.0472, 0, 0]] }
  };

  // Frosted-plate blur: Gaussian sigma as a fraction of the render height (tuned against Spline screenshots).
  // A separable Gaussian rather than a mipmap lookup, so the frost stays smooth while the camera moves.
  const BLUR_SIGMA = 0.0095;
  // Strength of the wells' glass-rim matcap in the image seen *through* the frosted plate. The full
  // rim highlight (0.8) smeared into white streaks that slid around while scrolling; the wells
  // seen directly keep the full value.
  const UNDER_GLASS_MATCAP = 0.3;

  // Matcap "reflection_5" sampled in polar form: 48 angles (CCW from +x) x 20 radii
  const BUBBLE_R = [0, 0.15, 0.3, 0.4, 0.5, 0.6, 0.67, 0.73, 0.79, 0.84, 0.88, 0.91, 0.935, 0.955, 0.97, 0.98, 0.987, 0.993, 0.997, 1];
  const BUBBLE = '0,0,0,8,20,32,40,47,36,0,0,3,36,63,85,98,106,114,119,124|0,0,3,18,32,47,57,65,74,24,0,2,36,63,85,98,106,114,120,120|0,0,6,27,43,59,71,81,91,71,0,2,36,64,83,97,105,114,119,120|0,0,3,34,52,71,85,96,107,106,6,2,36,62,83,97,105,114,120,123|0,0,0,40,61,81,95,107,119,127,23,3,35,62,84,96,105,115,118,122|0,0,0,43,67,89,104,116,129,139,55,2,36,63,84,97,107,114,120,120|0,0,0,8,71,94,110,123,136,147,85,5,36,63,82,97,104,112,119,121|0,0,0,0,56,97,114,127,140,152,96,5,36,62,83,97,106,114,119,121|0,0,0,0,0,98,114,128,141,152,88,4,34,61,83,95,104,114,117,121|0,0,0,0,0,36,112,125,139,150,87,4,31,45,54,66,77,89,99,104|0,0,0,0,0,0,36,121,133,145,100,7,22,21,28,43,58,75,86,99|0,0,0,0,0,0,0,1,29,95,87,12,13,10,18,36,51,68,79,90|0,0,0,0,0,0,0,0,0,0,1,1,10,5,13,28,40,56,68,79|0,0,0,0,0,0,0,0,0,0,1,1,10,5,11,29,47,67,81,95|0,0,0,0,0,0,0,0,0,0,0,2,15,13,12,26,41,59,70,83|0,0,0,0,0,0,0,0,0,0,0,1,43,49,27,24,30,42,53,60|0,0,0,0,0,0,0,0,0,0,0,4,84,120,82,59,48,46,48,51|0,0,0,0,0,0,0,0,0,0,0,4,102,166,163,144,126,112,101,95|0,0,0,0,0,0,0,0,0,0,0,3,85,163,184,189,188,184,178,174|0,0,0,0,0,0,0,0,0,0,0,0,51,133,178,188,188,185,180,177|0,0,0,0,0,0,0,0,0,0,0,1,33,80,141,169,181,182,181,177|0,0,0,0,0,0,0,0,0,0,0,1,33,60,87,116,133,148,155,158|0,0,0,0,0,0,0,0,0,0,0,1,33,61,81,94,103,112,117,122|0,0,0,0,0,0,0,0,0,0,0,1,33,60,82,95,103,111,117,122|0,0,0,0,0,0,4,10,0,0,0,1,34,60,81,95,103,111,116,122|0,0,0,0,0,6,15,23,30,37,42,46,51,60,82,96,104,112,117,123|0,0,0,0,1,15,25,33,42,49,55,60,87,109,123,134,140,146,150,154|0,0,0,0,8,23,34,43,52,60,66,71,97,117,131,141,146,152,156,158|0,0,0,0,12,29,40,50,60,68,74,80,104,123,138,146,152,158,161,163|0,0,0,0,16,33,45,55,66,74,81,87,111,129,142,151,157,161,163,156|0,0,0,0,0,36,47,58,68,77,84,91,115,132,144,153,158,162,165,158|0,0,0,0,0,0,49,59,70,78,85,91,115,133,145,149,150,149,147,137|0,0,0,0,0,0,24,58,68,77,84,90,113,127,130,127,123,119,118,96|0,0,0,0,0,0,0,21,64,73,79,86,107,113,109,105,103,102,98,76|0,0,0,0,0,0,0,0,0,66,72,79,97,101,97,92,91,91,91,58|0,0,0,0,0,0,0,0,0,0,0,4,50,33,9,2,1,1,1,1|0,0,0,0,0,0,0,0,0,0,0,54,85,35,8,2,1,1,1,1|0,0,0,0,0,0,0,0,0,0,18,122,109,50,16,5,1,1,1,1|0,0,0,0,0,0,0,0,0,0,61,150,140,90,47,23,13,6,3,2|0,0,0,0,0,0,0,0,0,0,80,153,166,151,116,80,58,40,30,25|0,0,0,0,0,0,0,0,0,0,74,153,167,178,177,165,147,125,116,96|0,0,0,0,0,0,0,0,0,0,37,143,168,179,187,189,187,182,177,165|0,0,0,0,0,0,0,0,0,0,5,106,167,179,186,189,187,184,178,167|0,0,0,0,0,0,0,0,0,0,0,16,132,177,187,189,187,182,177,165|0,0,0,0,0,0,0,0,0,0,0,3,42,112,169,183,186,181,178,164|0,0,0,0,0,0,0,0,0,0,0,3,37,64,87,110,123,135,143,144|0,0,0,0,0,1,0,0,0,0,0,2,37,65,84,98,106,115,120,116|0,0,0,0,6,15,21,3,0,0,0,3,37,63,85,99,107,115,120,118'
    .split('|').map((r) => r.split(',').map(Number));

  // raw sRGB numbers, no colour management (Spline "Classic" pipeline)
  const raw = (hex) => new THREE.Color().setHex(parseInt(hex.slice(1), 16), THREE.LinearSRGBColorSpace);

  /* ------------------------------------------------------------------ */
  /* Matcaps (generated in code, no image downloads)                     */
  /* ------------------------------------------------------------------ */
  function canvasTexture(size, shade) {
    const c = document.createElement('canvas');
    c.width = c.height = size;
    const ctx = c.getContext('2d');
    const img = ctx.createImageData(size, size);
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        const v = Math.max(0, Math.min(255, Math.round(shade((x + 0.5) / size, (y + 0.5) / size))));
        const i = (y * size + x) * 4;
        img.data[i] = img.data[i + 1] = img.data[i + 2] = v;
        img.data[i + 3] = 255;
      }
    }
    ctx.putImageData(img, 0, 0);
    const tex = new THREE.CanvasTexture(c);
    tex.colorSpace = THREE.NoColorSpace;
    tex.generateMipmaps = true;
    tex.minFilter = THREE.LinearMipmapLinearFilter;
    return tex;
  }

  // "reflection_line": diagonal ramp with a hard cut (u right, v down, image space)
  function lineMatcap() {
    const ss = (a, b, x) => { const t = Math.min(1, Math.max(0, (x - a) / (b - a))); return t * t * (3 - 2 * t); };
    return canvasTexture(256, (u, v) => {
      const t = (u + 1.74 * v) * 128;
      if (t < 87) return 0;
      if (t < 192) return (t - 87) * 1.39;
      return 146 * (1 - ss(192, 196.5, t));
    });
  }

  // "reflection_5": glass bubble rim, rebuilt from the polar samples
  function bubbleMatcap() {
    const A = BUBBLE.length;
    const R = BUBBLE_R;
    const sample = (ai, r) => {
      const row = BUBBLE[ai];
      let k = 0;
      while (k < R.length - 2 && r > R[k + 1]) k++;
      const f = Math.min(1, Math.max(0, (r - R[k]) / (R[k + 1] - R[k])));
      return row[k] + (row[k + 1] - row[k]) * f;
    };
    return canvasTexture(256, (u, v) => {
      const dx = u * 2 - 1, dy = 1 - v * 2;
      const r = Math.min(1, Math.hypot(dx, dy) / 0.994);
      let th = Math.atan2(dy, dx);
      if (th < 0) th += Math.PI * 2;
      const a = (th / (Math.PI * 2)) * A;
      const a0 = Math.floor(a) % A, a1 = (a0 + 1) % A, fa = a - Math.floor(a);
      return sample(a0, r) * (1 - fa) + sample(a1, r) * fa;
    });
  }

  /* ------------------------------------------------------------------ */
  /* Geometry: Spline-style vector extrusion with rounded bevels         */
  /* ------------------------------------------------------------------ */
  function bez(p0, p1, p2, p3, t) {
    const u = 1 - t;
    return [
      u * u * u * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t * t * t * p3[0],
      u * u * u * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t * t * t * p3[1]
    ];
  }

  // pts: [position, controlPrevious?, controlNext?]
  function splinePath(pts, sub) {
    const P = pts.map(([p, cp, cn]) => [p, cp || p, cn || p]);
    const out = [];
    for (let i = 0; i < P.length; i++) {
      const [p, , cn] = P[i];
      const [q, cp] = P[(i + 1) % P.length];
      const curved = cn[0] !== p[0] || cn[1] !== p[1] || cp[0] !== q[0] || cp[1] !== q[1];
      const n = curved ? sub : 1;
      for (let s = 0; s < n; s++) out.push(bez(p, cn, cp, q, s / n));
    }
    return out.map(([x, y]) => new THREE.Vector2(x, y));
  }

  function ngon(cx, cy, r, n) {
    const out = [];
    for (let k = 0; k < n; k++) {
      const a = (k / n) * Math.PI * 2;
      out.push(new THREE.Vector2(cx + Math.cos(a) * r, cy + Math.sin(a) * r));
    }
    return out;
  }

  function orient(c, ccw) {
    let area = 0;
    for (let i = 0; i < c.length; i++) {
      const a = c[i], b = c[(i + 1) % c.length];
      area += a.x * b.y - b.x * a.y;
    }
    return (area > 0) === ccw ? c : c.slice().reverse();
  }

  // outward (away from material) vertex normals; outer contour CCW, holes CW
  function vertexNormals(c) {
    const n = c.length;
    const en = [];
    for (let i = 0; i < n; i++) {
      const a = c[i], b = c[(i + 1) % n];
      en.push(new THREE.Vector2(b.y - a.y, a.x - b.x).normalize());
    }
    return c.map((_, i) => en[(i - 1 + n) % n].clone().add(en[i]).normalize());
  }

  // capTris (optional): pre-built cap triangles (flat list of Vector2, 3 per triangle) on the inset
  // outline, used instead of earcut when there are hundreds of holes.
  // openBottom: skip the bottom cap and bottom bevel (for a part whose underside is buried in another).
  function extrude(outer, holes, depth, bevel, segs, capTris, openBottom) {
    const contours = [orient(outer, true), ...holes.map((h) => orient(h, false))];
    const P = [], N = [], I = [];
    const vtx = (x, y, z, nx, ny, nz) => { P.push(x, y, z); N.push(nx, ny, nz); return P.length / 3 - 1; };
    const tri = (a, b, c) => {
      const ax = P[a * 3], ay = P[a * 3 + 1], az = P[a * 3 + 2];
      const ux = P[b * 3] - ax, uy = P[b * 3 + 1] - ay, uz = P[b * 3 + 2] - az;
      const vx = P[c * 3] - ax, vy = P[c * 3 + 1] - ay, vz = P[c * 3 + 2] - az;
      const fx = uy * vz - uz * vy, fy = uz * vx - ux * vz, fz = ux * vy - uy * vx;
      const nx = N[a * 3] + N[b * 3] + N[c * 3], ny = N[a * 3 + 1] + N[b * 3 + 1] + N[c * 3 + 1], nz = N[a * 3 + 2] + N[b * 3 + 2] + N[c * 3 + 2];
      if (fx * nx + fy * ny + fz * nz < 0) I.push(a, c, b); else I.push(a, b, c);
    };

    const inset = capTris ? null : contours.map((c) => {
      const vn = vertexNormals(c);
      return c.map((p, k) => new THREE.Vector2(p.x - vn[k].x * bevel, p.y - vn[k].y * bevel));
    });
    const cap = (z, nz) => {
      if (capTris) {
        const b = P.length / 3;
        capTris.forEach((p) => vtx(p.x, p.y, z, 0, 0, nz));
        for (let k = 0; k < capTris.length; k += 3) tri(b + k, b + k + 1, b + k + 2);
        return;
      }
      const faces = THREE.ShapeUtils.triangulateShape(inset[0].slice(), inset.slice(1).map((h) => h.slice()));
      const base = P.length / 3;
      inset.forEach((ring) => ring.forEach((p) => vtx(p.x, p.y, z, 0, 0, nz)));
      faces.forEach((f) => tri(base + f[0], base + f[1], base + f[2]));
    };

    cap(depth, 1);

    // rounded bevel profile: [outward offset, z, normal xy weight, normal z]
    const prof = openBottom ? [[0, 0, 1, 0]] : [];
    for (let i = 0; i <= segs && !openBottom; i++) {
      const a = -Math.PI / 2 + (i / segs) * (Math.PI / 2);
      prof.push([bevel * Math.cos(a) - bevel, bevel + bevel * Math.sin(a), Math.cos(a), Math.sin(a)]);
    }
    for (let i = 0; i <= segs; i++) {
      const a = (i / segs) * (Math.PI / 2);
      prof.push([bevel * Math.cos(a) - bevel, depth - bevel + bevel * Math.sin(a), Math.cos(a), Math.sin(a)]);
    }
    for (const c of contours) {
      const vn = vertexNormals(c), n = c.length;
      const rings = prof.map(([off, z, nxy, nz]) => c.map((p, k) => vtx(p.x + vn[k].x * off, p.y + vn[k].y * off, z, vn[k].x * nxy, vn[k].y * nxy, nz)));
      for (let r = 0; r < rings.length - 1; r++) {
        for (let k = 0; k < n; k++) {
          const k2 = (k + 1) % n;
          tri(rings[r][k], rings[r][k2], rings[r + 1][k2]);
          tri(rings[r][k], rings[r + 1][k2], rings[r + 1][k]);
        }
      }
    }

    if (!openBottom) cap(0, -1);

    const g = new THREE.BufferGeometry();
    g.setAttribute('position', new THREE.Float32BufferAttribute(P, 3));
    g.setAttribute('normal', new THREE.Float32BufferAttribute(N, 3));
    g.setIndex(I);
    g.computeBoundingSphere();
    return g;
  }

  // plate outline (Spline units). With GRID = 0..11 x 0..7 this is exactly the Spline plate:
  // x 0..1488, y 0..-992, chamfered corners on the left, rounded on the right.
  const HOLE = { pitch: 104, r: 40, x0: 216, y0: -164 };
  const holeX = (i) => HOLE.x0 + HOLE.pitch * i;
  const holeY = (j) => HOLE.y0 - HOLE.pitch * j;
  function plateBounds() {
    return { L: holeX(GRID.i0) - 216, R: holeX(GRID.i1) + 128, T: holeY(GRID.j0) + 164, B: holeY(GRID.j1) - 100 };
  }

  function plateGeometry() {
    const { L, R, T, B } = plateBounds();
    const bevel = 2, n = 16, half = HOLE.pitch / 2;
    const outer = splinePath([
      [[L + 120, T]], [[L, T - 120]], [[L, B + 120]], [[L + 120, B]],
      [[R - 24, B], null, [R - 10.75, B]], [[R, B + 24], [R, B + 10.75]],
      [[R, T - 24], null, [R, T - 10.7452]], [[R - 24, T], [R - 10.75, T]]
    ], 4);
    const holes = [];
    for (let i = GRID.i0; i <= GRID.i1; i++) for (let j = GRID.j0; j <= GRID.j1; j++) holes.push(ngon(holeX(i), holeY(j), HOLE.r, n));

    // Cap triangles. Each grid cell is a square around its hole: a quad strip between the hole ring
    // (radius r + bevel, matching the bevelled wall) and 16 points on the square at the same angles.
    // Neighbouring cells share those square points exactly, so the surface is watertight.
    const snap = (v) => Math.round(v * 1e4) / 1e4;
    const sq = (i, j, k) => {
      const a = (k / n) * Math.PI * 2, c = Math.cos(a), s = Math.sin(a);
      const d = half / Math.max(Math.abs(c), Math.abs(s));
      return new THREE.Vector2(snap(holeX(i) + c * d), snap(holeY(j) + s * d));
    };
    const ring = (i, j, k) => {
      const a = (k / n) * Math.PI * 2;
      return new THREE.Vector2(holeX(i) + Math.cos(a) * (HOLE.r + bevel), holeY(j) + Math.sin(a) * (HOLE.r + bevel));
    };
    const tris = [];
    for (let i = GRID.i0; i <= GRID.i1; i++) {
      for (let j = GRID.j0; j <= GRID.j1; j++) {
        for (let k = 0; k < n; k++) {
          const h0 = ring(i, j, k), h1 = ring(i, j, k + 1), s0 = sq(i, j, k), s1 = sq(i, j, k + 1);
          tris.push(h0, s0, s1, h0, s1, h1);
        }
      }
    }
    // The rim between the bevelled outline and the cell grid (earcut, one simple hole).
    const outerCCW = orient(outer, true);
    const vn = vertexNormals(outerCCW);
    const rim = outerCCW.map((p, k) => new THREE.Vector2(p.x - vn[k].x * bevel, p.y - vn[k].y * bevel));
    const grid = [];
    for (let i = GRID.i0; i <= GRID.i1; i++) (i === GRID.i0 ? [5, 4, 3] : [6, 5, 4, 3]).forEach((k) => grid.push(sq(i, GRID.j0, k)));
    grid.push(sq(GRID.i1, GRID.j0, 2));
    for (let j = GRID.j0; j <= GRID.j1; j++) [1, 0, 15, 14].forEach((k) => grid.push(sq(GRID.i1, j, k)));
    for (let i = GRID.i1; i >= GRID.i0; i--) [13, 12, 11, 10].forEach((k) => grid.push(sq(i, GRID.j1, k)));
    for (let j = GRID.j1; j >= GRID.j0; j--) [9, 8, 7, 6].forEach((k) => grid.push(sq(GRID.i0, j, k)));
    const pts = rim.concat(grid);
    THREE.ShapeUtils.triangulateShape(rim.slice(), [grid.slice()]).forEach((f) => tris.push(pts[f[0]], pts[f[1]], pts[f[2]]));

    // the underside sits inside the base slab, so it is never seen
    return extrude(outer, holes, 100, bevel, 2, tris, true);
  }

  // base slab under the plate: 32 larger than the plate on every side, rounded corners
  function baseGeometry() {
    const p = plateBounds();
    const X0 = p.L, X1 = p.R + 64, T = p.T, B = p.B - 64;
    const outer = splinePath([
      [[X1, B + 32], [X1, B + 14.33]], [[X1, T - 32], null, [X1, T - 14.3269]],
      [[X1 - 32, T], [X1 - 14.33, T]], [[X0 + 32, T], null, [X0 + 14.3269, T]],
      [[X0, T - 32], [X0, T - 14.3269]], [[X0, B + 32], null, [X0, B + 14.33]],
      [[X0 + 32, B], [X0 + 14.3269, B]], [[X1 - 32, B], null, [X1 - 14.33, B]]
    ], 3);
    return extrude(outer, [], 24, 2, 2);
  }

  /* ------------------------------------------------------------------ */
  /* Shaders                                                             */
  /* ------------------------------------------------------------------ */
  const MATCAP_GLSL = /* glsl */`
    vec2 matcapUV(vec3 n, vec3 viewPos) {
      vec3 v = normalize(viewPos);
      vec3 x = normalize(vec3(v.z, 0.0, -v.x));
      vec3 y = cross(v, x);
      return vec2(dot(x, n), dot(y, n)) * 0.495 + 0.5;
    }`;

  // Display-P3 -> sRGB, used only when the browser cannot tag the canvas as P3
  const OUTPUT_GLSL = /* glsl */`
    uniform float uP3;
    vec3 srgbDecode(vec3 c) { return mix(c / 12.92, pow((c + 0.055) / 1.055, vec3(2.4)), step(vec3(0.04045), c)); }
    vec3 srgbEncode(vec3 c) { return mix(c * 12.92, 1.055 * pow(c, vec3(1.0 / 2.4)) - 0.055, step(vec3(0.0031308), c)); }
    vec3 toOutput(vec3 c) {
      c = clamp(c, 0.0, 1.0);
      if (uP3 < 0.5) return c;
      vec3 l = mat3(1.2249401, -0.0420569, -0.0196376, -0.2249404, 1.0420571, -0.0786361, 0.0, 0.0, 1.0982735) * srgbDecode(c);
      return srgbEncode(clamp(l, 0.0, 1.0));
    }`;

  const BICUBIC_GLSL = /* glsl */`
    float w0(float a) { return (1.0 / 6.0) * (a * (a * (-a + 3.0) - 3.0) + 1.0); }
    float w1(float a) { return (1.0 / 6.0) * (a * a * (3.0 * a - 6.0) + 4.0); }
    float w2(float a) { return (1.0 / 6.0) * (a * (a * (-3.0 * a + 3.0) + 3.0) + 1.0); }
    float w3(float a) { return (1.0 / 6.0) * (a * a * a); }
    float g0(float a) { return w0(a) + w1(a); }
    float g1(float a) { return w2(a) + w3(a); }
    float h0(float a) { return -1.0 + w1(a) / (w0(a) + w1(a)); }
    float h1(float a) { return 1.0 + w3(a) / (w2(a) + w3(a)); }
    vec4 bicubic(sampler2D tex, vec2 uv, vec4 ts, float lod) {
      uv = uv * ts.zw + 0.5;
      vec2 iuv = floor(uv), fuv = fract(uv);
      float g0x = g0(fuv.x), g1x = g1(fuv.x), h0x = h0(fuv.x), h1x = h1(fuv.x), h0y = h0(fuv.y), h1y = h1(fuv.y);
      vec2 p0 = (vec2(iuv.x + h0x, iuv.y + h0y) - 0.5) * ts.xy;
      vec2 p1 = (vec2(iuv.x + h1x, iuv.y + h0y) - 0.5) * ts.xy;
      vec2 p2 = (vec2(iuv.x + h0x, iuv.y + h1y) - 0.5) * ts.xy;
      vec2 p3 = (vec2(iuv.x + h1x, iuv.y + h1y) - 0.5) * ts.xy;
      return g0(fuv.y) * (g0x * textureLod(tex, p0, lod) + g1x * textureLod(tex, p1, lod)) +
             g1(fuv.y) * (g0x * textureLod(tex, p2, lod) + g1x * textureLod(tex, p3, lod));
    }
    vec4 textureBicubic(sampler2D tex, vec2 uv, float lod) {
      vec2 fs = vec2(textureSize(tex, int(lod)));
      vec2 cs = vec2(textureSize(tex, int(lod + 1.0)));
      vec4 f = bicubic(tex, uv, vec4(1.0 / fs, fs), floor(lod));
      vec4 c = bicubic(tex, uv, vec4(1.0 / cs, cs), ceil(lod));
      return mix(f, c, fract(lod));
    }`;

  // Wells: colour layer -> physical "Lighting" layer (hemisphere only) -> matcap (screen 80%)
  function wellMaterial(shared) {
    return new THREE.ShaderMaterial({
      uniforms: {
        tMatcap: shared.tBubble, uMatcap: shared.uWellMatcap, uSky: shared.uSky,
        uGround: shared.uGround, uMetal: shared.uMetal, uP3: shared.uP3
      },
      vertexShader: /* glsl */`
        attribute vec3 aColor;
        attribute float aLight;
        uniform vec3 uSky;
        uniform vec3 uGround;
        uniform float uMetal;
        varying vec3 vN;
        varying vec3 vV;
        varying vec3 vCol;
        void main() {
          mat4 m = modelMatrix * instanceMatrix;
          vec3 wN = normalize(mat3(m) * normal);
          vec3 irr = mix(uGround, uSky, 0.5 * wN.y + 0.5);
          vCol = mix(aColor, aColor * (1.0 - uMetal) * irr, aLight);
          vec4 mv = viewMatrix * m * vec4(position, 1.0);
          vN = normalize(mat3(viewMatrix) * wN);
          vV = -mv.xyz;
          gl_Position = projectionMatrix * mv;
        }`,
      fragmentShader: /* glsl */`
        uniform sampler2D tMatcap;
        uniform float uMatcap;
        varying vec3 vN;
        varying vec3 vV;
        varying vec3 vCol;
        ${MATCAP_GLSL}
        ${OUTPUT_GLSL}
        void main() {
          vec3 m = texture2D(tMatcap, matcapUV(normalize(vN), vV)).rgb;
          vec3 c = vCol + uMatcap * m * (1.0 - vCol);
          gl_FragColor = vec4(toOutput(c), 1.0);
        }`
    });
  }

  const PLATE_VERTEX = /* glsl */`
    varying vec3 vN;
    varying vec3 vV;
    varying vec3 vWN;
    varying vec3 vWP;
    void main() {
      vec4 wp = modelMatrix * vec4(position, 1.0);
      vWP = wp.xyz;
      vWN = normalize(mat3(modelMatrix) * normal);
      vec4 mv = viewMatrix * wp;
      vN = normalize(mat3(viewMatrix) * vWN);
      vV = -mv.xyz;
      gl_Position = projectionMatrix * mv;
    }`;

  // Plate: colour -> transmission (frosted, roughness 1) -> phong "Lighting" -> matcap line (screen 80%), opacity 0.9
  function plateMaterial(shared) {
    return new THREE.ShaderMaterial({
      transparent: true,
      depthWrite: false,
      depthFunc: THREE.LessEqualDepth,
      uniforms: {
        tTrans: shared.tTrans, uTransSize: shared.uTransSize, uIor: shared.uIor, uThickness: shared.uThickness,
        uProj: shared.uProj, uSky: shared.uSky, uGround: shared.uGround, uLight: shared.uPlateLight,
        tMatcap: shared.tLine, uMatcap: shared.uPlateMatcap, uOpacity: shared.uOpacity, uP3: shared.uP3
      },
      vertexShader: PLATE_VERTEX,
      fragmentShader: /* glsl */`
        uniform sampler2D tTrans;
        uniform vec4 uTransSize;
        uniform float uIor;
        uniform float uThickness;
        uniform mat4 uProj;
        uniform vec3 uSky;
        uniform vec3 uGround;
        uniform float uLight;
        uniform sampler2D tMatcap;
        uniform float uMatcap;
        uniform float uOpacity;
        varying vec3 vN;
        varying vec3 vV;
        varying vec3 vWN;
        varying vec3 vWP;
        ${MATCAP_GLSL}
        ${BICUBIC_GLSL}
        ${OUTPUT_GLSL}
        void main() {
          vec3 wn = normalize(vWN);
          vec3 wv = normalize(cameraPosition - vWP);
          vec3 ray = refract(-wv, wn, 1.0 / uIor);
          vec4 clip = uProj * viewMatrix * vec4(vWP + normalize(ray) * uThickness, 1.0);
          vec2 uv = clamp(clip.xy / clip.w * 0.5 + 0.5, 0.001, 0.999);
          vec3 c = bicubic(tTrans, uv, uTransSize, 0.0).rgb;
          c = mix(c, c * mix(uGround, uSky, 0.5 * wn.y + 0.5), uLight);
          vec3 m = texture2D(tMatcap, matcapUV(normalize(vN), vV)).rgb;
          c += uMatcap * m * (1.0 - c);
          gl_FragColor = vec4(toOutput(c), uOpacity);
        }`
    });
  }

  // full-screen passes for the frosted-glass blur
  const FS_VERTEX = /* glsl */`
    varying vec2 vUv;
    void main() {
      vUv = position.xy * 0.5 + 0.5;
      gl_Position = vec4(position.xy, 0.0, 1.0);
    }`;

  // 2x downsample with a 4x4 box (four bilinear taps), so the half-size buffer has no aliasing
  function downsampleMaterial() {
    return new THREE.ShaderMaterial({
      depthTest: false, depthWrite: false,
      uniforms: { tSrc: { value: null }, uTexel: { value: new THREE.Vector2() } },
      vertexShader: FS_VERTEX,
      fragmentShader: /* glsl */`
        uniform sampler2D tSrc;
        uniform vec2 uTexel;
        varying vec2 vUv;
        void main() {
          gl_FragColor = 0.25 * (texture2D(tSrc, vUv + uTexel * vec2(-1.0, -1.0)) + texture2D(tSrc, vUv + uTexel * vec2(1.0, -1.0)) +
                                 texture2D(tSrc, vUv + uTexel * vec2(-1.0, 1.0)) + texture2D(tSrc, vUv + uTexel * vec2(1.0, 1.0)));
        }`
    });
  }

  // one direction of a separable Gaussian (pairs of taps merged into single bilinear fetches)
  function gaussMaterial() {
    return new THREE.ShaderMaterial({
      depthTest: false, depthWrite: false,
      uniforms: { tSrc: { value: null }, uDir: { value: new THREE.Vector2() }, uSigma: { value: 1 } },
      vertexShader: FS_VERTEX,
      fragmentShader: /* glsl */`
        uniform sampler2D tSrc;
        uniform vec2 uDir;
        uniform float uSigma;
        varying vec2 vUv;
        void main() {
          float k = -0.5 / (uSigma * uSigma);
          float r = ceil(uSigma * 3.0);
          vec4 acc = texture2D(tSrc, vUv);
          float ws = 1.0;
          for (int n = 0; n < 48; n++) {
            float i = float(n) * 2.0 + 1.0;
            if (i > r) break;
            float a = exp(k * i * i), b = exp(k * (i + 1.0) * (i + 1.0));
            float w = a + b;
            vec2 o = uDir * ((i * a + (i + 1.0) * b) / w);
            acc += (texture2D(tSrc, vUv + o) + texture2D(tSrc, vUv - o)) * w;
            ws += 2.0 * w;
          }
          gl_FragColor = acc / ws;
        }`
    });
  }

  // depth prepass with the identical vertex shader (bit-identical depths, no z-fighting)
  function depthMaterial() {
    return new THREE.ShaderMaterial({
      vertexShader: PLATE_VERTEX,
      fragmentShader: 'void main() { gl_FragColor = vec4(0.0); }',
      colorWrite: false
    });
  }

  /* ------------------------------------------------------------------ */
  /* Helpers                                                             */
  /* ------------------------------------------------------------------ */
  function cubicBezier(x1, y1, x2, y2) {
    return (x) => {
      let t = x;
      for (let i = 0; i < 8; i++) {
        const u = 1 - t;
        const fx = 3 * x1 * t * u * u + 3 * x2 * t * t * u + t * t * t - x;
        const dx = 3 * x1 * u * u + 6 * (x2 - x1) * t * u + 3 * (1 - x2) * t * t;
        if (Math.abs(dx) < 1e-6) break;
        t = Math.min(1, Math.max(0, t - fx / dx));
      }
      const u = 1 - t;
      return 3 * y1 * t * u * u + 3 * y2 * t * t * u + t * t * t;
    };
  }
  const easeInOut = cubicBezier(0.42, 0, 0.58, 1);

  // Webflow "while scrolling in view": starts when the element top hits the viewport top,
  // ends 25% before the element bottom leaves (same maths as the Webflow IX2 engine)
  function scrollProgress(el) {
    const vh = window.innerHeight;
    const r = el.getBoundingClientRect();
    const docH = document.documentElement.scrollHeight;
    const l = r.top + Math.min(r.height, vh);
    const E = Math.min(vh + (r.top + r.height * 0.75 - l), docH);
    return E > 0 ? Math.min(Math.max(0, vh - l), E) / E : 0;
  }

  function camAt(cfg, p, pos, rot) {
    const [pa, A, RA] = cfg.a, [pb, B, RB] = cfg.b;
    const f = p <= pa ? 0 : p >= pb ? 1 : (p - pa) / (pb - pa);
    pos.set(A[0] + (B[0] - A[0]) * f, A[1] + (B[1] - A[1]) * f, A[2] + (B[2] - A[2]) * f);
    rot.set(RA[0] + (RB[0] - RA[0]) * f, RA[1] + (RB[1] - RA[1]) * f, RA[2] + (RB[2] - RA[2]) * f);
  }

  // Webflow only starts its interactions engine on window "load" (before that, require('ix2') is
  // undefined), so a click on the load trigger any earlier is ignored and the hero would stay at
  // opacity 0. Wait for load, then for the engine to be active. Gives up waiting after 15 s.
  function whenInteractionsReady(cb) {
    const t0 = performance.now();
    const check = () => {
      let ok = true;
      try {
        const wf = window.Webflow; // Webflow's own script may still be loading before "load"
        const ix = wf && typeof wf.require === 'function' && wf.require('ix2');
        const st = ix && ix.store && ix.store.getState();
        ok = !ix || !!(st && st.ixSession && st.ixSession.active); // no ix2 after load = not a Webflow page
      } catch (e) { ok = true; }
      if (ok || performance.now() - t0 > 15000) cb();
      else setTimeout(check, 50);
    };
    const start = () => setTimeout(check, 0); // after Webflow's own load handlers
    if (document.readyState === 'complete') start();
    else window.addEventListener('load', start, { once: true });
  }

  function p3ToSrgbColor(c) {
    const dec = (v) => (v <= 0.04045 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4));
    const enc = (v) => { v = Math.min(1, Math.max(0, v)); return v <= 0.0031308 ? v * 12.92 : 1.055 * Math.pow(v, 1 / 2.4) - 0.055; };
    const r = dec(c.r), g = dec(c.g), b = dec(c.b);
    return new THREE.Color().setRGB(
      enc(1.2249401 * r - 0.2249404 * g),
      enc(-0.0420569 * r + 1.0420571 * g),
      enc(-0.0196376 * r - 0.0786361 * g + 1.0982735 * b),
      THREE.LinearSRGBColorSpace
    );
  }

  /* ------------------------------------------------------------------ */
  /* Main                                                                */
  /* ------------------------------------------------------------------ */
  function createHeroPlate(container, opts = {}) {
    const ds = container.dataset;
    const o = Object.assign({
      maxDpr: 2,
      maxPixels: 9e6, // drawing-buffer pixel budget (full 2x Retina up to ~2120x1060 CSS px)
      scrollTarget: ds.scrollTarget
        ? (container.closest(ds.scrollTarget) || document.querySelector(ds.scrollTarget))
        : (container.closest('header, section') || container),
      loadTrigger: ds.loadTrigger === 'none' ? null : (ds.loadTrigger || '.load-trigger'),
      autoStart: true,
      blurSigma: BLUR_SIGMA,
      underGlassMatcap: UNDER_GLASS_MATCAP
    }, opts);

    let renderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: false, powerPreference: 'high-performance' });
    } catch (e) {
      container.style.backgroundColor = BG;
      return null;
    }
    renderer.outputColorSpace = THREE.LinearSRGBColorSpace; // write raw values (Spline "Classic")
    renderer.toneMapping = THREE.NoToneMapping;
    const gl = renderer.getContext();
    try { gl.drawingBufferColorSpace = 'display-p3'; } catch (e) { /* unsupported */ }
    const nativeP3 = gl.drawingBufferColorSpace === 'display-p3';

    const canvas = renderer.domElement;
    canvas.style.cssText = 'display:block;width:100%;height:100%;';
    canvas.setAttribute('aria-hidden', 'true');
    container.appendChild(canvas);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(15, 1, 200, 20000);

    // raw [0..1] values only, so 8-bit is enough (and works on every mobile GPU)
    const rtOpts = {
      type: THREE.UnsignedByteType,
      generateMipmaps: false,
      minFilter: THREE.LinearFilter,
      magFilter: THREE.LinearFilter,
      depthBuffer: false
    };
    const trans = new THREE.WebGLRenderTarget(2, 2, Object.assign({}, rtOpts, { depthBuffer: true }));
    const blurA = new THREE.WebGLRenderTarget(2, 2, rtOpts);
    const blurB = new THREE.WebGLRenderTarget(2, 2, rtOpts);
    const fsGeo = new THREE.BufferGeometry();
    fsGeo.setAttribute('position', new THREE.Float32BufferAttribute([-1, -1, 0, 3, -1, 0, -1, 3, 0], 3));
    const fsQuad = new THREE.Mesh(fsGeo);
    fsQuad.frustumCulled = false;
    const fsScene = new THREE.Scene();
    fsScene.add(fsQuad);
    const fsCam = new THREE.OrthographicCamera(-1, 1, 1, -1, 0, 1);
    const downMat = downsampleMaterial();
    const gaussMat = gaussMaterial();

    const bgRaw = raw(BG);
    const bgOut = nativeP3 ? bgRaw : p3ToSrgbColor(bgRaw);
    const shared = {
      tBubble: { value: bubbleMatcap() },
      tLine: { value: lineMatcap() },
      tTrans: { value: blurA.texture },
      uTransSize: { value: new THREE.Vector4(0.5, 0.5, 2, 2) },
      uProj: { value: camera.projectionMatrix },
      uSky: { value: raw('#ffffff') },
      uGround: { value: raw('#828282') },
      uMetal: { value: 0.2 },
      uWellMatcap: { value: 0.8 },
      uPlateMatcap: { value: 0.8 },
      uPlateLight: { value: 1.0 },
      uIor: { value: 1.5 },
      uThickness: { value: 0 },
      uOpacity: { value: 0.9 },
      uP3: { value: 0 }
    };

    // wells (one instanced draw call)
    const wellGeo = extrude(ngon(0, 0, 24, 16), [], 32, 1, 2);
    // one well per plate hole: hole column i is well column c = 11 - i, hole row j is well row r = 7 - j
    const wellTypes = [];
    for (let i = GRID.i0; i <= GRID.i1; i++) {
      for (let j = GRID.j0; j <= GRID.j1; j++) wellTypes.push({ t: wellType(11 - i, 7 - j), c: 11 - i, r: 7 - j });
    }
    const count = wellTypes.length;
    const aColor = new THREE.InstancedBufferAttribute(new Float32Array(count * 3), 3);
    const aLight = new THREE.InstancedBufferAttribute(new Float32Array(count), 1);
    wellGeo.setAttribute('aColor', aColor);
    wellGeo.setAttribute('aLight', aLight);
    const wellMat = wellMaterial(shared);
    const wells = new THREE.InstancedMesh(wellGeo, wellMat, count);
    const m4 = new THREE.Matrix4(), q = new THREE.Quaternion();
    const s = new THREE.Vector3(WELL.scale, WELL.scale, WELL.scale), p = new THREE.Vector3();
    wellTypes.forEach((w, i) => {
      p.set(WELL.x0 - w.c * WELL.pitch, WELL.y0 + w.r * WELL.pitch, WELL.z);
      wells.setMatrixAt(i, m4.compose(p, q, s));
      aLight.setX(i, LIGHT_MIX[w.t]);
    });
    wells.frustumCulled = false;
    scene.add(wells);

    // plate: depth prepass + transmissive colour pass (mirrors Spline's depthPrepass)
    const plate = new THREE.Group();
    plate.position.set(...PLATE.pos);
    plate.scale.setScalar(PLATE.scale);
    scene.add(plate);
    const depthMat = depthMaterial();
    const plateMat = plateMaterial(shared);
    const plateMeshes = [];
    const geos = [wellGeo];
    [[plateGeometry(), [32, -32, 0.01]], [baseGeometry(), [0, 0, -21.1525]]].forEach(([g, pos]) => {
      geos.push(g);
      const d = new THREE.Mesh(g, depthMat);
      const c = new THREE.Mesh(g, plateMat);
      d.position.set(...pos);
      c.position.set(...pos);
      d.renderOrder = 1;
      c.renderOrder = 2;
      d.frustumCulled = c.frustumCulled = false;
      plate.add(d, c);
      plateMeshes.push(d, c);
    });

    // colour cycle on raw sRGB values, like Spline's state transitions
    const pal = {};
    Object.entries(PALETTE).forEach(([k, hex]) => { pal[k] = raw(hex); });
    const reduceMotion = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
    function updateColors(t) {
      const ph = (((t % PERIOD) + PERIOD) % PERIOD) / STEP;
      const step = Math.floor(ph / 2);
      const local = ph - step * 2;
      const k = local < 1 ? easeInOut(local) : 1;
      wellTypes.forEach((w, i) => {
        if (w.t === 'D') {
          aColor.setXYZ(i, pal.D.r, pal.D.g, pal.D.b);
        } else {
          const seq = CYCLE[w.t];
          const a = pal[seq[step % 3]], b = pal[seq[(step + 1) % 3]];
          aColor.setXYZ(i, a.r + (b.r - a.r) * k, a.g + (b.g - a.g) * k, a.b + (b.b - a.b) * k);
        }
      });
      aColor.needsUpdate = true;
    }

    // sizing
    function resize() {
      const r = container.getBoundingClientRect();
      const W = Math.max(1, Math.round(r.width));
      const H = Math.max(1, Math.round(r.height));
      let dpr = Math.min(window.devicePixelRatio || 1, o.maxDpr);
      if (W * H * dpr * dpr > o.maxPixels) dpr = Math.max(1, Math.sqrt(o.maxPixels / (W * H)));
      renderer.setPixelRatio(dpr);
      renderer.setSize(W, H, false);
      camera.aspect = W / H;
      camera.updateProjectionMatrix();
      const tw = Math.max(2, Math.round((W * dpr) / 2)), th = Math.max(2, Math.round((H * dpr) / 2));
      trans.setSize(tw, th);
      const bw = Math.max(2, Math.round(tw / 2)), bh = Math.max(2, Math.round(th / 2));
      blurA.setSize(bw, bh);
      blurB.setSize(bw, bh);
      shared.uTransSize.value.set(1 / bw, 1 / bh, bw, bh);
      downMat.uniforms.uTexel.value.set(1 / tw, 1 / th);
      gaussMat.uniforms.uSigma.value = Math.max(0.5, o.blurSigma * bh);
      blurSize.set(bw, bh);
    }
    const blurSize = new THREE.Vector2(2, 2);
    resize();
    // resizing clears the canvas after this frame's render, so redraw right away (no flash when
    // the mobile toolbar collapses)
    let ready = false; // set after the first full frame (camera and colours initialised)
    const ro = new ResizeObserver(() => { resize(); if (ready) render(); });
    ro.observe(container);

    // scroll-driven camera (replaces the Webflow PLUGIN_SPLINE keyframes)
    const mobileMQ = window.matchMedia('(max-width: 479px)');
    const camPos = new THREE.Vector3(), camRot = new THREE.Vector3();
    let progress = scrollProgress(o.scrollTarget);
    function updateCamera(dt) {
      const cfg = mobileMQ.matches ? CAM.mobile : CAM.desktop;
      const target = scrollProgress(o.scrollTarget);
      const A = Math.max(1 - cfg.smoothing, 0.01);
      progress += (target - progress) * (1 - Math.pow(1 - A, dt * 60));
      if (Math.abs(target - progress) < 1e-5) progress = target;
      camAt(cfg, progress, camPos, camRot);
      camera.position.copy(camPos);
      camera.rotation.set(camRot.x, camRot.y, camRot.z, 'XYZ');
      camera.updateMatrixWorld();
    }

    function render() {
      // pass 1: wells + background into the transmission target (raw values)
      plateMeshes.forEach((m) => { m.visible = false; });
      shared.uP3.value = 0;
      shared.uWellMatcap.value = o.underGlassMatcap;
      renderer.setClearColor(bgRaw, 1);
      renderer.setRenderTarget(trans);
      renderer.clear();
      renderer.render(scene, camera);
      // frosted glass: downsample, then a separable Gaussian (stable while the camera moves)
      fsQuad.material = downMat;
      downMat.uniforms.tSrc.value = trans.texture;
      renderer.setRenderTarget(blurA);
      renderer.render(fsScene, fsCam);
      fsQuad.material = gaussMat;
      gaussMat.uniforms.tSrc.value = blurA.texture;
      gaussMat.uniforms.uDir.value.set(1 / blurSize.x, 0);
      renderer.setRenderTarget(blurB);
      renderer.render(fsScene, fsCam);
      gaussMat.uniforms.tSrc.value = blurB.texture;
      gaussMat.uniforms.uDir.value.set(0, 1 / blurSize.y);
      renderer.setRenderTarget(blurA);
      renderer.render(fsScene, fsCam);
      // pass 2: full scene to screen
      renderer.setRenderTarget(null);
      plateMeshes.forEach((m) => { m.visible = true; });
      shared.uP3.value = nativeP3 ? 0 : 1;
      shared.uWellMatcap.value = 0.8;
      renderer.setClearColor(bgOut, 1);
      renderer.render(scene, camera);
    }

    // loop (pauses when off screen; the browser pauses it in background tabs)
    let visible = true, raf = 0, last = performance.now(), start = last, firstFrame = true;
    function tick(now) {
      raf = 0;
      if (!visible) return;
      const dt = Math.min(0.1, Math.max(0, (now - last) / 1000));
      last = now;
      updateCamera(dt);
      updateColors(reduceMotion ? 0 : (now - start) / 1000);
      render();
      if (firstFrame) {
        firstFrame = false;
        ready = true;
        const trig = o.loadTrigger && document.querySelector(o.loadTrigger);
        if (trig) whenInteractionsReady(() => trig.click());
        container.dispatchEvent(new CustomEvent('heroplate:ready', { bubbles: true }));
      }
      raf = requestAnimationFrame(tick);
    }
    const io = new IntersectionObserver((e) => {
      visible = e[e.length - 1].isIntersecting;
      if (visible && !raf && o.autoStart) { last = performance.now(); raf = requestAnimationFrame(tick); }
    });
    io.observe(container);
    if (o.autoStart) raf = requestAnimationFrame(tick);

    function destroy() {
      cancelAnimationFrame(raf);
      raf = 0;
      io.disconnect();
      ro.disconnect();
      geos.forEach((g) => g.dispose());
      [wellMat, plateMat, depthMat, downMat, gaussMat].forEach((m) => m.dispose());
      fsGeo.dispose();
      blurA.dispose();
      blurB.dispose();
      shared.tBubble.value.dispose();
      shared.tLine.value.dispose();
      trans.dispose();
      renderer.dispose();
      canvas.remove();
    }

    return {
      renderer, scene, camera, shared, nativeP3,
      render, resize, updateColors, updateCamera, destroy,
      setProgress: (v) => { progress = v; },
      setStart: (t) => { start = t; }
    };
  }

  return { createHeroPlate };
}

const { createHeroPlate } = heroPlateFactory(THREE);
export { createHeroPlate };

function autoInit() {
  document.querySelectorAll('[data-hero-plate]').forEach((el) => {
    if (!el.__heroPlate) el.__heroPlate = createHeroPlate(el);
  });
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', autoInit);
else autoInit();
