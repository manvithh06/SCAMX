/**
 * Landing background: a corridor of data you travel through.
 *
 * Drawn on canvas in true perspective: frames of the corridor rush past,
 * streaks run along the walls toward the viewer, figures drift by on the
 * walls, and out-of-focus points hang in the air. Mostly phosphor green with
 * the odd amber reading, so it stays in the SCAMX palette. The vanishing point
 * leans a little with the cursor.
 *
 * It is a background, so it is deliberately quiet: low alpha, nothing pure
 * white, and the page lays a scrim over it wherever text sits. It pauses when
 * the tab is hidden and renders a single still frame under
 * prefers-reduced-motion.
 */
import { useReducedMotion } from 'framer-motion';
import { useEffect, useRef } from 'react';

const MINT = '118 231 166';
const DEEP = '46 160 100';
const AMBER = '236 184 76';

const NEAR = 0.18;
const FAR = 14;
const W = 1.7; // corridor half-width
const H = 1.0; // corridor half-height
const SPEED = 1.35; // units per second

type Streak = { x: number; y: number; z: number; len: number; amber: boolean };
type Figure = { x: number; y: number; z: number; text: string; amber: boolean };
type Mote = { x: number; y: number; z: number; r: number };

const rand = (a: number, b: number) => a + Math.random() * (b - a);

/** A point on (or just inside) one of the four walls. */
function wallPoint(): { x: number; y: number } {
  const side = Math.floor(Math.random() * 4);
  const inset = rand(0.86, 1);
  if (side === 0) return { x: -W * inset, y: rand(-H, H) };
  if (side === 1) return { x: W * inset, y: rand(-H, H) };
  if (side === 2) return { x: rand(-W, W), y: -H * inset };
  return { x: rand(-W, W), y: H * inset };
}

const figureText = () =>
  `${Math.floor(rand(1000, 9999))}.${String(Math.floor(rand(0, 99))).padStart(2, '0')}`;

function smooth(edge0: number, edge1: number, x: number) {
  const t = Math.min(1, Math.max(0, (x - edge0) / (edge1 - edge0)));
  return t * t * (3 - 2 * t);
}

export function DataTunnel({ className }: { className?: string }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const reduce = useReducedMotion() ?? false;

  useEffect(() => {
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext('2d');
    if (!canvas || !ctx) return;

    let width = 0;
    let height = 0;
    let raf = 0;
    let last = performance.now();
    const pointer = { x: 0, y: 0, tx: 0, ty: 0 };

    const streaks: Streak[] = Array.from({ length: 420 }, () => ({
      ...wallPoint(),
      z: rand(NEAR, FAR),
      len: rand(0.12, 0.7),
      amber: Math.random() < 0.06,
    }));
    const figures: Figure[] = Array.from({ length: 30 }, () => ({
      ...wallPoint(),
      z: rand(NEAR + 1, FAR),
      text: figureText(),
      amber: Math.random() < 0.15,
    }));
    const motes: Mote[] = Array.from({ length: 110 }, () => ({
      x: rand(-W * 1.1, W * 1.1),
      y: rand(-H * 1.1, H * 1.1),
      z: rand(NEAR, FAR),
      r: rand(0.012, 0.05),
    }));

    // Soft dot sprite for the out-of-focus points.
    const sprite = document.createElement('canvas');
    sprite.width = sprite.height = 64;
    const sctx = sprite.getContext('2d');
    if (sctx) {
      const g = sctx.createRadialGradient(32, 32, 0, 32, 32, 32);
      g.addColorStop(0, `rgb(${MINT} / 0.9)`);
      g.addColorStop(0.35, `rgb(${MINT} / 0.35)`);
      g.addColorStop(1, `rgb(${MINT} / 0)`);
      sctx.fillStyle = g;
      sctx.fillRect(0, 0, 64, 64);
    }

    const resize = () => {
      width = canvas.offsetWidth;
      height = canvas.offsetHeight;
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (reduce) draw(0);
    };

    const draw = (dt: number) => {
      // Ease the vanishing point toward the cursor.
      pointer.x += (pointer.tx - pointer.x) * 0.04;
      pointer.y += (pointer.ty - pointer.y) * 0.04;
      const cx = width * 0.56 + pointer.x * width * 0.03;
      const cy = height * 0.42 + pointer.y * height * 0.03;
      const f = Math.min(width, height) * 0.62;
      const project = (x: number, y: number, z: number) => ({ x: cx + (x / z) * f, y: cy + (y / z) * f });
      // Fade in from the far end; fade out well before objects reach the
      // camera, where perspective would stretch them across the screen.
      const depthAlpha = (z: number) => smooth(FAR, FAR * 0.5, z) * smooth(0.9, 2.6, z);
      const step = dt * SPEED;

      ctx.fillStyle = 'rgb(6 13 10)';
      ctx.fillRect(0, 0, width, height);

      // Corridor frames and the long lines that run down the walls.
      ctx.lineWidth = 1;
      const spacing = 1.4;
      const offset = ((performance.now() / 1000) * SPEED) % spacing;
      for (let i = 0; i < FAR / spacing; i += 1) {
        const z = i * spacing + spacing - offset;
        if (z < NEAR * 2) continue;
        const a = depthAlpha(z) * 0.14;
        const tl = project(-W, -H, z);
        const br = project(W, H, z);
        ctx.strokeStyle = `rgb(${DEEP} / ${a})`;
        ctx.strokeRect(tl.x, tl.y, br.x - tl.x, br.y - tl.y);
      }
      ctx.strokeStyle = `rgb(${DEEP} / 0.07)`;
      ctx.beginPath();
      for (let k = -3; k <= 3; k += 1) {
        const u = k / 3;
        for (const [x, y] of [[-W, u * H], [W, u * H], [u * W, -H], [u * W, H]] as const) {
          const a = project(x, y, NEAR * 3);
          const b = project(x, y, FAR);
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(b.x, b.y);
        }
      }
      ctx.stroke();

      // Out-of-focus points.
      ctx.globalCompositeOperation = 'lighter';
      for (const m of motes) {
        m.z -= step * 0.6;
        if (m.z < NEAR) {
          m.z = FAR;
          m.x = rand(-W * 1.1, W * 1.1);
          m.y = rand(-H * 1.1, H * 1.1);
        }
        const p = project(m.x, m.y, m.z);
        const size = Math.max(2, (m.r / m.z) * f * 2.2);
        ctx.globalAlpha = depthAlpha(m.z) * 0.28;
        ctx.drawImage(sprite, p.x - size / 2, p.y - size / 2, size, size);
      }

      // Streaks along the walls.
      ctx.lineCap = 'round';
      for (const s of streaks) {
        s.z -= step;
        if (s.z < NEAR) {
          Object.assign(s, wallPoint(), { z: FAR, len: rand(0.12, 0.7), amber: Math.random() < 0.06 });
        }
        const a = project(s.x, s.y, s.z);
        let b = project(s.x, s.y, s.z + s.len);
        // Keep every streak a dash, never a line across the page.
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const length = Math.hypot(dx, dy);
        const maxLength = 18 + 50 * smooth(FAR, 2, s.z);
        if (length > maxLength) b = { x: a.x + (dx / length) * maxLength, y: a.y + (dy / length) * maxLength };
        const alpha = depthAlpha(s.z) * 0.85;
        if (alpha < 0.01) continue;
        ctx.globalAlpha = alpha;
        ctx.strokeStyle = `rgb(${s.amber ? AMBER : MINT})`;
        ctx.lineWidth = Math.max(0.5, Math.min(1.6, 2.4 / s.z));
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        ctx.stroke();
      }
      ctx.globalCompositeOperation = 'source-over';

      // Figures drifting by on the walls.
      for (const fig of figures) {
        fig.z -= step * 0.8;
        if (fig.z < NEAR + 0.4) {
          Object.assign(fig, wallPoint(), { z: FAR, text: figureText(), amber: Math.random() < 0.15 });
        }
        const p = project(fig.x, fig.y, fig.z);
        const size = Math.min(22, Math.max(7, (0.09 / fig.z) * f));
        const alpha = depthAlpha(fig.z) * smooth(1.6, 3.6, fig.z) * (fig.amber ? 0.5 : 0.55);
        if (alpha < 0.02 || size < 7.5) continue;
        ctx.globalAlpha = alpha;
        ctx.fillStyle = `rgb(${fig.amber ? AMBER : MINT})`;
        ctx.font = `500 ${size.toFixed(1)}px "IBM Plex Mono", ui-monospace, monospace`;
        ctx.fillText(fig.text, p.x, p.y);
      }
      ctx.globalAlpha = 1;
    };

    const loop = (now: number) => {
      const dt = Math.min(0.05, (now - last) / 1000);
      last = now;
      draw(dt);
      raf = requestAnimationFrame(loop);
    };

    const onPointer = (event: PointerEvent) => {
      pointer.tx = event.clientX / window.innerWidth - 0.5;
      pointer.ty = event.clientY / window.innerHeight - 0.5;
    };
    const onVisibility = () => {
      if (document.hidden) {
        cancelAnimationFrame(raf);
        raf = 0;
      } else if (!reduce && !raf) {
        last = performance.now();
        raf = requestAnimationFrame(loop);
      }
    };

    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(canvas);
    if (reduce) {
      draw(0);
    } else {
      window.addEventListener('pointermove', onPointer, { passive: true });
      document.addEventListener('visibilitychange', onVisibility);
      raf = requestAnimationFrame(loop);
    }

    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
      window.removeEventListener('pointermove', onPointer);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [reduce]);

  return <canvas ref={canvasRef} aria-hidden="true" className={className} />;
}
