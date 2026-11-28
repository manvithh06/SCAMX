/**
 * Landing hero visual: a live "scan feed" over the operator image.
 *
 * The picture is a person you cannot identify. The motion is the product's
 * point: SCAMX does not try to say *who* sent a message - it reads what the
 * message gives away. So the reticle on the face stays "unknown" while the
 * evidence underneath resolves into a verdict.
 *
 * Layers, back to front:
 *   1. The photo, graded to a green duotone, drifting slowly.
 *   2. A canvas that "digitises" the photo: the scan beam leaves a trail of
 *      phosphor dots sized by the image's own brightness, and a lens (your
 *      cursor, or a slow autonomous path) shows the dot matrix at full density.
 *   3. Reticle, vignette, scanlines and grain.
 *   4. HUD and the evidence readout, which ends in a verdict with a one-frame
 *      glitch.
 * The photo and canvas share one transform, so dots stay registered to the
 * pixels they came from while the mouse adds a few pixels of parallax.
 *
 * Restraint: one accent colour, mono type for machine text, no glow, nothing
 * flashes. Under prefers-reduced-motion it renders one still frame.
 */
import { AnimatePresence, motion, useReducedMotion, useSpring } from 'framer-motion';
import { useEffect, useRef, useState } from 'react';
import operator from '@/assets/hero-operator.jpg';
import { cn } from '@/lib/utils';

const LINES: { weight: string; code: string }[] = [
  { weight: '+32', code: 'domain.brand_token_mismatch' },
  { weight: '+12', code: 'url.suspicious_keyword_cluster' },
  { weight: '+7', code: 'url.suspicious_tld' },
  { weight: '0', code: 'url.no_https  (context)' },
];

const STEP_MS = 820;
const VERDICT_STEP = LINES.length + 2;
const CYCLE_STEPS = VERDICT_STEP + 6;

// Where the face sits in the photo, as fractions of the frame.
const FACE = { x: 0.505, y: 0.31 };

const GRAIN =
  "url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='160' height='160'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.9' numOctaves='2' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)' opacity='0.55'/%3E%3C/svg%3E\")";

function useTimecode(enabled: boolean) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!enabled) return;
    const id = window.setInterval(() => setNow(Date.now()), 80);
    return () => window.clearInterval(id);
  }, [enabled]);
  const d = new Date(now);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}:${pad(Math.floor(d.getMilliseconds() / 40))}`;
}

function useCycle(enabled: boolean) {
  const [step, setStep] = useState(enabled ? 0 : VERDICT_STEP);
  useEffect(() => {
    if (!enabled) return;
    const id = window.setInterval(() => setStep((s) => (s + 1) % CYCLE_STEPS), STEP_MS);
    return () => window.clearInterval(id);
  }, [enabled]);
  return step;
}

/** Read an RGB-channel token ("150 240 188") from the element's scope. */
function token(el: Element, name: string, alpha = 1) {
  const value = getComputedStyle(el).getPropertyValue(name).trim() || '150 240 188';
  return `rgb(${value} / ${alpha})`;
}

/* ------------------------------------------------------------------------ */
/* Canvas: digitising trail + lens                                           */
/* ------------------------------------------------------------------------ */

type Pointer = { x: number; y: number; active: boolean };

function DigitiseCanvas({ pointer, reduce }: { pointer: React.MutableRefObject<Pointer>; reduce: boolean }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext('2d');
    if (!canvas || !ctx) return;

    const CELL = 6; // CSS px per dot
    let width = 0;
    let height = 0;
    let cols = 0;
    let rows = 0;
    let luma = new Float32Array(0);
    let raf = 0;
    let visible = true;
    const lens = { x: FACE.x, y: FACE.y };
    const image = new Image();
    image.src = operator;

    const colours = {
      dot: token(canvas, '--brand-300'),
      bright: token(canvas, '--brand-200'),
      ring: token(canvas, '--brand-300', 0.85),
      faint: token(canvas, '--brand-300', 0.35),
    };

    // Sample brightness on a grid, using the same object-cover crop as the <img>.
    const sample = () => {
      if (!image.complete || !image.naturalWidth || !width) return;
      cols = Math.ceil(width / CELL);
      rows = Math.ceil(height / CELL);
      const off = document.createElement('canvas');
      off.width = cols;
      off.height = rows;
      const octx = off.getContext('2d');
      if (!octx) return;
      const scale = Math.max(cols / image.naturalWidth, rows / image.naturalHeight);
      const w = image.naturalWidth * scale;
      const h = image.naturalHeight * scale;
      octx.drawImage(image, (cols - w) / 2, (rows - h) / 2, w, h);
      const data = octx.getImageData(0, 0, cols, rows).data;
      luma = new Float32Array(cols * rows);
      for (let i = 0; i < cols * rows; i += 1) {
        const r = data[i * 4] ?? 0;
        const g = data[i * 4 + 1] ?? 0;
        const b = data[i * 4 + 2] ?? 0;
        const l = (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255;
        // Contrast curve: lift mids, crush the floor so the background stays quiet.
        luma[i] = Math.min(1, Math.max(0, (l - 0.05) * 2.4) ** 0.8);
      }
    };

    const resize = () => {
      // Layout size, not the transformed size: the parent is scaled by the drift.
      width = canvas.offsetWidth;
      height = canvas.offsetHeight;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      sample();
      // Resizing clears the canvas; redraw (the still frame included).
      if (!raf) raf = requestAnimationFrame(frame);
    };

    const dots = (
      rowFrom: number,
      rowTo: number,
      alphaFor: (row: number) => number,
      colour: string,
      gain = 1,
      floor = 0,
    ) => {
      ctx.fillStyle = colour;
      for (let r = Math.max(0, rowFrom); r < Math.min(rows, rowTo); r += 1) {
        const a = alphaFor(r);
        if (a <= 0.02) continue;
        ctx.globalAlpha = a;
        ctx.beginPath();
        for (let c = 0; c < cols; c += 1) {
          const l = luma[r * cols + c] ?? 0;
          const radius = Math.max(floor, l * CELL * 0.48 * gain);
          if (radius < 0.45) continue;
          const x = c * CELL + CELL / 2;
          const y = r * CELL + CELL / 2;
          ctx.moveTo(x + radius, y);
          ctx.arc(x, y, radius, 0, Math.PI * 2);
        }
        ctx.fill();
      }
      ctx.globalAlpha = 1;
    };

    const frame = (time: number) => {
      raf = 0;
      if (!width || !luma.length) {
        if (!reduce) raf = requestAnimationFrame(frame);
        return;
      }
      ctx.clearRect(0, 0, width, height);
      const t = reduce ? 2600 : time;

      // --- Beam and its digitising trail ---------------------------------
      const period = 6200;
      const phase = (t % period) / period;
      const eased = phase < 0.5 ? 2 * phase * phase : 1 - (-2 * phase + 2) ** 2 / 2;
      const beamY = -0.12 * height + eased * height * 1.24;
      const beamRow = beamY / CELL;
      const trailRows = (height * 0.34) / CELL;
      dots(Math.floor(beamRow - trailRows), Math.ceil(beamRow) + 1, (r) => {
        const d = (beamRow - r) / trailRows;
        return d < 0 || d > 1 ? 0 : (1 - d) ** 1.6 * 0.85;
      }, colours.dot);
      ctx.fillStyle = colours.bright;
      ctx.globalAlpha = 0.75;
      ctx.fillRect(0, beamY, width, 1);
      ctx.globalAlpha = 1;

      // --- Lens ----------------------------------------------------------
      const p = pointer.current;
      let tx: number;
      let ty: number;
      if (p.active) {
        tx = p.x;
        ty = p.y;
      } else if (reduce) {
        // Still frame: rest the lens on the hands and keyboard, clear of the label.
        tx = 0.66;
        ty = 0.7;
      } else {
        // Slow Lissajous wander that keeps returning to the face.
        const s = t / 1000;
        tx = FACE.x + Math.sin(s * 0.53) * 0.2 + Math.sin(s * 1.31) * 0.04;
        ty = FACE.y + 0.12 + Math.sin(s * 0.71 + 1.2) * 0.17;
      }
      const k = reduce ? 1 : p.active ? 0.18 : 0.05;
      lens.x += (tx - lens.x) * k;
      lens.y += (ty - lens.y) * k;
      const lx = lens.x * width;
      const ly = lens.y * height;
      const radius = Math.min(width, height) * 0.17;

      ctx.save();
      ctx.beginPath();
      ctx.arc(lx, ly, radius, 0, Math.PI * 2);
      ctx.clip();
      // Darken under the lens so the matrix reads, then draw it at full density.
      ctx.fillStyle = 'rgb(4 10 7 / 0.72)';
      ctx.fillRect(lx - radius, ly - radius, radius * 2, radius * 2);
      dots(Math.floor((ly - radius) / CELL), Math.ceil((ly + radius) / CELL), () => 0.95, colours.bright, 1.25, 0.7);
      ctx.restore();

      // Ring, ticks, crosshair and a luminance readout.
      ctx.strokeStyle = colours.ring;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.arc(lx, ly, radius, 0, Math.PI * 2);
      ctx.stroke();
      ctx.strokeStyle = colours.faint;
      ctx.beginPath();
      for (let i = 0; i < 24; i += 1) {
        const a = (i / 24) * Math.PI * 2;
        const inner = radius + (i % 6 === 0 ? 3 : 5);
        ctx.moveTo(lx + Math.cos(a) * inner, ly + Math.sin(a) * inner);
        ctx.lineTo(lx + Math.cos(a) * (radius + 9), ly + Math.sin(a) * (radius + 9));
      }
      ctx.moveTo(lx - 5, ly);
      ctx.lineTo(lx + 5, ly);
      ctx.moveTo(lx, ly - 5);
      ctx.lineTo(lx, ly + 5);
      ctx.stroke();
      ctx.fillStyle = colours.ring;
      ctx.font = '500 10px "IBM Plex Mono", ui-monospace, monospace';
      const here = luma[Math.floor(ly / CELL) * cols + Math.floor(lx / CELL)] ?? 0;
      ctx.fillText(`LUMA ${String(Math.round(here * 100)).padStart(3, '0')}`, lx + radius * 0.72 + 8, ly + radius * 0.72 + 14);

      if (!reduce && visible) raf = requestAnimationFrame(frame);
    };

    image.onload = () => {
      resize();
      if (!raf) raf = requestAnimationFrame(frame);
    };
    resize();

    const ro = new ResizeObserver(() => resize());
    ro.observe(canvas);
    const io = new IntersectionObserver(([entry]) => {
      visible = Boolean(entry?.isIntersecting);
      if (visible && !raf) raf = requestAnimationFrame(frame);
    });
    io.observe(canvas);
    raf = requestAnimationFrame(frame);

    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
      io.disconnect();
    };
  }, [pointer, reduce]);

  return <canvas ref={canvasRef} aria-hidden="true" className="pointer-events-none absolute inset-0 h-full w-full" />;
}

/* ------------------------------------------------------------------------ */
/* Feed                                                                      */
/* ------------------------------------------------------------------------ */

export function ScanFeed() {
  const reduce = useReducedMotion() ?? false;
  const step = useCycle(!reduce);
  const timecode = useTimecode(!reduce);
  const cycleKey = step === 0 ? 'reset' : 'run';
  const pointer = useRef<Pointer>({ x: FACE.x, y: FACE.y, active: false });
  const stageRef = useRef<HTMLDivElement>(null);

  // A few pixels of parallax: the photo layer leans away from the cursor.
  const px = useSpring(0, { stiffness: 60, damping: 18 });
  const py = useSpring(0, { stiffness: 60, damping: 18 });

  // One-frame glitch the moment the verdict lands.
  const [glitch, setGlitch] = useState(false);
  useEffect(() => {
    if (reduce || step !== VERDICT_STEP) return;
    setGlitch(true);
    const id = window.setTimeout(() => setGlitch(false), 360);
    return () => window.clearTimeout(id);
  }, [step, reduce]);

  const onMove = (event: React.PointerEvent<HTMLDivElement>) => {
    const stage = stageRef.current;
    if (!stage || reduce) return;
    const rect = stage.getBoundingClientRect();
    const nx = (event.clientX - rect.left) / rect.width;
    const ny = (event.clientY - rect.top) / rect.height;
    pointer.current = { x: nx, y: ny, active: true };
    px.set((0.5 - nx) * 14);
    py.set((0.5 - ny) * 9);
  };
  const onLeave = () => {
    pointer.current = { ...pointer.current, active: false };
    px.set(0);
    py.set(0);
  };

  return (
    <figure>
      <div className="relative">
        <Ticks />

        <div
          ref={stageRef}
          onPointerMove={onMove}
          onPointerLeave={onLeave}
          className={cn(
            'relative aspect-[3/2] cursor-crosshair overflow-hidden rounded-t-lg border border-rule/80 bg-canvas transition-colors duration-300',
            glitch && 'border-verdict-dangerous/70',
          )}
          role="img"
          aria-label="A hooded figure at a laptop, graded green. A scan beam digitises the image into dots, a lens reads it, and the readout resolves four evidence items into a DANGEROUS verdict with risk 97. The sender stays unknown."
        >
          {/* Parallax wrapper (mouse) > drift wrapper (time). Photo, canvas and
              reticle share both transforms, so they stay registered. */}
          <motion.div className="absolute -inset-3" style={{ x: px, y: py }}>
            <div className="feed-drift absolute inset-0 will-change-transform">
              <img
                src={operator}
                alt=""
                className="h-full w-full object-cover"
                style={{ filter: 'grayscale(1) contrast(1.25) brightness(0.66)' }}
                draggable={false}
              />
              <div className="absolute inset-0 mix-blend-color" style={{ background: 'rgb(var(--brand-700))' }} />
              <div className="absolute inset-0 mix-blend-multiply" style={{ background: 'rgb(var(--brand-900) / 0.4)' }} />
              {glitch && <GlitchSlices />}
              <DigitiseCanvas pointer={pointer} reduce={reduce} />
              <Reticle reduce={reduce} />
            </div>
          </motion.div>

          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-0"
            style={{ background: 'radial-gradient(120% 90% at 50% 40%, transparent 45%, rgb(var(--canvas) / 0.88) 100%)' }}
          />
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-0 opacity-[0.16]"
            style={{ backgroundImage: 'repeating-linear-gradient(to bottom, rgb(0 0 0 / 0.9) 0 1px, transparent 1px 3px)' }}
          />
          <div
            aria-hidden="true"
            className="feed-grain pointer-events-none absolute -inset-[20%] opacity-[0.2] mix-blend-overlay"
            style={{ backgroundImage: GRAIN }}
          />

          <div className="pointer-events-none absolute inset-x-0 top-0 flex items-center justify-between bg-gradient-to-b from-canvas/80 to-transparent px-4 pb-6 pt-3 font-mono text-[0.65rem] uppercase tracking-[0.12em] text-slate-300">
            <span className="flex items-center gap-2">
              <span className="feed-blink h-1.5 w-1.5 rounded-full bg-verdict-dangerous" aria-hidden="true" />
              Feed 03 · inbound sms
            </span>
            <span className="tnum text-slate-400">{timecode}</span>
          </div>
          <span className="pointer-events-none absolute bottom-3 right-4 hidden font-mono sm:block text-[0.6rem] uppercase tracking-[0.12em] text-slate-500">
            move to inspect
          </span>
        </div>

        <Readout step={step} cycleKey={cycleKey} reduce={reduce} glitch={glitch} />
      </div>

      <figcaption className="mt-4 flex items-start gap-3 text-xs leading-relaxed text-slate-500">
        <span className="mt-[0.45rem] h-px w-6 shrink-0 bg-slate-600" aria-hidden="true" />
        SCAMX never tries to identify who sent a message. It reads what the message gives away.
      </figcaption>
    </figure>
  );
}

function Readout({ step, cycleKey, reduce, glitch }: { step: number; cycleKey: string; reduce: boolean; glitch: boolean }) {
  return (
    <div className="relative grid grid-cols-[1fr_auto] gap-6 rounded-b-lg border border-t-0 border-rule/80 bg-surface px-4 py-3 font-mono text-[0.68rem] leading-[1.6] text-slate-300">
      <div className="min-w-0">
        <p className="truncate text-slate-500">
          <span className="text-brand-400">›</span> parse http://sbi-kyc-verify.tk/account/update
        </p>
        <div className="h-[4.4rem]">
          <AnimatePresence>
            {LINES.map(
              (line, index) =>
                step > index && (
                  <motion.p
                    key={`${cycleKey}-${line.code}`}
                    initial={reduce ? false : { opacity: 0, x: -6 }}
                    animate={{ opacity: 1, x: 0 }}
                    exit={{ opacity: 0, transition: { duration: 0.2 } }}
                    transition={{ duration: 0.35, ease: [0.2, 0.8, 0.2, 1] }}
                    className="flex gap-3"
                  >
                    <span className={line.weight === '0' ? 'w-7 text-slate-500' : 'w-7 text-verdict-dangerous'}>
                      {line.weight}
                    </span>
                    <Decode text={line.code} reduce={reduce} />
                  </motion.p>
                ),
            )}
          </AnimatePresence>
        </div>
      </div>
      <div className="flex w-28 flex-col items-end justify-between border-l border-rule/60 pl-4 text-right">
        <span className="uppercase tracking-[0.12em] text-slate-500">verdict</span>
        <AnimatePresence mode="wait">
          {step >= VERDICT_STEP ? (
            <motion.div
              key="verdict"
              initial={reduce ? false : { opacity: 0, y: 4 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.4 }}
              className={cn(glitch && 'feed-shake')}
            >
              <p className="font-display text-[2.5rem] font-semibold leading-none tracking-[-0.02em] text-verdict-dangerous tnum [font-stretch:78%]">
                97
              </p>
              <p className="mt-1 uppercase tracking-[0.12em] text-verdict-dangerous">dangerous</p>
            </motion.div>
          ) : (
            <motion.p key="pending" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }} className="text-slate-500">
              weighing<span className="feed-blink">_</span>
            </motion.p>
          )}
        </AnimatePresence>
      </div>
    </div>
  );
}

/** Text that resolves from noise, left to right, once. */
function Decode({ text, reduce }: { text: string; reduce: boolean }) {
  const [shown, setShown] = useState(reduce ? text : '');
  useEffect(() => {
    if (reduce) return;
    const glyphs = 'abcdefghijklmnopqrstuvwxyz_./0123456789';
    let frame = 0;
    const total = 14;
    const id = window.setInterval(() => {
      frame += 1;
      const settled = Math.floor((frame / total) * text.length);
      setShown(
        text
          .split('')
          .map((ch, i) => (i < settled || ch === ' ' ? ch : glyphs[Math.floor(Math.random() * glyphs.length)]))
          .join(''),
      );
      if (frame >= total) {
        setShown(text);
        window.clearInterval(id);
      }
    }, 28);
    return () => window.clearInterval(id);
  }, [text, reduce]);
  return <span className="truncate">{shown}</span>;
}

/** Horizontal slices of the photo, offset for a single beat. */
function GlitchSlices() {
  return (
    <div aria-hidden="true" className="feed-glitch pointer-events-none absolute inset-0">
      <img
        src={operator}
        alt=""
        className="h-full w-full object-cover"
        style={{ filter: 'grayscale(1) contrast(1.6) brightness(0.9) sepia(1) hue-rotate(70deg) saturate(3)' }}
      />
    </div>
  );
}

/** Corner brackets that lock onto the face; the label stays "unknown". */
function Reticle({ reduce }: { reduce: boolean }) {
  return (
    <motion.div
      className="absolute"
      style={{ left: '39%', top: '14%', width: '23%', height: '34%' }}
      initial={reduce ? false : { opacity: 0, scale: 1.35 }}
      animate={{ opacity: 1, scale: 1 }}
      transition={{ delay: 0.6, duration: 0.9, ease: [0.2, 0.8, 0.2, 1] }}
      aria-hidden="true"
    >
      <svg viewBox="0 0 100 100" preserveAspectRatio="none" className="h-full w-full overflow-visible">
        {['M0 18 V0 H18', 'M82 0 H100 V18', 'M100 82 V100 H82', 'M18 100 H0 V82'].map((d) => (
          <path key={d} d={d} fill="none" stroke="rgb(var(--brand-300))" strokeWidth="1.5" vectorEffect="non-scaling-stroke" />
        ))}
      </svg>
      <motion.span
        className="absolute bottom-0 left-full ml-2 whitespace-nowrap rounded-sm bg-canvas/80 px-1.5 py-0.5 font-mono text-[0.6rem] uppercase tracking-[0.12em] text-brand-300"
        initial={reduce ? false : { opacity: 0, x: -4 }}
        animate={{ opacity: 1, x: 0 }}
        transition={{ delay: 1.5, duration: 0.4 }}
      >
        sender · unknown
      </motion.span>
    </motion.div>
  );
}

function Ticks() {
  const tick = 'absolute h-3 w-3 border-slate-600';
  return (
    <div aria-hidden="true" className="pointer-events-none absolute -inset-2">
      <span className={`${tick} left-0 top-0 border-l border-t`} />
      <span className={`${tick} right-0 top-0 border-r border-t`} />
      <span className={`${tick} bottom-0 left-0 border-b border-l`} />
      <span className={`${tick} bottom-0 right-0 border-b border-r`} />
    </div>
  );
}
