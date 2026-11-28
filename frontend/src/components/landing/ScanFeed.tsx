/**
 * Landing hero visual: a graded "scan feed" over the operator image.
 *
 * The picture is a person you cannot identify. The motion is the point of the
 * product: SCAMX does not try to say *who* sent a message - it reads what the
 * message itself gives away. So the reticle on the face stays "unknown" while
 * the evidence lines underneath resolve into a verdict.
 *
 * Restraint rules: one accent colour, mono type for machine text, no glow, no
 * flashing. Under prefers-reduced-motion every loop stops and the final state
 * is shown.
 */
import { AnimatePresence, motion, useReducedMotion } from 'framer-motion';
import { useEffect, useState } from 'react';
import operator from '@/assets/hero-operator.jpg';

const LINES: { weight: string; code: string }[] = [
  { weight: '+32', code: 'domain.brand_token_mismatch' },
  { weight: '+12', code: 'url.suspicious_keyword_cluster' },
  { weight: '+7', code: 'url.suspicious_tld' },
  { weight: '0', code: 'url.no_https  (context)' },
];

// One cycle: parse, four evidence lines, verdict, hold, restart.
const STEP_MS = 820;
const VERDICT_STEP = LINES.length + 2;
const CYCLE_STEPS = VERDICT_STEP + 5;

// Film grain as an inline SVG, so nothing is fetched at runtime.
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
  const frames = pad(Math.floor(d.getMilliseconds() / 40));
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}:${frames}`;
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

export function ScanFeed() {
  const reduce = useReducedMotion() ?? false;
  const step = useCycle(!reduce);
  const timecode = useTimecode(!reduce);
  const cycleKey = step === 0 ? 'reset' : 'run';

  return (
    <figure>
      <div className="relative">
        {/* Registration ticks outside the frame, like a viewfinder. */}
        <Ticks />

        <div
          className="relative aspect-[3/2] overflow-hidden rounded-t-lg border border-rule/80 bg-canvas"
          role="img"
          aria-label="A hooded figure at a laptop, graded green. Overlaid scan readout: the sender is unknown, while four evidence items resolve to a DANGEROUS verdict with risk 97."
        >
          {/* Image + reticle drift together so the reticle stays on the face. */}
          <div className="feed-drift absolute inset-0 will-change-transform">
            <img
              src={operator}
              alt=""
              className="h-full w-full object-cover"
              style={{ filter: 'grayscale(1) contrast(1.25) brightness(0.72)' }}
              draggable={false}
            />
            {/* Duotone: colour-blend the greyscale image into the accent. */}
            <div
              className="absolute inset-0 mix-blend-color"
              style={{ background: 'rgb(var(--brand-700))' }}
            />
            <div
              className="absolute inset-0 mix-blend-multiply"
              style={{ background: 'rgb(var(--brand-900) / 0.35)' }}
            />
            <Reticle reduce={reduce} />
          </div>

          {/* Vignette, scanlines, grain. */}
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-0"
            style={{
              background:
                'radial-gradient(120% 90% at 50% 40%, transparent 45%, rgb(var(--canvas) / 0.85) 100%)',
            }}
          />
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-0 opacity-[0.18]"
            style={{
              backgroundImage:
                'repeating-linear-gradient(to bottom, rgb(0 0 0 / 0.9) 0 1px, transparent 1px 3px)',
            }}
          />
          <div
            aria-hidden="true"
            className="feed-grain pointer-events-none absolute -inset-[20%] opacity-[0.22] mix-blend-overlay"
            style={{ backgroundImage: GRAIN }}
          />

          {/* Scan beam. */}
          {!reduce && (
            <div
              aria-hidden="true"
              className="feed-scan pointer-events-none absolute inset-x-0 -top-[25%] h-[25%]"
            >
              <div
                className="h-full w-full"
                style={{
                  background:
                    'linear-gradient(to bottom, transparent, rgb(var(--brand-400) / 0.10) 85%, rgb(var(--brand-300) / 0.35))',
                }}
              />
              <div className="h-px w-full" style={{ background: 'rgb(var(--brand-300) / 0.7)' }} />
            </div>
          )}

          {/* HUD: top bar. */}
          <div className="absolute inset-x-0 top-0 flex items-center justify-between px-4 py-3 font-mono text-[0.65rem] uppercase tracking-[0.12em] text-slate-300">
            <span className="flex items-center gap-2">
              <span className="feed-blink h-1.5 w-1.5 rounded-full bg-verdict-dangerous" aria-hidden="true" />
              Feed 03 · inbound sms
            </span>
            <span className="tnum text-slate-400">{timecode}</span>
          </div>
        </div>

        {/* Readout strip under the image: evidence resolving into a verdict. */}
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
                        transition={{
                          duration: 0.35,
                          ease: [0.2, 0.8, 0.2, 1],
                        }}
                        className="flex gap-3"
                      >
                        <span
                          className={
                            line.weight === '0' ? 'w-7 text-slate-500' : 'w-7 text-verdict-dangerous'
                          }
                        >
                          {line.weight}
                        </span>
                        <span className="truncate">{line.code}</span>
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
                >
                  <p className="font-serif text-[2.25rem] leading-none tracking-[-0.02em] text-verdict-dangerous tnum">
                    97
                  </p>
                  <p className="mt-1 uppercase tracking-[0.12em] text-verdict-dangerous">dangerous</p>
                </motion.div>
              ) : (
                <motion.p
                  key="pending"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                  className="text-slate-500"
                >
                  weighing<span className="feed-blink">_</span>
                </motion.p>
              )}
            </AnimatePresence>
          </div>
        </div>
      </div>

      <figcaption className="mt-4 flex items-start gap-3 text-xs leading-relaxed text-slate-500">
        <span className="mt-[0.45rem] h-px w-6 shrink-0 bg-slate-600" aria-hidden="true" />
        SCAMX never tries to identify who sent a message. It reads what the message gives away.
      </figcaption>
    </figure>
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
          <path
            key={d}
            d={d}
            fill="none"
            stroke="rgb(var(--brand-300))"
            strokeWidth="1.5"
            vectorEffect="non-scaling-stroke"
          />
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
