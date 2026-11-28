/**
 * The landing headline.
 *
 * Set in Chakra Petch: chamfered corners give it a technical edge while the
 * letterforms stay plain enough to read at a glance. The one moment of motion is functional: "before" is marked the
 * way a scanner marks a match - a phosphor block wipes across it and the word
 * inverts. Lines rise in once; nothing loops.
 */
import { motion, useReducedMotion } from 'framer-motion';
import type { ReactNode } from 'react';

const EASE = [0.2, 0.8, 0.2, 1] as const;

function Line({ index, children, reduce }: { index: number; children: ReactNode; reduce: boolean }) {
  return (
    <span className="block overflow-hidden pb-[0.08em]">
      <motion.span
        className="block"
        initial={reduce ? false : { y: '105%' }}
        animate={{ y: '0%' }}
        transition={{ delay: 0.15 + index * 0.12, duration: 0.85, ease: EASE }}
      >
        {children}
      </motion.span>
    </span>
  );
}

/** "before", marked by a wiping phosphor block. */
function Marked({ children, reduce }: { children: string; reduce: boolean }) {
  return (
    <span className="relative inline-block">
      <span className="text-brand-400">{children}</span>
      <motion.span
        aria-hidden="true"
        className="absolute -inset-x-[0.06em] inset-y-[0.08em] bg-brand-400 px-[0.06em] text-canvas"
        style={{ lineHeight: 'inherit' }}
        initial={reduce ? false : { clipPath: 'inset(0 100% 0 0)' }}
        animate={{ clipPath: 'inset(0 0% 0 0)' }}
        transition={{ delay: 1.05, duration: 0.7, ease: [0.7, 0, 0.2, 1] }}
      >
        <span className="relative -top-[0.08em] block">{children}</span>
      </motion.span>
      {/* Scanner edge travelling with the wipe. */}
      {!reduce && (
        <motion.span
          aria-hidden="true"
          className="absolute inset-y-0 w-[2px] bg-brand-200"
          initial={{ left: '0%', opacity: 0 }}
          animate={{ left: ['0%', '100%'], opacity: [0, 1, 1, 0] }}
          transition={{ delay: 1.05, duration: 0.7, ease: [0.7, 0, 0.2, 1] }}
        />
      )}
    </span>
  );
}

export function Headline() {
  const reduce = useReducedMotion() ?? false;
  return (
    <h1
      aria-label="Know what a link is before you click it."
      className="mt-7 font-display text-[2.35rem] font-semibold leading-[1.04] tracking-[-0.015em] text-slate-50 sm:text-[3.45rem]"
    >
      <span aria-hidden="true">
        <Line index={0} reduce={reduce}>
          Know what a link is
        </Line>
        <Line index={1} reduce={reduce}>
          <Marked reduce={reduce}>before</Marked> you click it.
        </Line>
      </span>
    </h1>
  );
}
