/**
 * Renders user-submitted content as plain text.
 *
 * Every scanned message, URL, OCR string and extracted indicator is
 * attacker-controlled. React escapes interpolated children by default, so the
 * real purpose of this component is to make that decision *explicit and
 * greppable*: if content is attacker-controlled it goes through here, and
 * auditing "is any untrusted value rendered unsafely?" reduces to searching for
 * `dangerouslySetInnerHTML` and checking these call sites cover the rest.
 *
 * It also replaces control characters, which can otherwise reorder displayed
 * text (the bidirectional overrides especially) and make a malicious URL read
 * as a benign one.
 */
import type { HTMLAttributes, ReactElement } from 'react';
import { cn } from '@/lib/utils';

// C0/C1 control characters plus the bidi marks and isolates used in spoofing.
const CONTROL_CHARS = new RegExp(
  '[\\u0000-\\u0008\\u000B-\\u001F\\u007F-\\u009F\\u200E\\u200F\\u202A-\\u202E\\u2066-\\u2069]',
  'g',
);

/** Replace characters that could visually reorder or hide content. */
export function sanitiseForDisplay(value: string): string {
  return value.replace(CONTROL_CHARS, '�');
}

interface Props extends Omit<HTMLAttributes<HTMLElement>, 'children' | 'dir'> {
  children: string | null | undefined;
  /** Render in a monospace block. Use for URLs and raw message text. */
  mono?: boolean;
  /** Clamp to this many lines. */
  clamp?: 1 | 2 | 3 | 4;
  as?: 'span' | 'p' | 'div';
}

const CLAMP_CLASS: Record<number, string> = {
  1: 'line-clamp-1',
  2: 'line-clamp-2',
  3: 'line-clamp-3',
  4: 'line-clamp-4',
};

export function UntrustedText({
  children,
  className,
  mono = false,
  clamp,
  as: Tag = 'span',
  ...rest
}: Props): ReactElement | null {
  if (children === null || children === undefined || children === '') return null;

  return (
    <Tag
      // Forces left-to-right layout so a stray RTL mark in the content cannot
      // flip the surrounding UI.
      dir="ltr"
      className={cn(
        'break-words',
        mono && 'font-mono text-[0.8125rem] leading-relaxed',
        clamp ? CLAMP_CLASS[clamp] : undefined,
        className,
      )}
      {...rest}
    >
      {sanitiseForDisplay(children)}
    </Tag>
  );
}
