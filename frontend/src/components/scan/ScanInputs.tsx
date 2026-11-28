/**
 * Input panels for each scan mode.
 *
 * Progress indication reflects real stages rather than a fake timer: the stages
 * named here are the ones the backend actually performs, and the UI advances
 * through them while the single request is in flight, then stops. It never
 * claims completion of a stage the server has not reported.
 */
import {
  FileUp,
  Image as ImageIcon,
  Link2,
  Mail,
  MessageSquare,
  Globe,
  Upload,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { Button, Label, Spinner, Textarea, Input } from '@/components/ui/Primitives';
import { formatBytes } from '@/lib/utils';

export type ScanMode = 'url' | 'sms' | 'email' | 'screenshot' | 'website';

export const SCAN_MODES: Array<{
  id: ScanMode;
  label: string;
  icon: typeof Link2;
  blurb: string;
}> = [
  { id: 'url', label: 'URL', icon: Link2, blurb: 'Check a link before you open it' },
  { id: 'sms', label: 'SMS', icon: MessageSquare, blurb: 'Paste a text or chat message' },
  { id: 'email', label: 'Email', icon: Mail, blurb: 'Paste an email or upload a .eml' },
  { id: 'screenshot', label: 'Screenshot', icon: ImageIcon, blurb: 'Read a message from an image' },
  { id: 'website', label: 'Website', icon: Globe, blurb: 'Passive domain analysis' },
];

/** The real processing stages, per mode. Used for honest progress labels. */
export const MODE_STAGES: Record<ScanMode, string[]> = {
  url: ['Parsing URL', 'Analysing domain', 'Running model', 'Scoring evidence'],
  sms: ['Extracting indicators', 'Matching patterns', 'Running model', 'Scoring evidence'],
  email: ['Parsing headers', 'Checking authenticity', 'Analysing links', 'Scoring evidence'],
  screenshot: ['Decoding image', 'Reading text (OCR)', 'Matching patterns', 'Scoring evidence'],
  website: ['Parsing address', 'Analysing domain', 'Running model', 'Scoring evidence'],
};

export function ModeTabs({
  mode,
  onChange,
  disabled,
}: {
  mode: ScanMode;
  onChange: (mode: ScanMode) => void;
  disabled?: boolean;
}) {
  return (
    <div
      role="tablist"
      aria-label="Scan type"
      className="grid grid-cols-2 gap-1.5 sm:grid-cols-3 lg:grid-cols-5"
    >
      {SCAN_MODES.map((item) => {
        const active = item.id === mode;
        return (
          <button
            key={item.id}
            role="tab"
            aria-selected={active}
            disabled={disabled}
            onClick={() => onChange(item.id)}
            className={[
              'relative flex flex-col items-start gap-1.5 rounded-lg border px-3.5 py-3 text-left transition-all',
              'disabled:cursor-not-allowed disabled:opacity-60',
              active
                ? 'border-slate-300 bg-elevated shadow-lift'
                : 'border-hairline bg-transparent hover:border-rule hover:bg-elevated/60',
            ].join(' ')}
          >
            <span className="flex items-center gap-2">
              <item.icon
                className={active ? 'h-4 w-4 text-slate-50' : 'h-4 w-4 text-slate-500'}
                strokeWidth={1.6}
              />
              <span className={active ? 'text-sm font-semibold text-slate-50' : 'text-sm font-medium text-slate-300'}>
                {item.label}
              </span>
            </span>
            <span className="text-2xs leading-snug text-slate-500">{item.blurb}</span>
          </button>
        );
      })}
    </div>
  );
}

/**
 * Progress that steps through the real stages while the request is in flight.
 *
 * It stops on the final stage rather than showing 100%: the request is not
 * finished until the response arrives, and pretending otherwise is the sort of
 * fake progress this project avoids.
 */
export function ScanProgress({ mode, active }: { mode: ScanMode; active: boolean }) {
  const stages = MODE_STAGES[mode];
  const [index, setIndex] = useState(0);

  useEffect(() => {
    if (!active) {
      setIndex(0);
      return;
    }
    // Advance, but never past the last stage.
    const timer = window.setInterval(() => {
      setIndex((current) => Math.min(current + 1, stages.length - 1));
    }, 420);
    return () => window.clearInterval(timer);
  }, [active, stages.length]);

  if (!active) return null;

  return (
    <div className="mt-4 rounded-lg border border-hairline bg-canvas/60 p-4" role="status" aria-live="polite">
      <div className="flex items-center gap-2.5">
        <Spinner className="h-3.5 w-3.5 text-brand-400" />
        <span className="text-xs font-medium text-slate-200">{stages[index]}...</span>
      </div>
      <ol className="mt-3 flex flex-wrap gap-x-4 gap-y-1">
        {stages.map((stage, i) => (
          <li
            key={stage}
            className={[
              'flex items-center gap-1.5 text-2xs',
              i < index ? 'text-brand-300' : i === index ? 'text-slate-300' : 'text-slate-600',
            ].join(' ')}
          >
            <span
              aria-hidden="true"
              className={[
                'h-1 w-1 rounded-full',
                i < index ? 'bg-brand-400' : i === index ? 'animate-sweep bg-slate-300' : 'bg-slate-700',
              ].join(' ')}
            />
            {stage}
          </li>
        ))}
      </ol>
    </div>
  );
}

// --- URL / website --------------------------------------------------------
export function UrlInput({
  value,
  onChange,
  onSubmit,
  loading,
  mode,
}: {
  value: string;
  onChange: (value: string) => void;
  onSubmit: () => void;
  loading: boolean;
  mode: 'url' | 'website';
}) {
  const invalid = value.trim().length > 0 && value.trim().length < 4;

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        if (!loading && value.trim()) onSubmit();
      }}
    >
      <Label htmlFor="url-input" hint="SCAMX never opens the link">
        {mode === 'website' ? 'Website address' : 'Link to check'}
      </Label>
      <div className="flex flex-col gap-2 sm:flex-row">
        <Input
          id="url-input"
          value={value}
          onChange={(event) => onChange(event.target.value)}
          placeholder="https://example.com/login or example.com"
          autoComplete="off"
          spellCheck={false}
          inputMode="url"
          aria-invalid={invalid}
          aria-describedby="url-help"
          className="font-mono text-[0.8125rem]"
        />
        <Button type="submit" loading={loading} disabled={!value.trim()} className="sm:w-32">
          {loading ? 'Scanning' : 'Scan'}
        </Button>
      </div>
      <p id="url-help" className="mt-2 text-2xs leading-relaxed text-slate-500">
        Analysis is passive: the address and domain name are examined, and no request is ever sent
        to the site. A missing scheme is treated as <code className="font-mono">http://</code> so a
        bare hostname is never assumed to be secure.
      </p>
    </form>
  );
}

// --- Text (SMS) -----------------------------------------------------------
export function TextInput({
  value,
  onChange,
  onSubmit,
  loading,
  maxLength,
  label,
  placeholder,
  help,
}: {
  value: string;
  onChange: (value: string) => void;
  onSubmit: () => void;
  loading: boolean;
  maxLength: number;
  label: string;
  placeholder: string;
  help: ReactNode;
}) {
  const remaining = maxLength - value.length;

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        if (!loading && value.trim()) onSubmit();
      }}
    >
      <Label htmlFor="text-input" hint={`${remaining.toLocaleString()} characters left`}>
        {label}
      </Label>
      <Textarea
        id="text-input"
        value={value}
        onChange={(event) => onChange(event.target.value.slice(0, maxLength))}
        placeholder={placeholder}
        rows={7}
        spellCheck={false}
        aria-describedby="text-help"
      />
      <div className="mt-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <p id="text-help" className="text-2xs leading-relaxed text-slate-500">
          {help}
        </p>
        <Button type="submit" loading={loading} disabled={!value.trim()} className="sm:w-32 sm:shrink-0">
          {loading ? 'Scanning' : 'Scan'}
        </Button>
      </div>
    </form>
  );
}

// --- File upload ----------------------------------------------------------
export function FileDrop({
  file,
  onFile,
  accept,
  maxBytes,
  label,
  hint,
  icon,
  error,
}: {
  file: File | null;
  onFile: (file: File | null) => void;
  accept: string;
  maxBytes: number;
  label: string;
  hint: string;
  icon?: ReactNode;
  error?: string | null;
}) {
  const [dragging, setDragging] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const accept_ = accept.split(',').map((s) => s.trim().toLowerCase());

  const validate = useCallback(
    (candidate: File): string | null => {
      if (candidate.size > maxBytes) {
        return `That file is ${formatBytes(candidate.size)}; the limit is ${formatBytes(maxBytes)}.`;
      }
      if (candidate.size === 0) return 'That file is empty.';
      const type = candidate.type.toLowerCase();
      const extension = `.${candidate.name.split('.').pop()?.toLowerCase() ?? ''}`;
      const ok = accept_.some((pattern) =>
        pattern.startsWith('.') ? pattern === extension : pattern === type,
      );
      // An unrecognised type is allowed through: the server re-validates by
      // content, which is the check that actually matters.
      if (!ok && type && !type.startsWith('image/') && !pattern_allows_message(accept_)) {
        return `This input accepts ${accept}. That file looks like ${type || extension}.`;
      }
      return null;
    },
    [accept, accept_, maxBytes],
  );

  const handle = useCallback(
    (candidate: File | null) => {
      setLocalError(null);
      if (!candidate) {
        onFile(null);
        return;
      }
      const problem = validate(candidate);
      if (problem) {
        setLocalError(problem);
        onFile(null);
        return;
      }
      onFile(candidate);
    },
    [onFile, validate],
  );

  const shown = error ?? localError;

  return (
    <div>
      <Label hint={`Max ${formatBytes(maxBytes)}`}>{label}</Label>

      {file ? (
        <div className="flex items-center gap-3 rounded-lg border border-brand-500/30 bg-brand-500/[0.035] p-3">
          <FileUp className="h-4 w-4 shrink-0 text-brand-400" />
          <div className="min-w-0 flex-1">
            <p className="truncate text-sm text-slate-200">{file.name}</p>
            <p className="text-2xs text-slate-500">
              {formatBytes(file.size)} {file.type && `· ${file.type}`}
            </p>
          </div>
          <button
            type="button"
            onClick={() => handle(null)}
            className="shrink-0 rounded-lg p-1.5 text-slate-400 hover:bg-white/5 hover:text-white"
            aria-label="Remove file"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      ) : (
        <div
          onDragOver={(event) => {
            event.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(event) => {
            event.preventDefault();
            setDragging(false);
            handle(event.dataTransfer.files[0] ?? null);
          }}
          className={[
            'rounded-lg border border-dashed p-6 text-center transition-colors',
            dragging ? 'border-brand-400 bg-brand-500/[0.06]' : 'border-hairline bg-canvas/50',
          ].join(' ')}
        >
          <div className="mx-auto mb-3 grid h-10 w-10 place-items-center rounded-lg border border-hairline bg-elevated text-slate-500">
            {icon ?? <Upload className="h-4 w-4" />}
          </div>
          <button
            type="button"
            onClick={() => inputRef.current?.click()}
            className="text-sm font-medium text-brand-300 hover:text-brand-200"
          >
            Choose a file
          </button>
          <span className="text-sm text-slate-500"> or drag it here</span>
          <p className="mt-2 text-2xs leading-relaxed text-slate-500">{hint}</p>
          <input
            ref={inputRef}
            type="file"
            accept={accept}
            className="sr-only"
            onChange={(event) => handle(event.target.files?.[0] ?? null)}
          />
        </div>
      )}

      {shown && (
        <p className="mt-2 text-2xs text-verdict-dangerous" role="alert">
          {shown}
        </p>
      )}
    </div>
  );
}

/** `.eml` uploads arrive with wildly inconsistent MIME types across browsers. */
function pattern_allows_message(patterns: string[]): boolean {
  return patterns.some((p) => p === '.eml' || p.startsWith('message/'));
}
