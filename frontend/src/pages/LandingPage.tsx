/**
 * Landing page.
 *
 * The hero CTA is a working scanner, not a screenshot: a visitor can paste a
 * link and get a real verdict before reading anything else. Until they do, the
 * right-hand column shows a clearly labelled specimen of the report format.
 * Claims on this page are limited to what the product does - there are no
 * invented user counts, no "threats blocked" ticker, and every accuracy figure
 * links to the Settings page where its measurement method is stated.
 */
import { ArrowRight, ArrowUpRight, Github, Minus } from 'lucide-react';
import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { VERDICT_META, VerdictBadge } from '@/components/report/Verdict';
import { ThemeToggle, Wordmark } from '@/components/ui/Brand';
import { ApiErrorNotice } from '@/components/ui/ApiErrorNotice';
import { Button, Spinner } from '@/components/ui/Primitives';
import { UntrustedText } from '@/components/ui/UntrustedText';
import { useScanMutation } from '@/hooks/useApi';
import { api } from '@/lib/api';
import { cn } from '@/lib/utils';
import type { ScanDetail } from '@/types/api';

/** Fictional, non-resolving samples from the demo corpus. */
const SAMPLES = [
  { label: 'Lookalike bank', value: 'http://sbi-kyc-verify.tk/account/update?id=aa11bb22cc33' },
  { label: 'The @ trick', value: 'http://192.168.0.5@paytm-cashback.xyz/claim' },
  { label: 'Typosquat', value: 'https://gogole.com/accounts/signin' },
  { label: 'Genuine bank', value: 'https://www.sbi.co.in/web/personal-banking' },
];

const STEPS = [
  {
    n: '01',
    title: 'Read, never visit',
    body: 'The address, message or headers are parsed in place. No page is fetched, no WHOIS or DNS query is made, so nothing tips off the sender.',
  },
  {
    n: '02',
    title: 'Weigh each signal',
    body: 'Every finding carries a signed weight inside a capped family. A model may add at most 40 points; DANGEROUS starts at 60 and needs a checkable fact.',
  },
  {
    n: '03',
    title: 'Explain the verdict',
    body: 'The report lists each signal as an observation or an inference, shows the arithmetic, and states what the scan could not determine.',
  },
];

const PRINCIPLES = [
  {
    title: 'Evidence, not a score',
    body: 'Every verdict itemises the signals behind it, each labelled as an observed fact or an inference, with the weight it contributed.',
  },
  {
    title: 'Models cannot overrule evidence',
    body: 'A classifier contributes at most 40 points against a 60-point danger threshold, so no model can escalate a verdict without corroboration.',
  },
  {
    title: 'Genuine messages stay safe',
    body: '"Do not share this OTP" is the warning real banks send. Negation-aware rules and weighted benign evidence keep it from being flagged.',
  },
  {
    title: 'Relationships you can audit',
    body: 'Indicators link into a graph where every edge states why it exists. Shared templates are recorded as templates, never as shared ownership.',
  },
  {
    title: 'Built for Indian scam patterns',
    body: 'UPI collect requests, KYC impersonation, digital arrest, courier fees and electricity disconnection are first-class categories.',
  },
  {
    title: '"Not enough evidence" is an answer',
    body: 'When input is unparseable or carries too little signal, SCAMX says so instead of defaulting to safe.',
  },
];

const LIMITS = [
  'It does not open or fetch submitted links, so it cannot tell you what a page contains.',
  'It performs no WHOIS, DNS, certificate or threat-feed lookup, so it never claims a domain is new or blocklisted.',
  'It does not treat HTTPS as a safety signal. Certificates are free and most phishing sites have one.',
  'It does not detect every scam. Measured recall and false-positive rates are published in the app.',
  'It does not let unverified community reports change a verdict.',
  'It does not send your messages anywhere unless you configure an external LLM provider.',
];

export function LandingPage() {
  const [url, setUrl] = useState('');
  const [result, setResult] = useState<ScanDetail | null>(null);
  const navigate = useNavigate();
  const scan = useScanMutation((value: string) => api.scanUrl(value));

  const run = (value = url) => {
    const target = value.trim();
    if (!target) return;
    setUrl(target);
    setResult(null);
    scan.mutate(target, { onSuccess: setResult });
  };

  return (
    <div className="min-h-screen bg-canvas">
      {/* Header */}
      <header className="sticky top-0 z-20 border-b border-hairline bg-canvas/90 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-6xl items-center gap-6 px-5 sm:px-8">
          <Link to="/" aria-label="SCAMX home">
            <Wordmark />
          </Link>
          <nav className="hidden items-center gap-6 text-[0.8125rem] text-slate-500 md:flex">
            <a href="#how" className="transition-colors hover:text-slate-100">
              How it works
            </a>
            <a href="#accuracy" className="transition-colors hover:text-slate-100">
              Accuracy
            </a>
            <Link to="/learn" className="transition-colors hover:text-slate-100">
              Scam simulator
            </Link>
          </nav>
          <div className="ml-auto flex items-center gap-1">
            <a
              href="https://github.com/manvithh06/SCAMX"
              target="_blank"
              rel="noreferrer noopener"
              className="grid h-8 w-8 place-items-center rounded-lg text-slate-500 transition-colors hover:bg-white/5 hover:text-slate-100"
              aria-label="Source on GitHub"
            >
              <Github className="h-4 w-4" strokeWidth={1.6} />
            </a>
            <ThemeToggle />
            <Link to="/dashboard" className="ml-2">
              <Button size="sm">
                Open app
                <ArrowRight className="h-3.5 w-3.5" />
              </Button>
            </Link>
          </div>
        </div>
      </header>

      {/* Hero */}
      <section>
        <div className="mx-auto grid max-w-6xl gap-14 px-5 pb-20 pt-16 sm:px-8 lg:grid-cols-[1.1fr_1fr] lg:gap-16 lg:pt-24">
          <div>
            <p className="eyebrow flex items-center gap-3">
              <span className="h-px w-8 bg-slate-600" aria-hidden="true" />
              Fraud intelligence you can audit
            </p>

            <h1 className="display mt-6 text-[2.75rem] leading-[1.02] text-balance sm:text-[4.25rem]">
              Know what a link is <em className="italic text-brand-400">before</em> you click it.
            </h1>

            <p className="mt-6 max-w-xl text-[1.0625rem] leading-relaxed text-slate-400 text-pretty">
              SCAMX checks phishing links, scam SMS, suspicious emails and screenshots, then shows
              the evidence behind every verdict. It never opens the link, and it tells you what it
              could not determine.
            </p>

            {/* Working scanner, not a mockup. */}
            <form
              onSubmit={(event) => {
                event.preventDefault();
                run();
              }}
              className="mt-9 max-w-xl"
            >
              <div className="flex items-center gap-2 rounded-xl border border-rule bg-elevated p-1.5 shadow-lift transition-colors focus-within:border-brand-500/70">
                <input
                  value={url}
                  onChange={(event) => setUrl(event.target.value)}
                  placeholder="Paste a suspicious link"
                  aria-label="URL to scan"
                  autoComplete="off"
                  spellCheck={false}
                  inputMode="url"
                  className="h-11 min-w-0 flex-1 bg-transparent px-3 font-mono text-[0.875rem] text-slate-100 placeholder:font-sans placeholder:text-slate-600 focus:outline-none focus-visible:ring-0 focus-visible:ring-offset-0"
                />
                <Button type="submit" loading={scan.isPending} disabled={!url.trim()} className="h-11 px-5">
                  {scan.isPending ? 'Scanning' : 'Scan'}
                  {!scan.isPending && <ArrowRight className="h-4 w-4" />}
                </Button>
              </div>
            </form>

            <div className="mt-4 flex max-w-xl flex-wrap items-center gap-x-1 gap-y-2 text-[0.8125rem]">
              <span className="mr-2 text-slate-500">Try</span>
              {SAMPLES.map((sample) => (
                <button
                  key={sample.label}
                  type="button"
                  onClick={() => run(sample.value)}
                  className="rounded-md border border-hairline bg-surface px-2.5 py-1 text-slate-400 transition-colors hover:border-rule hover:text-slate-100"
                >
                  {sample.label}
                </button>
              ))}
            </div>

            <div className="mt-10 flex flex-wrap items-center gap-x-6 gap-y-3 border-t border-hairline pt-6 text-[0.8125rem]">
              <Link
                to="/scan"
                className="group inline-flex items-center gap-1.5 font-medium text-slate-100"
              >
                Scan an SMS, email or screenshot
                <ArrowRight className="h-3.5 w-3.5 transition-transform group-hover:translate-x-0.5" />
              </Link>
              <Link to="/learn" className="text-slate-500 transition-colors hover:text-slate-100">
                How these scams work
              </Link>
            </div>
          </div>

          {/* Result column: the live result, or a labelled specimen. */}
          <div className="lg:pt-6">
            {scan.isError ? (
              <ApiErrorNotice error={scan.error} />
            ) : scan.isPending ? (
              <PendingCard />
            ) : result ? (
              <ResultCard result={result} onOpen={() => navigate(`/investigations/${result.id}`)} />
            ) : (
              <SpecimenCard />
            )}
          </div>
        </div>
      </section>

      {/* How it works */}
      <section id="how" className="scroll-mt-16 border-t border-hairline bg-surface">
        <div className="mx-auto max-w-6xl px-5 py-20 sm:px-8">
          <SectionHeading
            eyebrow="How a verdict is reached"
            title="A detector you can argue with."
            body="Most scam checkers return a number and no reasoning. SCAMX is built so a sceptical reader can see which signals fired, how much each counted, and what the tool could not determine."
          />
          <ol className="mt-14 grid gap-px overflow-hidden rounded-xl border border-hairline bg-hairline md:grid-cols-3">
            {STEPS.map((step) => (
              <li key={step.n} className="bg-elevated p-7">
                <span className="font-mono text-xs text-slate-500">{step.n}</span>
                <h3 className="display mt-8 text-2xl">{step.title}</h3>
                <p className="mt-3 text-sm leading-relaxed text-slate-500 text-pretty">{step.body}</p>
              </li>
            ))}
          </ol>
        </div>
      </section>

      {/* Principles */}
      <section className="border-t border-hairline">
        <div className="mx-auto max-w-6xl px-5 py-20 sm:px-8">
          <SectionHeading eyebrow="Design commitments" title="Each one is enforced in code and covered by tests." />
          <dl className="mt-12 grid gap-x-12 sm:grid-cols-2 lg:grid-cols-3">
            {PRINCIPLES.map((item) => (
              <div key={item.title} className="border-t border-rule/70 py-6">
                <dt className="text-[0.9375rem] font-semibold text-slate-50">{item.title}</dt>
                <dd className="mt-2 text-sm leading-relaxed text-slate-500 text-pretty">{item.body}</dd>
              </div>
            ))}
          </dl>
        </div>
      </section>

      {/* Accuracy */}
      <section id="accuracy" className="scroll-mt-16 border-t border-hairline bg-slate-50 text-slate-950">
        <div className="mx-auto max-w-6xl px-5 py-20 sm:px-8">
          <div className="grid gap-12 lg:grid-cols-[1fr_1.4fr] lg:gap-16">
            <div>
              <p className="font-mono text-2xs font-medium uppercase tracking-[0.08em] text-slate-600">
                Measured, never asserted
              </p>
              <h2 className="mt-4 font-serif text-[2.25rem] leading-[1.08] tracking-[-0.015em] text-balance">
                The honest number is lower. It is also the one you can trust.
              </h2>
              <p className="mt-5 text-sm leading-relaxed text-slate-700 text-pretty">
                Published phishing detectors often claim 95% or more, usually on a random split
                where the same domain sits in training and test. SCAMX splits by registered domain,
                so the model is never scored on a domain it has already seen.
              </p>
              <Link
                to="/settings"
                className="mt-6 inline-flex items-center gap-1.5 text-sm font-medium underline decoration-slate-600 underline-offset-4 hover:decoration-current"
              >
                Methodology and model history
                <ArrowUpRight className="h-3.5 w-3.5" />
              </Link>
            </div>
            <dl className="grid grid-cols-2 gap-px self-start overflow-hidden rounded-xl bg-slate-700/40">
              {[
                ['0.877', 'ROC-AUC, URL model', 'held-out, split by domain'],
                ['32,639', 'Test URLs', 'never seen in training'],
                ['0.655', 'Recall', 'a third of malicious URLs are missed, which is why the model is capped'],
                ['0.003', 'False-positive rate, text model', 'on 1,032 held-out messages'],
              ].map(([value, label, note]) => (
                <div key={label} className="bg-slate-50 p-6">
                  <dd className="font-serif text-[2.75rem] leading-none tabular-nums tracking-[-0.02em]">{value}</dd>
                  <dt className="mt-3 text-[0.8125rem] font-medium">{label}</dt>
                  <p className="mt-1 text-xs leading-relaxed text-slate-600">{note}</p>
                </div>
              ))}
            </dl>
          </div>
        </div>
      </section>

      {/* Limits */}
      <section className="border-t border-hairline">
        <div className="mx-auto max-w-6xl px-5 py-20 sm:px-8">
          <div className="grid gap-12 lg:grid-cols-[1fr_1.4fr] lg:gap-16">
            <SectionHeading
              eyebrow="Stated up front"
              title="What SCAMX deliberately does not do."
              body="A security tool that overstates its reach is worse than no tool, because people act on the reassurance."
            />
            <ul className="divide-y divide-hairline border-y border-hairline">
              {LIMITS.map((item) => (
                <li key={item} className="flex gap-4 py-4">
                  <Minus className="mt-[3px] h-4 w-4 shrink-0 text-slate-600" strokeWidth={1.6} />
                  <span className="text-[0.9375rem] leading-relaxed text-slate-300 text-pretty">{item}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t border-hairline">
        <div className="mx-auto flex max-w-6xl flex-col gap-4 px-5 py-10 sm:flex-row sm:items-center sm:px-8">
          <Wordmark />
          <span className="text-[0.8125rem] text-slate-500 sm:ml-4">Detect. Investigate. Explain. Prevent.</span>
          <div className="flex items-center gap-5 text-[0.8125rem] sm:ml-auto">
            <Link to="/settings" className="text-slate-500 hover:text-slate-100">
              Model accuracy &amp; privacy
            </Link>
            <a
              href="https://github.com/manvithh06/SCAMX"
              target="_blank"
              rel="noreferrer noopener"
              className="text-slate-500 hover:text-slate-100"
            >
              Source
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}

function SectionHeading({ eyebrow, title, body }: { eyebrow: string; title: string; body?: string }) {
  return (
    <div className="max-w-2xl">
      <p className="eyebrow">{eyebrow}</p>
      <h2 className="display mt-4 text-[2.25rem] leading-[1.08] text-balance">{title}</h2>
      {body && <p className="mt-4 text-[0.9375rem] leading-relaxed text-slate-500 text-pretty">{body}</p>}
    </div>
  );
}

/** One evidence line in report style: weight, kind, label. */
function EvidenceLine({ weight, kind, label }: { weight: number; kind: 'observation' | 'inference'; label: string }) {
  return (
    <li className="grid grid-cols-[3.25rem_1fr] items-baseline gap-3 py-2.5">
      <span
        className={cn(
          'font-mono text-xs tabular-nums',
          weight > 0 ? 'text-verdict-dangerous' : weight < 0 ? 'text-verdict-safe' : 'text-slate-500',
        )}
      >
        {weight > 0 ? `+${weight}` : weight}
      </span>
      <span className="text-[0.875rem] leading-snug text-slate-200">
        {label}
        <span className="ml-2 font-mono text-[0.65rem] uppercase tracking-[0.06em] text-slate-500">{kind}</span>
      </span>
    </li>
  );
}

function ReportFrame({ caption, children }: { caption: string; children: React.ReactNode }) {
  return (
    <figure className="animate-fade-up">
      <div className="panel overflow-hidden">{children}</div>
      <figcaption className="mt-3 text-center text-xs text-slate-500">{caption}</figcaption>
    </figure>
  );
}

function SpecimenCard() {
  return (
    <ReportFrame caption="Specimen of the report format, from the fictional demo corpus.">
      <div className="border-b border-hairline px-6 py-4">
        <UntrustedText as="p" mono clamp={1} className="text-slate-500">
          http://sbi-kyc-verify.tk/account/update?id=aa11bb22cc33
        </UntrustedText>
      </div>
      <div className="flex items-end justify-between gap-6 px-6 pt-6">
        <div>
          <VerdictBadge verdict="DANGEROUS" />
          <p className="display mt-3 text-[1.75rem] leading-tight">{VERDICT_META.DANGEROUS.headline}</p>
        </div>
        <div className="text-right">
          <p className="display text-[3.5rem] leading-none tabular-nums text-verdict-dangerous">97</p>
          <p className="mt-1 font-mono text-[0.65rem] uppercase tracking-[0.1em] text-slate-500">risk / 100</p>
        </div>
      </div>
      <ul className="mx-6 mt-5 divide-y divide-hairline border-t border-hairline">
        <EvidenceLine weight={32} kind="observation" label="Hostname borrows the State Bank of India name" />
        <EvidenceLine weight={12} kind="observation" label="Four credential words in the URL" />
        <EvidenceLine weight={7} kind="inference" label="Top-level domain '.tk' is heavily abused" />
        <EvidenceLine weight={0} kind="observation" label="Plain HTTP, noted as context only" />
      </ul>
      <div className="mt-4 border-t border-hairline bg-surface px-6 py-3.5 text-xs leading-relaxed text-slate-500">
        The link was never opened. No WHOIS, DNS or threat-feed lookup was made.
      </div>
    </ReportFrame>
  );
}

function PendingCard() {
  return (
    <div className="panel flex min-h-[22rem] flex-col items-center justify-center gap-3 p-8 text-center">
      <Spinner className="h-5 w-5 text-slate-500" />
      <p className="text-sm text-slate-400">Parsing the address, checking the domain, running the model…</p>
    </div>
  );
}

function ResultCard({ result, onOpen }: { result: ScanDetail; onOpen: () => void }) {
  const meta = VERDICT_META[result.verdict];
  const scored = result.verdict !== 'INSUFFICIENT_EVIDENCE';
  return (
    <ReportFrame caption="A live result from the SCAMX API. The page was never fetched.">
      <div className="border-b border-hairline px-6 py-4">
        <UntrustedText as="p" mono clamp={2} className="text-slate-500">
          {result.input_preview}
        </UntrustedText>
      </div>
      <div className="flex items-end justify-between gap-6 px-6 pt-6">
        <div className="min-w-0">
          <VerdictBadge verdict={result.verdict} />
          <p className="display mt-3 text-[1.75rem] leading-tight">{meta.headline}</p>
        </div>
        <div className="shrink-0 text-right">
          <p className="display text-[3.5rem] leading-none tabular-nums" style={{ color: meta.colour }}>
            {scored ? result.risk_score : '–'}
          </p>
          <p className="mt-1 font-mono text-[0.65rem] uppercase tracking-[0.1em] text-slate-500">
            {scored ? 'risk / 100' : 'not scored'}
          </p>
        </div>
      </div>
      {result.explanation && (
        <p className="px-6 pt-4 text-sm leading-relaxed text-slate-400 text-pretty">{result.explanation.summary}</p>
      )}
      {result.evidence.length > 0 && (
        <ul className="mx-6 mt-5 divide-y divide-hairline border-t border-hairline">
          {result.evidence.slice(0, 4).map((item) => (
            <EvidenceLine
              key={item.code}
              weight={Math.round(item.weight)}
              kind={item.kind === 'inference' ? 'inference' : 'observation'}
              label={item.label}
            />
          ))}
        </ul>
      )}
      <div className="mt-4 flex items-center justify-between gap-3 border-t border-hairline bg-surface px-6 py-3">
        <span className="text-xs text-slate-500">
          {result.evidence.length} signal{result.evidence.length === 1 ? '' : 's'} recorded
        </span>
        <Button size="sm" variant="secondary" onClick={onOpen}>
          Full investigation
          <ArrowRight className="h-3.5 w-3.5" />
        </Button>
      </div>
    </ReportFrame>
  );
}
