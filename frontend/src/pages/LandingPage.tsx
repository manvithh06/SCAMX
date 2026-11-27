/**
 * Landing page.
 *
 * The hero CTA is a working scanner, not a screenshot: a visitor can paste a
 * link and get a real verdict before reading anything else. Claims on this page
 * are limited to what the product does - there are no invented user counts, no
 * "threats blocked" ticker, and no accuracy figure that isn't on the Settings
 * page with its measurement method attached.
 */
import {
  ArrowRight,
  Brain,
  Eye,
  FileSearch,
  Github,
  Globe,
  Lock,
  Network,
  ScanLine,
  Shield,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { VerdictBadge } from '@/components/report/Verdict';
import { ApiErrorNotice } from '@/components/ui/ApiErrorNotice';
import { Badge, Button, Input, Spinner } from '@/components/ui/Primitives';
import { UntrustedText } from '@/components/ui/UntrustedText';
import { useScanMutation } from '@/hooks/useApi';
import { api } from '@/lib/api';
import type { ScanDetail } from '@/types/api';

const FEATURES = [
  {
    icon: Eye,
    title: 'Evidence, not a score',
    body: 'Every verdict itemises the signals behind it, each labelled as an observed fact or an inference, with the weight it contributed. You can check the working.',
  },
  {
    icon: Brain,
    title: 'Models that cannot overrule evidence',
    body: 'A classifier contributes at most 40 points against a 60-point danger threshold, so no model can escalate a verdict without independent corroboration.',
  },
  {
    icon: Lock,
    title: 'Passive by default',
    body: 'A submitted link is never opened. Findings describe the address and its domain, never the contents of a page SCAMX did not load.',
  },
  {
    icon: Network,
    title: 'Relationships you can audit',
    body: 'Indicators link into a graph where every edge states why it exists. Shared templates are recorded as shared templates, never as shared ownership.',
  },
  {
    icon: Globe,
    title: 'Built for Indian scam patterns',
    body: 'UPI collect fraud, KYC impersonation, digital arrest, courier fees, electricity disconnection and more, as first-class categories.',
  },
  {
    icon: FileSearch,
    title: 'Honest about what it misses',
    body: 'Measured accuracy, false-positive rates and known blind spots are published in the app, measured on held-out data rather than asserted.',
  },
];

export function LandingPage() {
  const [url, setUrl] = useState('');
  const [result, setResult] = useState<ScanDetail | null>(null);
  const navigate = useNavigate();
  const scan = useScanMutation((value: string) => api.scanUrl(value));

  const run = () => {
    if (!url.trim()) return;
    setResult(null);
    scan.mutate(url.trim(), { onSuccess: setResult });
  };

  return (
    <div className="min-h-screen bg-canvas">
      {/* Header */}
      <header className="sticky top-0 z-20 border-b border-hairline bg-canvas/85 backdrop-blur-md">
        <div className="mx-auto flex h-14 max-w-6xl items-center gap-3 px-4 sm:px-6">
          <Link to="/" className="flex items-center gap-2.5">
            <Shield className="h-5 w-5 text-brand-400" strokeWidth={2} />
            <span className="font-semibold tracking-tight text-white">SCAMX</span>
          </Link>
          <nav className="ml-auto flex items-center gap-1">
            <a
              href="https://github.com/manvithh06/SCAMX"
              target="_blank"
              rel="noreferrer noopener"
              className="rounded-lg p-2 text-slate-400 transition-colors hover:bg-white/5 hover:text-white"
              aria-label="Source on GitHub"
            >
              <Github className="h-4 w-4" />
            </a>
            <Link to="/dashboard">
              <Button size="sm" variant="secondary">
                Open app
              </Button>
            </Link>
          </nav>
        </div>
      </header>

      {/* Hero */}
      <section className="relative overflow-hidden">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 bg-grid-faint bg-grid-faint"
        />
        <div aria-hidden="true" className="pointer-events-none absolute inset-0 bg-brand-sheen" />

        <div className="relative mx-auto max-w-6xl px-4 pb-16 pt-16 sm:px-6 sm:pt-24">
          <div className="mx-auto max-w-3xl text-center">
            <Badge tone="brand" className="mx-auto">
              <Sparkles className="h-3 w-3" />
              Detect &middot; Investigate &middot; Explain &middot; Prevent
            </Badge>

            <h1 className="mt-6 text-4xl font-semibold tracking-tight text-white text-balance sm:text-6xl">
              Know what a link is{' '}
              <span className="bg-gradient-to-r from-brand-300 to-brand-500 bg-clip-text text-transparent">
                before you click it
              </span>
            </h1>

            <p className="mx-auto mt-5 max-w-2xl text-base leading-relaxed text-slate-400 text-pretty sm:text-lg">
              SCAMX analyses phishing links, scam SMS, suspicious emails and screenshots, then shows
              you the evidence behind every verdict. It never opens the link, and it tells you what
              it could not determine.
            </p>

            {/* Working scanner, not a mockup. */}
            <form
              onSubmit={(event) => {
                event.preventDefault();
                run();
              }}
              className="mx-auto mt-8 max-w-xl"
            >
              <div className="flex flex-col gap-2 sm:flex-row">
                <Input
                  value={url}
                  onChange={(event) => setUrl(event.target.value)}
                  placeholder="Paste a suspicious link..."
                  aria-label="URL to scan"
                  autoComplete="off"
                  spellCheck={false}
                  inputMode="url"
                  className="h-12 font-mono text-sm"
                />
                <Button
                  type="submit"
                  size="lg"
                  loading={scan.isPending}
                  disabled={!url.trim()}
                  className="sm:w-36"
                >
                  {scan.isPending ? 'Scanning' : 'Scan it'}
                  {!scan.isPending && <ArrowRight className="h-4 w-4" />}
                </Button>
              </div>
              <p className="mt-2.5 text-2xs text-slate-500">
                A real scan against the live API. The page is never fetched.
              </p>
            </form>

            {scan.isError && (
              <div className="mx-auto mt-5 max-w-xl text-left">
                <ApiErrorNotice error={scan.error} />
              </div>
            )}

            {scan.isPending && (
              <div className="mx-auto mt-5 flex max-w-xl items-center justify-center gap-2 text-xs text-slate-400">
                <Spinner className="h-3.5 w-3.5 text-brand-400" />
                Parsing URL, analysing domain, running model...
              </div>
            )}

            {result && (
              <div className="mx-auto mt-6 max-w-xl animate-fade-up rounded-xl border border-hairline bg-surface p-5 text-left">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <VerdictBadge verdict={result.verdict} />
                  <span className="font-mono text-xs tabular-nums text-slate-400">
                    {result.verdict === 'INSUFFICIENT_EVIDENCE'
                      ? 'not scored'
                      : `risk ${result.risk_score}/100`}
                  </span>
                </div>

                <UntrustedText as="p" mono clamp={2} className="mt-3 text-slate-400">
                  {result.input_preview}
                </UntrustedText>

                {result.explanation && (
                  <p className="mt-3 text-sm leading-relaxed text-slate-200 text-pretty">
                    {result.explanation.summary}
                  </p>
                )}

                {result.evidence.length > 0 && (
                  <ul className="mt-4 space-y-1.5">
                    {result.evidence.slice(0, 3).map((item) => (
                      <li key={item.code} className="flex items-start gap-2 text-xs text-slate-300">
                        <span
                          aria-hidden="true"
                          className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-brand-400"
                        />
                        {item.label}
                      </li>
                    ))}
                  </ul>
                )}

                <Button
                  size="sm"
                  variant="secondary"
                  className="mt-4"
                  onClick={() => navigate(`/investigations/${result.id}`)}
                >
                  Full investigation
                  <ArrowRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            )}

            <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
              <Link to="/scan">
                <Button variant="secondary">
                  <ScanLine className="h-4 w-4" />
                  Scan an SMS, email or screenshot
                </Button>
              </Link>
              <Link to="/learn">
                <Button variant="ghost">How these scams work</Button>
              </Link>
            </div>
          </div>
        </div>
      </section>

      {/* Features */}
      <section className="border-t border-hairline">
        <div className="mx-auto max-w-6xl px-4 py-16 sm:px-6">
          <div className="max-w-2xl">
            <h2 className="text-2xl font-semibold tracking-tight text-white text-balance sm:text-3xl">
              A detector you can argue with
            </h2>
            <p className="mt-3 text-sm leading-relaxed text-slate-400 text-pretty">
              Most scam checkers return a number and no reasoning. SCAMX is built so that a
              sceptical user can see exactly which signals fired, how much each one counted, and
              what the tool could not determine.
            </p>
          </div>

          <div className="mt-10 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
            {FEATURES.map((feature) => (
              <div key={feature.title} className="panel-flat p-5">
                <div className="grid h-9 w-9 place-items-center rounded-lg border border-brand-500/25 bg-brand-500/10 text-brand-300">
                  <feature.icon className="h-4 w-4" strokeWidth={1.8} />
                </div>
                <h3 className="mt-3.5 text-sm font-semibold text-white">{feature.title}</h3>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-400 text-pretty">
                  {feature.body}
                </p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* What it does not do - the honesty section */}
      <section className="border-t border-hairline bg-surface/40">
        <div className="mx-auto max-w-6xl px-4 py-16 sm:px-6">
          <div className="grid gap-10 lg:grid-cols-2">
            <div>
              <h2 className="text-2xl font-semibold tracking-tight text-white text-balance">
                What SCAMX deliberately does not do
              </h2>
              <p className="mt-3 text-sm leading-relaxed text-slate-400 text-pretty">
                A security tool that overstates its reach is worse than no tool, because people act
                on the reassurance. These are the limits, stated up front rather than buried.
              </p>
            </div>

            <ul className="space-y-4">
              {[
                'It does not open or fetch submitted links, so it cannot tell you what a page contains.',
                'It performs no WHOIS, DNS, certificate or threat-feed lookup, so it never claims a domain is newly registered or blocklisted.',
                'It does not treat HTTPS as a safety signal, because certificates are free and most phishing sites have one.',
                'It does not detect every scam. Measured recall and false-positive rates are published in the app.',
                'It does not let unverified community reports change a verdict.',
                'It does not send your messages anywhere unless you explicitly configure an external LLM provider.',
              ].map((item) => (
                <li key={item} className="flex gap-3">
                  <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-brand-400" strokeWidth={1.8} />
                  <span className="text-sm leading-relaxed text-slate-300 text-pretty">{item}</span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t border-hairline">
        <div className="mx-auto flex max-w-6xl flex-col gap-4 px-4 py-8 sm:flex-row sm:items-center sm:px-6">
          <div className="flex items-center gap-2.5">
            <Shield className="h-4 w-4 text-brand-400" />
            <span className="text-sm text-slate-400">
              SCAMX &mdash; fraud intelligence you can audit
            </span>
          </div>
          <div className="flex items-center gap-4 sm:ml-auto">
            <Link to="/settings" className="text-xs text-slate-500 hover:text-slate-300">
              Model accuracy &amp; privacy
            </Link>
            <a
              href="https://github.com/manvithh06/SCAMX"
              target="_blank"
              rel="noreferrer noopener"
              className="text-xs text-slate-500 hover:text-slate-300"
            >
              Source
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
