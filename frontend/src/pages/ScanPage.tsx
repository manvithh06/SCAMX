/**
 * The universal scanner.
 *
 * The screenshot flow is deliberately two-step: OCR text is shown for review
 * and correction *before* it is treated as the thing being judged. A misread
 * link changes the verdict entirely, so the user confirms what was read rather
 * than receiving a confident answer about text they never saw.
 */
import { AlertTriangle, ImageIcon, Mail, ScanLine, FlaskConical, Check } from 'lucide-react';
import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  FileDrop,
  ModeTabs,
  ScanProgress,
  TextInput,
  UrlInput,
  type ScanMode,
} from '@/components/scan/ScanInputs';
import { EvidenceList } from '@/components/report/EvidenceCard';
import { ThreatVerdict } from '@/components/report/Verdict';
import { ApiErrorNotice } from '@/components/ui/ApiErrorNotice';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  Divider,
  Label,
  Textarea,
  Tooltip,
} from '@/components/ui/Primitives';
import { UntrustedText } from '@/components/ui/UntrustedText';
import { useConfig, useScanMutation, useScreenshotMutation } from '@/hooks/useApi';
import { api } from '@/lib/api';
import type { OcrResult, ScanDetail } from '@/types/api';

/** Labelled demo inputs. Every one is fictional. */
const DEMO_INPUTS: Record<ScanMode, { label: string; value: string } | null> = {
  url: {
    label: 'Lookalike bank URL',
    value: 'http://sbi-kyc-verify.tk/account/update?id=aa11bb22cc33',
  },
  sms: {
    label: 'Bank impersonation SMS',
    value:
      'Dear Customer, your SBI KYC verification is pending. Your account will be BLOCKED today. ' +
      'Update immediately at http://sbi-kyc-verify.tk/update or call 1800 123 4567 to avoid suspension.',
  },
  email: {
    label: 'Phishing email with spoofed sender',
    value: `From: "SBI Alerts <alerts@sbi.co.in>" <noreply@sbi-secure-verify.tk>
Reply-To: recover@mailbox-help.xyz
To: you@example.com
Subject: URGENT: Your account will be blocked today - verify KYC now
Authentication-Results: mx.example.com; spf=fail dkim=none dmarc=fail
Content-Type: text/html

<html><body>
<p>Dear Customer, your KYC verification is pending. Your account will be BLOCKED
today unless you verify immediately.</p>
<p><a href="http://sbi-secure-verify.tk/login">https://onlinesbi.sbi/login</a></p>
</body></html>`,
  },
  screenshot: null,
  website: { label: 'Typosquatted bank domain', value: 'https://hdfcbamk-netbanking.xyz/login' },
};

/** Fictional SMS demos in the other supported languages. */
const LANGUAGE_DEMOS: { label: string; value: string }[] = [
  {
    label: 'हिन्दी',
    value:
      'प्रिय ग्राहक, आपका SBI केवाईसी अपडेट लंबित है। आपका खाता आज ही ब्लॉक हो जाएगा। ' +
      'तुरंत इस लिंक पर क्लिक करें: http://sbi-kyc-verify.tk/update',
  },
  {
    label: 'ಕನ್ನಡ',
    value:
      'ನಾನು ಸಿಬಿಐ ಅಧಿಕಾರಿ. ನಿಮ್ಮ ಹೆಸರಿನ ಪಾರ್ಸೆಲ್‌ನಲ್ಲಿ ಡ್ರಗ್ಸ್ ಸಿಕ್ಕಿದೆ, ನಿಮ್ಮ ವಿರುದ್ಧ ಪ್ರಕರಣ ದಾಖಲಾಗಿದೆ. ' +
      'ಯಾರಿಗೂ ತಿಳಿಸಬೇಡಿ, ಕರೆಯಲ್ಲಿಯೇ ಇರಿ. ಪರಿಶೀಲನೆಗಾಗಿ ₹50,000 ವರ್ಗಾಯಿಸಿ.',
  },
  {
    label: 'Hinglish',
    value:
      'Aapka parcel customs par ruka hai. Redelivery ke liye Rs 25 fees turant pay karein: ' +
      'http://indiapost-redeliver.top/pay',
  },
  {
    label: 'हिन्दी OTP (genuine)',
    value: 'लॉगिन के लिए आपका OTP 483920 है। यह 10 मिनट के लिए मान्य है। OTP किसी के साथ साझा न करें।',
  },
];

export function ScanPage() {
  const [mode, setMode] = useState<ScanMode>('url');
  const { data: config } = useConfig();

  const [urlValue, setUrlValue] = useState('');
  const [textValue, setTextValue] = useState('');
  const [emailValue, setEmailValue] = useState('');
  const [emailFile, setEmailFile] = useState<File | null>(null);
  const [screenshotFile, setScreenshotFile] = useState<File | null>(null);
  const [isDemo, setIsDemo] = useState(false);

  // Screenshot review state.
  const [ocr, setOcr] = useState<OcrResult | null>(null);
  const [reviewText, setReviewText] = useState('');
  const [nextStep, setNextStep] = useState<string | null>(null);

  const [result, setResult] = useState<ScanDetail | null>(null);

  const maxText = config?.limits.max_text_length ?? 20_000;
  const maxUpload = config?.limits.max_upload_bytes ?? 5 * 1024 * 1024;

  const urlScan = useScanMutation((value: string) => api.scanUrl(value, isDemo));
  const websiteScan = useScanMutation((value: string) => api.scanWebsite(value, isDemo));
  const smsScan = useScanMutation((value: string) => api.scanSms(value, isDemo));
  const emailScan = useScanMutation((value: string) => api.scanEmail(value, isDemo));
  const emailFileScan = useScanMutation((file: File) => api.scanEmailFile(file, isDemo));
  const screenshotScan = useScreenshotMutation();

  const active = [urlScan, websiteScan, smsScan, emailScan, emailFileScan].find((m) => m.isPending);
  const loading = Boolean(active) || screenshotScan.isPending;
  const error =
    urlScan.error ??
    websiteScan.error ??
    smsScan.error ??
    emailScan.error ??
    emailFileScan.error ??
    screenshotScan.error ??
    null;

  const reset = () => {
    setResult(null);
    setOcr(null);
    setNextStep(null);
    urlScan.reset();
    websiteScan.reset();
    smsScan.reset();
    emailScan.reset();
    emailFileScan.reset();
    screenshotScan.reset();
  };

  const changeMode = (next: ScanMode) => {
    setMode(next);
    reset();
  };

  const loadDemo = () => {
    const demo = DEMO_INPUTS[mode];
    if (!demo) return;
    reset();
    setIsDemo(true);
    if (mode === 'url' || mode === 'website') setUrlValue(demo.value);
    else if (mode === 'sms') setTextValue(demo.value);
    else if (mode === 'email') {
      setEmailValue(demo.value);
      setEmailFile(null);
    }
  };

  const runUrl = () => {
    reset();
    const mutation = mode === 'website' ? websiteScan : urlScan;
    mutation.mutate(urlValue.trim(), { onSuccess: setResult });
  };

  const runSms = () => {
    reset();
    smsScan.mutate(textValue.trim(), { onSuccess: setResult });
  };

  const runEmail = () => {
    reset();
    if (emailFile) emailFileScan.mutate(emailFile, { onSuccess: setResult });
    else emailScan.mutate(emailValue, { onSuccess: setResult });
  };

  const runScreenshot = (confirmedText?: string) => {
    if (!screenshotFile) return;
    setResult(null);
    screenshotScan.mutate(
      { file: screenshotFile, confirmedText, isDemo },
      {
        onSuccess: (response) => {
          setOcr(response.ocr);
          setNextStep(response.next_step);
          setResult(response.scan);
          if (response.ocr.text && !confirmedText) setReviewText(response.ocr.text);
        },
      },
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 className="display text-[2rem] leading-tight">Universal scanner</h2>
          <p className="mt-2 max-w-2xl text-[0.9375rem] leading-relaxed text-slate-500 text-pretty">
            Check a link, message, email or screenshot. Every verdict comes with the evidence behind
            it, and nothing you submit is sent to a third party.
          </p>
        </div>
        <div className="flex flex-wrap items-center justify-end gap-2">
          {mode === 'sms' &&
            LANGUAGE_DEMOS.map((demo) => (
              <Button
                key={demo.label}
                variant="ghost"
                size="sm"
                disabled={loading}
                onClick={() => {
                  reset();
                  setIsDemo(true);
                  setTextValue(demo.value);
                }}
                className="border border-hairline"
              >
                {demo.label}
              </Button>
            ))}
          {DEMO_INPUTS[mode] && (
            <Button variant="secondary" size="sm" onClick={loadDemo} disabled={loading}>
              <FlaskConical className="h-3.5 w-3.5" strokeWidth={1.6} />
              Load demo: {DEMO_INPUTS[mode]?.label}
            </Button>
          )}
        </div>
      </div>

      <ModeTabs mode={mode} onChange={changeMode} disabled={loading} />

      <Card>
        {isDemo && (
          <div className="mb-4 flex items-start gap-2.5 rounded-lg border border-brand-500/25 bg-brand-500/[0.035] p-3">
            <Badge tone="brand">Demo data</Badge>
            <p className="text-2xs leading-relaxed text-slate-400">
              This input is fictional sample data, included to demonstrate detection. It is marked as
              demo in the database and excluded from dashboard totals.{' '}
              <button onClick={() => setIsDemo(false)} className="text-brand-300 underline">
                Treat as a real scan instead
              </button>
            </p>
          </div>
        )}

        {(mode === 'url' || mode === 'website') && (
          <UrlInput
            mode={mode}
            value={urlValue}
            onChange={setUrlValue}
            onSubmit={runUrl}
            loading={loading}
          />
        )}

        {mode === 'sms' && (
          <TextInput
            label="Message text"
            value={textValue}
            onChange={setTextValue}
            onSubmit={runSms}
            loading={loading}
            maxLength={maxText}
            placeholder="Paste the full SMS or chat message, including any links..."
            help={
              <>
                Paste the message exactly as received. Links inside it are analysed with the same
                checks the URL scanner uses.
              </>
            }
          />
        )}

        {mode === 'email' && (
          <div className="space-y-5">
            <TextInput
              label="Email content"
              value={emailValue}
              onChange={(value) => {
                setEmailValue(value);
                if (value) setEmailFile(null);
              }}
              onSubmit={runEmail}
              loading={loading}
              maxLength={maxText * 10}
              placeholder={
                'Paste the email here. Including the full source (with From, Reply-To and\n' +
                'Authentication-Results headers) also enables sender-authenticity checks.'
              }
              help={
                <>
                  A body-only paste still gets full text and link analysis. Full headers additionally
                  reveal sender spoofing and SPF/DKIM/DMARC results.
                </>
              }
            />
            <div className="flex items-center gap-3">
              <Divider className="flex-1" />
              <span className="text-2xs uppercase tracking-wider text-slate-600">or upload</span>
              <Divider className="flex-1" />
            </div>
            <FileDrop
              file={emailFile}
              onFile={(file) => {
                setEmailFile(file);
                if (file) setEmailValue('');
              }}
              accept=".eml,message/rfc822,text/plain"
              maxBytes={maxUpload}
              label="Email file"
              hint="A .eml file exported from your mail client. Attachments are never opened - only their names and declared types are reported."
              icon={<Mail className="h-4 w-4" />}
            />
            {emailFile && (
              <Button onClick={runEmail} loading={loading} className="w-full sm:w-auto">
                Scan uploaded email
              </Button>
            )}
          </div>
        )}

        {mode === 'screenshot' && (
          <div className="space-y-5">
            {config && !config.ocr_available && (
              <div className="flex items-start gap-2.5 rounded-lg border border-verdict-suspicious/25 bg-verdict-suspicious/5 p-3">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-verdict-suspicious" />
                <div>
                  <p className="text-xs font-medium text-slate-200">
                    Text extraction is unavailable on this server
                  </p>
                  <p className="mt-1 text-2xs leading-relaxed text-slate-400">
                    {config.ocr_unavailable_reason ??
                      'OCR is not configured here.'}{' '}
                    You can still paste the message text into the SMS scanner.
                  </p>
                </div>
              </div>
            )}
            <FileDrop
              file={screenshotFile}
              onFile={(file) => {
                setScreenshotFile(file);
                reset();
              }}
              accept="image/png,image/jpeg,image/webp"
              maxBytes={maxUpload}
              label="Screenshot"
              hint="PNG, JPEG or WebP. The image is processed in memory and is not stored."
              icon={<ImageIcon className="h-4 w-4" />}
            />
            {screenshotFile && !ocr && (
              <Button onClick={() => runScreenshot()} loading={loading} className="w-full sm:w-auto">
                <ScanLine className="h-4 w-4" />
                Extract text and scan
              </Button>
            )}
          </div>
        )}

        <ScanProgress mode={mode} active={loading} />

        {error && (
          <div className="mt-4">
            <ApiErrorNotice error={error} />
          </div>
        )}
      </Card>

      {/* OCR review: the user confirms what was read before trusting the verdict. */}
      {ocr && (
        <OcrReview
          ocr={ocr}
          text={reviewText}
          onTextChange={setReviewText}
          onReanalyse={() => runScreenshot(reviewText)}
          loading={loading}
          nextStep={nextStep}
          hasResult={Boolean(result)}
        />
      )}

      {result && <ScanResult scan={result} />}
    </div>
  );
}

function OcrReview({
  ocr,
  text,
  onTextChange,
  onReanalyse,
  loading,
  nextStep,
  hasResult,
}: {
  ocr: OcrResult;
  text: string;
  onTextChange: (value: string) => void;
  onReanalyse: () => void;
  loading: boolean;
  nextStep: string | null;
  hasResult: boolean;
}) {
  const lowConfidence = ocr.mean_confidence !== null && ocr.mean_confidence < 60;

  return (
    <Card>
      <CardHeader
        icon={<ScanLine className="h-4 w-4" />}
        title="Extracted text - review before relying on the result"
        description="OCR can misread characters, and a misread link changes the analysis completely. Correct anything wrong and re-analyse."
        action={
          ocr.mean_confidence !== null ? (
            <Tooltip label="Average per-word recognition confidence reported by the OCR engine. This is not a scam score.">
              <Badge tone={lowConfidence ? 'suspicious' : 'neutral'}>
                {ocr.mean_confidence.toFixed(0)}% confidence
              </Badge>
            </Tooltip>
          ) : undefined
        }
      />

      <div className="mb-3 flex flex-wrap gap-x-5 gap-y-1 text-2xs text-slate-500">
        {ocr.image_format && (
          <span>
            {ocr.image_format} {ocr.width}&times;{ocr.height}
          </span>
        )}
        <span>{ocr.word_count} words read</span>
        {ocr.languages && ocr.languages.length > 0 && (
          <span>
            Read as{' '}
            {ocr.languages
              .map((code) => ({ eng: 'English', hin: 'Hindi', kan: 'Kannada' })[code] ?? code)
              .join(' + ')}
          </span>
        )}
        <span className="text-brand-400">Image not stored</span>
      </div>

      {ocr.notes.map((note) => (
        <p key={note} className="mb-2 text-2xs leading-relaxed text-slate-400">
          {note}
        </p>
      ))}

      <Label htmlFor="ocr-text">Text read from the image (editable)</Label>
      <Textarea
        id="ocr-text"
        value={text}
        onChange={(event) => onTextChange(event.target.value)}
        rows={6}
        spellCheck={false}
      />

      <div className="mt-3 flex flex-wrap items-center gap-3">
        <Button variant="secondary" size="sm" onClick={onReanalyse} loading={loading} disabled={!text.trim()}>
          <Check className="h-3.5 w-3.5" />
          Confirm text and re-analyse
        </Button>
        {hasResult && (
          <p className="text-2xs text-slate-500">
            The result below is based on the text shown here.
          </p>
        )}
      </div>

      {nextStep && <p className="mt-3 text-2xs leading-relaxed text-slate-400">{nextStep}</p>}
    </Card>
  );
}

function ScanResult({ scan }: { scan: ScanDetail }) {
  const navigate = useNavigate();

  return (
    <div className="animate-fade-up space-y-5">
      <ThreatVerdict
        verdict={scan.verdict}
        score={scan.risk_score}
        modelConfidence={scan.model_confidence}
        modelName={scan.model_name}
        heuristicOnly={scan.heuristic_only}
        category={scan.explanation?.possible_scam_category ?? null}
        engineVersion={scan.engine_version}
        durationMs={scan.duration_ms}
        isDemo={scan.is_demo}
      />

      {scan.explanation && (
        <Card>
          <CardHeader
            title="What SCAMX found"
            description={`Explanation generated by: ${scan.explanation.generated_by}`}
          />
          <p className="text-sm leading-relaxed text-slate-200 text-pretty">
            {scan.explanation.summary}
          </p>

          {scan.explanation.recommended_actions.length > 0 && (
            <div className="mt-5">
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                What to do
              </h4>
              <ul className="space-y-1.5">
                {scan.explanation.recommended_actions.map((action) => (
                  <li key={action} className="flex gap-2.5 text-xs leading-relaxed text-slate-300">
                    <span aria-hidden="true" className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-brand-400" />
                    {action}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {scan.explanation.uncertainty.length > 0 && (
            <div className="mt-5 rounded-lg border border-hairline bg-canvas/50 p-4">
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                What this check cannot tell you
              </h4>
              <ul className="space-y-1.5">
                {scan.explanation.uncertainty.map((item) => (
                  <li key={item} className="text-2xs leading-relaxed text-slate-400">
                    {item}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Card>
      )}

      <Card>
        <CardHeader
          title="Evidence"
          description="Every signal that contributed, with its source and signed weight."
          action={
            <Button size="sm" variant="secondary" onClick={() => navigate(`/investigations/${scan.id}`)}>
              Full investigation
            </Button>
          }
        />
        <EvidenceList evidence={scan.evidence} />
      </Card>

      {scan.indicators.length > 0 && (
        <Card>
          <CardHeader
            title="Extracted indicators"
            description="These are now nodes in the intelligence graph, linked to this scan by how each was found."
          />
          <ul className="flex flex-wrap gap-2">
            {scan.indicators.map((indicator) => (
              <li key={indicator.id}>
                <Tooltip label={indicator.evidence_note ?? indicator.relationship_type}>
                  <span className="inline-flex items-center gap-2 rounded-lg border border-hairline bg-surface px-2.5 py-1.5">
                    <span className="text-2xs uppercase tracking-wider text-slate-500">
                      {indicator.kind.replace(/_/g, ' ')}
                    </span>
                    <UntrustedText mono className="max-w-[18rem] truncate text-slate-200">
                      {indicator.display_value ?? indicator.value}
                    </UntrustedText>
                    {indicator.occurrence_count > 1 && (
                      <span className="rounded bg-white/5 px-1 font-mono text-2xs text-slate-400">
                        &times;{indicator.occurrence_count}
                      </span>
                    )}
                  </span>
                </Tooltip>
              </li>
            ))}
          </ul>
          <p className="mt-4 text-2xs text-slate-500">
            <Link to="/intelligence" className="text-brand-300 hover:text-brand-200">
              View these in the intelligence graph
            </Link>
          </p>
        </Card>
      )}
    </div>
  );
}
