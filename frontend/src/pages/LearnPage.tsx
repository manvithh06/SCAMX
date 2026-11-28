/**
 * Educational scam simulator.
 *
 * Hard constraints, enforced by the content itself:
 *
 *  - Every scenario is explicitly labelled illustrative. Nothing here describes
 *    a confirmed event, a real victim, or a real campaign.
 *  - All domains are RFC 2606 reserved (`example.com` and friends), so no step
 *    can point a learner at live infrastructure.
 *  - It teaches recognition and prevention. There are no operational attack
 *    instructions, no credential-collection mechanics, and no phishing kit.
 */
import {
  AlertTriangle,
  ArrowRight,
  BookOpen,
  CheckCircle2,
  ChevronLeft,
  CircleDot,
  Eye,
  Flag,
  Hand,
  MessageSquareWarning,
  MousePointerClick,
  RotateCcw,
  ShieldCheck,
  Siren,
  TrendingDown,
} from 'lucide-react';
import { useState } from 'react';
import { Badge, Button, Card, CardHeader, Divider } from '@/components/ui/Primitives';
import { useConfig } from '@/hooks/useApi';
import { cn } from '@/lib/utils';

interface SimulationStep {
  stage: string;
  icon: typeof Eye;
  title: string;
  body: string;
  /** What the attacker is counting on psychologically. */
  lever?: string;
  /** How to stop it at this step. */
  defence: string;
}

interface Scenario {
  code: string;
  label: string;
  summary: string;
  prevalence: string;
  steps: SimulationStep[];
}

/** All domains below are RFC 2606 reserved and cannot resolve to a real site. */
const SCENARIOS: Scenario[] = [
  {
    code: 'kyc_impersonation',
    label: 'KYC update impersonation',
    summary:
      'A forged bank notice claiming your KYC has expired, used to drive you onto a fake sign-in page.',
    prevalence: 'One of the most reported SMS fraud patterns in India.',
    steps: [
      {
        stage: 'The lure',
        icon: MessageSquareWarning,
        title: 'An SMS that looks like your bank',
        body:
          'You receive: "Dear Customer, your KYC verification is pending. Your account will be ' +
          'BLOCKED today. Update at http://bank-kyc.example.com". The sender ID is a jumble of ' +
          'letters, which is normal for bulk SMS and therefore not suspicious to most readers.',
        lever:
          'It arrives unprompted and names a real obligation. KYC updates are a genuine thing banks ask for, so the premise is plausible.',
        defence:
          'Banks do not collect KYC documents through an SMS link. Treat any link in an unexpected bank message as untrusted, however plausible the wording.',
      },
      {
        stage: 'The pressure',
        icon: Siren,
        title: 'A deadline measured in hours',
        body:
          '"BLOCKED today" gives you no time to think. Fear of losing access to your own money ' +
          'is the single most reliable lever in financial fraud, and the capitals are there to ' +
          'raise your pulse before you read carefully.',
        lever:
          'Urgency suppresses verification. Someone who would spot the fake domain in a calm moment does not look at it when they believe their salary account is about to freeze.',
        defence:
          'Treat urgency itself as the warning sign. A real bank problem will still be there in ten minutes, which is long enough to open the official app instead.',
      },
      {
        stage: 'The destination',
        icon: MousePointerClick,
        title: 'A page that is not your bank',
        body:
          'The link goes to bank-kyc.example.com. The brand name appears in the URL, but the ' +
          'registrable domain - the part that identifies the owner - is example.com, not the ' +
          "bank's. On a phone, the address bar truncates and the real domain scrolls out of view.",
        lever:
          'People read URLs left to right and stop at the first familiar word. Attackers exploit that by putting the brand on the left and their own domain on the right.',
        defence:
          'Read a URL from the right. Find the last two labels before the first single slash - that is who owns it. Everything to the left is theirs to choose.',
      },
      {
        stage: 'The ask',
        icon: Hand,
        title: 'Credentials, then the one-time code',
        body:
          'The page asks for your customer ID and password, then for the OTP that your real bank ' +
          'has just sent because the attacker is simultaneously logging in as you. Handing over ' +
          'the OTP is what completes the takeover.',
        lever:
          'By this point you have invested effort and believe you are solving a problem. The OTP feels like the last step of a process you started.',
        defence:
          'An OTP authorises a transaction. If you did not start one, there is nothing legitimate for a code to authorise. No one at any real institution ever needs it.',
      },
      {
        stage: 'The harm',
        icon: TrendingDown,
        title: 'What actually goes wrong',
        body:
          'Funds are moved out, often in several small transfers that stay under alerting ' +
          'thresholds. The same credentials are then tried on other services, since passwords ' +
          'are widely reused. Recovery depends on how fast the bank is told.',
        defence:
          'If you have already entered details: change that password now, tell your bank through its official number, and report it. Speed materially changes the outcome.',
      },
      {
        stage: 'Prevention',
        icon: ShieldCheck,
        title: 'The habit that defeats this entirely',
        body:
          'Never act on a link in an unexpected message. Open the official app, or type the ' +
          'address you already know. This single habit defeats the whole class of attack, because ' +
          'it removes the attacker-controlled step the scam depends on.',
        defence:
          'In India, report fraud at cybercrime.gov.in or call 1930. Reporting quickly is what makes a freeze-and-recover possible.',
      },
    ],
  },
  {
    code: 'upi_collect_fraud',
    label: 'UPI collect-request fraud',
    summary:
      'An inverted payment request: you are told to approve a "collect" to receive money, which actually sends it.',
    prevalence: 'Extremely common in marketplace and refund scams.',
    steps: [
      {
        stage: 'The lure',
        icon: MessageSquareWarning,
        title: 'A refund or a buyer who overpays',
        body:
          'You are selling something, or awaiting a refund. The other party says the money is ' +
          '"on its way" and that you need to accept a request to receive it.',
        lever:
          'You are expecting money. The frame is already set before the attacker says anything.',
        defence:
          'Receiving money in UPI is passive. It simply arrives. There is nothing to accept and nothing to approve.',
      },
      {
        stage: 'The inversion',
        icon: AlertTriangle,
        title: 'A collect request dressed up as an incoming payment',
        body:
          'A UPI "collect request" asks you to PAY. The attacker sends one and tells you to ' +
          'approve it to receive your money. The app screen does say you are paying, but the ' +
          "conversation has already told you what you're about to see.",
        lever:
          'Expectation overrides reading. Having been told it is an incoming payment, people approve the screen without parsing it.',
        defence:
          'Read the app screen, not the chat. If it says you are paying, you are paying - regardless of what you were told to expect.',
      },
      {
        stage: 'The tell',
        icon: Hand,
        title: 'Your PIN is requested',
        body:
          'The final screen asks for your UPI PIN. This is the clearest signal in the entire ' +
          'interaction: a PIN authorises money leaving your account, and nothing else.',
        lever:
          'The PIN is framed as "verification" - a word that sounds procedural rather than financial.',
        defence:
          'Entering your UPI PIN always means money is going out. If you believe you are receiving, stop immediately - the belief is wrong.',
      },
      {
        stage: 'The harm',
        icon: TrendingDown,
        title: 'An authorised transfer',
        body:
          'Because you approved it with your own PIN, the transfer is technically authorised. ' +
          'That makes reversal considerably harder than with an unauthorised transaction.',
        defence:
          'Report it to your bank and on the UPI app immediately, and file at cybercrime.gov.in. Early reporting is the main lever on recovery.',
      },
      {
        stage: 'Prevention',
        icon: ShieldCheck,
        title: 'One rule covers every case',
        body:
          'Money coming in never needs your PIN, never needs approval, and never needs a QR scan. ' +
          'Anyone telling you otherwise is taking money, not sending it.',
        defence:
          'If someone insists you must approve something to be paid, end the conversation. There is no legitimate version of that request.',
      },
    ],
  },
  {
    code: 'digital_arrest',
    label: 'Digital arrest impersonation',
    summary:
      'Callers posing as police or customs claim a case in your name and keep you on video call while you transfer money.',
    prevalence: 'A high-loss pattern; individual losses are often very large.',
    steps: [
      {
        stage: 'The lure',
        icon: MessageSquareWarning,
        title: 'A parcel in your name',
        body:
          'A caller says a courier parcel addressed to you was intercepted containing contraband, ' +
          'and that a case has been opened. They may reference a real-sounding agency and a ' +
          'case number.',
        lever:
          'Accusation triggers a need to clear your name. The instinct is to cooperate, not to verify.',
        defence:
          'No agency opens a criminal matter by cold-calling you. A real case arrives in writing, through a process you can independently confirm.',
      },
      {
        stage: 'The escalation',
        icon: Siren,
        title: 'Transferred to a fake officer on video',
        body:
          'You are moved to a video call with someone in uniform, in a room staged to look ' +
          'official. You are told to stay on the call and not to contact anyone - described as ' +
          '"digital arrest", a concept that does not exist in law.',
        lever:
          'Isolation. As long as you cannot ask a family member or your bank, the story holds. Every scam of this type depends on keeping you alone.',
        defence:
          'Being told not to tell anyone is itself conclusive. No legitimate process has ever required secrecy from the person it concerns.',
      },
      {
        stage: 'The demand',
        icon: Hand,
        title: 'A "verification" transfer',
        body:
          'You are asked to move funds to an account for "verification", with a promise of ' +
          'immediate return once cleared. The amount escalates as long as you comply.',
        lever:
          'Sunk cost plus authority. Having cooperated this far, stopping feels like admitting guilt.',
        defence:
          'No investigation ever asks you to transfer money to prove innocence. The request alone identifies the call as fraud.',
      },
      {
        stage: 'The harm',
        icon: TrendingDown,
        title: 'Large, fast, and hard to reverse',
        body:
          'Losses in this pattern are often life savings, because the pressure runs for hours and ' +
          'the amounts escalate. Victims are frequently older and alone at the time.',
        defence:
          'Hang up and call someone you trust. Then report at cybercrime.gov.in or 1930. Hanging up costs nothing even if you are unsure.',
      },
      {
        stage: 'Prevention',
        icon: ShieldCheck,
        title: 'Hang up, then verify',
        body:
          'End the call. Find the agency’s number yourself and ask. An impersonator cannot ' +
          'survive you making one outbound call, which is exactly why they work so hard to stop you.',
        defence:
          'Tell the older people in your family about this specific pattern. Prior awareness is the most effective defence that exists against it.',
      },
    ],
  },
];

const SAFETY_RULES = [
  {
    icon: Eye,
    title: 'Read URLs from the right',
    body: 'The owner is the last two labels before the first single slash. Everything to the left of that is chosen by whoever owns the domain.',
  },
  {
    icon: Hand,
    title: 'An OTP authorises, it never verifies',
    body: 'A one-time code approves a specific action. If you did not start one, no legitimate party has anything for your code to approve.',
  },
  {
    icon: Siren,
    title: 'Urgency is the signal',
    body: 'Deadlines in hours exist to stop you checking. Real problems survive a ten-minute pause while you open the official app.',
  },
  {
    icon: AlertTriangle,
    title: 'Secrecy means fraud',
    body: 'Any instruction not to tell your family, your bank or the police is conclusive. No legitimate process requires it.',
  },
  {
    icon: CircleDot,
    title: 'Incoming money is passive',
    body: 'Receiving a payment needs no approval, no PIN and no QR scan. Being asked for any of them means money is leaving.',
  },
  {
    icon: Flag,
    title: 'Report fast - it changes the outcome',
    body: 'In India: cybercrime.gov.in or 1930. Reporting within hours is what makes a freeze and partial recovery possible.',
  },
];

export function LearnPage() {
  const [scenarioIndex, setScenarioIndex] = useState(0);
  const [stepIndex, setStepIndex] = useState(0);
  const { data: config } = useConfig();

  const scenario = SCENARIOS[scenarioIndex];
  if (!scenario) return null;
  const step = scenario.steps[stepIndex];
  const isLast = stepIndex === scenario.steps.length - 1;

  const pick = (index: number) => {
    setScenarioIndex(index);
    setStepIndex(0);
  };

  const categoryInfo = config?.scam_categories.find((c) => c.code === scenario.code);

  return (
    <div className="space-y-5">
      <div className="rounded-xl border border-brand-500/25 bg-brand-500/[0.07] p-4">
        <div className="flex items-start gap-3">
          <BookOpen className="mt-0.5 h-4 w-4 shrink-0 text-brand-400" />
          <div>
            <h2 className="text-sm font-semibold text-white">
              Scam simulator &mdash; illustrative walkthroughs
            </h2>
            <p className="mt-1 text-xs leading-relaxed text-slate-300 text-pretty">
              These are teaching scenarios built from publicly documented scam patterns. They are
              not records of any real event, and they involve no real victim, organisation or
              campaign. Every address shown uses a reserved example domain that cannot resolve to a
              live site.
            </p>
          </div>
        </div>
      </div>

      <Card>
        <CardHeader
          title="Choose a pattern"
          description="Each walks through how the scam unfolds, what psychological lever it uses, and where it can be stopped."
        />
        <div className="grid gap-2 sm:grid-cols-3">
          {SCENARIOS.map((item, index) => (
            <button
              key={item.code}
              onClick={() => pick(index)}
              aria-pressed={index === scenarioIndex}
              className={cn(
                'rounded-lg border p-3 text-left transition-colors',
                index === scenarioIndex
                  ? 'border-brand-500/50 bg-brand-500/[0.06]'
                  : 'border-hairline bg-surface hover:border-slate-600',
              )}
            >
              <p
                className={cn(
                  'text-sm font-medium',
                  index === scenarioIndex ? 'text-brand-200' : 'text-slate-200',
                )}
              >
                {item.label}
              </p>
              <p className="mt-1 text-2xs leading-relaxed text-slate-500">{item.summary}</p>
            </button>
          ))}
        </div>
      </Card>

      <Card>
        <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-base font-semibold tracking-tight text-white">
                {scenario.label}
              </h3>
              <Badge tone="brand">Illustrative</Badge>
            </div>
            <p className="mt-1 text-xs text-slate-400">{scenario.prevalence}</p>
            {categoryInfo && (
              <p className="mt-2 max-w-2xl text-xs leading-relaxed text-slate-400 text-pretty">
                SCAMX detects this pattern as{' '}
                <code className="font-mono text-brand-300">{categoryInfo.code}</code>:{' '}
                {categoryInfo.description}
              </p>
            )}
          </div>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => setStepIndex(0)}
            disabled={stepIndex === 0}
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Restart
          </Button>
        </div>

        {/* Stage rail */}
        <ol className="mb-6 flex flex-wrap gap-1.5" aria-label="Simulation stages">
          {scenario.steps.map((item, index) => (
            <li key={item.stage}>
              <button
                onClick={() => setStepIndex(index)}
                aria-current={index === stepIndex ? 'step' : undefined}
                className={cn(
                  'rounded-md border px-2.5 py-1 text-2xs transition-colors',
                  index === stepIndex
                    ? 'border-brand-500/50 bg-brand-500/[0.06] text-brand-200'
                    : index < stepIndex
                      ? 'border-hairline bg-surface text-slate-400'
                      : 'border-hairline bg-surface text-slate-600 hover:text-slate-400',
                )}
              >
                {index + 1}. {item.stage}
              </button>
            </li>
          ))}
        </ol>

        {step && (
          <div key={`${scenario.code}-${stepIndex}`} className="animate-fade-up">
            <div className="flex items-start gap-3">
              <div className="grid h-9 w-9 shrink-0 place-items-center rounded-lg border border-brand-500/30 bg-brand-500/[0.06] text-brand-300">
                <step.icon className="h-4 w-4" strokeWidth={1.8} />
              </div>
              <div className="min-w-0 flex-1">
                <p className="text-2xs uppercase tracking-wider text-slate-500">{step.stage}</p>
                <h4 className="mt-0.5 text-base font-semibold tracking-tight text-white">
                  {step.title}
                </h4>
                <p className="mt-2 text-sm leading-relaxed text-slate-300 text-pretty">
                  {step.body}
                </p>

                {step.lever && (
                  <div className="mt-4 rounded-lg border border-verdict-suspicious/25 bg-verdict-suspicious/5 p-3">
                    <p className="text-2xs font-semibold uppercase tracking-wider text-verdict-suspicious">
                      Why it works
                    </p>
                    <p className="mt-1 text-xs leading-relaxed text-slate-300 text-pretty">
                      {step.lever}
                    </p>
                  </div>
                )}

                <div className="mt-3 rounded-lg border border-verdict-safe/25 bg-verdict-safe/5 p-3">
                  <p className="flex items-center gap-1.5 text-2xs font-semibold uppercase tracking-wider text-verdict-safe">
                    <ShieldCheck className="h-3.5 w-3.5" />
                    How to stop it here
                  </p>
                  <p className="mt-1 text-xs leading-relaxed text-slate-300 text-pretty">
                    {step.defence}
                  </p>
                </div>
              </div>
            </div>

            <Divider className="my-5" />

            <div className="flex items-center justify-between gap-3">
              <Button
                size="sm"
                variant="secondary"
                disabled={stepIndex === 0}
                onClick={() => setStepIndex((index) => Math.max(0, index - 1))}
              >
                <ChevronLeft className="h-3.5 w-3.5" />
                Previous
              </Button>
              <span className="text-2xs text-slate-500">
                Step {stepIndex + 1} of {scenario.steps.length}
              </span>
              {isLast ? (
                <Button size="sm" variant="secondary" onClick={() => setStepIndex(0)}>
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  Done
                </Button>
              ) : (
                <Button size="sm" onClick={() => setStepIndex((index) => index + 1)}>
                  Next
                  <ArrowRight className="h-3.5 w-3.5" />
                </Button>
              )}
            </div>
          </div>
        )}
      </Card>

      <Card>
        <CardHeader
          title="Six rules that cover most scams"
          description="Habits, not products. Each one removes a step that the attack depends on."
        />
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {SAFETY_RULES.map((rule) => (
            <div key={rule.title} className="rounded-lg border border-hairline bg-surface p-4">
              <rule.icon className="h-4 w-4 text-brand-400" strokeWidth={1.8} />
              <h4 className="mt-2.5 text-sm font-medium text-slate-100">{rule.title}</h4>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-400 text-pretty">
                {rule.body}
              </p>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
