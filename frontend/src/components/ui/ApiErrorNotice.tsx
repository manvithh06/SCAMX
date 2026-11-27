/** Consistent presentation for a failed request, keyed on the error code. */
import { AlertTriangle, Clock, PlugZap, RefreshCw } from 'lucide-react';
import { ApiError } from '@/lib/api';
import { Button } from '@/components/ui/Primitives';

export function ApiErrorNotice({
  error,
  onRetry,
  compact = false,
}: {
  error: unknown;
  onRetry?: () => void;
  compact?: boolean;
}) {
  const api = error instanceof ApiError ? error : null;
  const code = api?.code ?? 'unknown_error';

  const { icon: Icon, title, hint } =
    code === 'network_error'
      ? {
          icon: PlugZap,
          title: 'Cannot reach the SCAMX API',
          hint: 'Start the backend with ./scripts/devserver.sh start, then retry.',
        }
      : code === 'rate_limited'
        ? {
            icon: Clock,
            title: 'Too many requests just now',
            hint:
              typeof (api?.details as { retry_after_seconds?: number })?.retry_after_seconds === 'number'
                ? `This endpoint is rate limited. Retry in about ${(api?.details as { retry_after_seconds: number }).retry_after_seconds}s.`
                : 'This endpoint is rate limited to protect shared resources. Retry shortly.',
          }
        : {
            icon: AlertTriangle,
            title: api?.message ?? 'The request failed',
            hint: api ? `Error code: ${code}` : 'An unexpected error occurred.',
          };

  if (compact) {
    return (
      <p className="flex items-center gap-2 text-xs text-verdict-dangerous" role="alert">
        <Icon className="h-3.5 w-3.5 shrink-0" />
        {title}
      </p>
    );
  }

  return (
    <div className="rounded-lg border border-verdict-dangerous/25 bg-verdict-dangerous/5 p-4" role="alert">
      <div className="flex items-start gap-3">
        <Icon className="mt-0.5 h-4 w-4 shrink-0 text-verdict-dangerous" />
        <div className="min-w-0 flex-1">
          <h4 className="text-sm font-medium text-slate-100">{title}</h4>
          <p className="mt-1 text-xs leading-relaxed text-slate-400">{hint}</p>
          {onRetry && (
            <Button size="sm" variant="secondary" className="mt-3" onClick={onRetry}>
              <RefreshCw className="h-3.5 w-3.5" />
              Retry
            </Button>
          )}
        </div>
      </div>
    </div>
  );
}
