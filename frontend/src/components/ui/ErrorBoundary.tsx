/**
 * Error boundary.
 *
 * A render crash in one panel must not blank the whole app, and the fallback
 * must say something actionable. The error text is shown because this is a
 * developer-facing security tool where a silent "something went wrong" wastes
 * more time than it saves.
 */
import { AlertOctagon, RefreshCw } from 'lucide-react';
import { Component, type ErrorInfo, type ReactNode } from 'react';
import { Button } from '@/components/ui/Primitives';

interface Props {
  children: ReactNode;
  /** Shown in the fallback so the user knows which part failed. */
  label?: string;
}

interface State {
  error: Error | null;
}

export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    // eslint-disable-next-line no-console -- the stack is the only useful artifact here
    console.error('SCAMX render error', error, info.componentStack);
  }

  render(): ReactNode {
    const { error } = this.state;
    if (!error) return this.props.children;

    return (
      <div className="panel-flat p-6" role="alert">
        <div className="flex items-start gap-3">
          <AlertOctagon className="mt-0.5 h-5 w-5 shrink-0 text-verdict-dangerous" />
          <div className="min-w-0 flex-1">
            <h3 className="text-sm font-semibold text-white">
              {this.props.label ? `${this.props.label} failed to render` : 'Something broke'}
            </h3>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              The rest of the app is still usable. If this persists, the details below are what to
              report.
            </p>
            <pre className="mt-3 max-h-40 overflow-auto rounded-lg border border-hairline bg-canvas p-3 font-mono text-2xs leading-relaxed text-slate-400">
              {error.message}
            </pre>
            <div className="mt-4 flex gap-2">
              <Button size="sm" variant="secondary" onClick={() => this.setState({ error: null })}>
                <RefreshCw className="h-3.5 w-3.5" />
                Try again
              </Button>
              <Button size="sm" variant="ghost" onClick={() => window.location.reload()}>
                Reload page
              </Button>
            </div>
          </div>
        </div>
      </div>
    );
  }
}
