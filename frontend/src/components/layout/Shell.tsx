/**
 * Application shell: sidebar, header, command palette.
 *
 * The sidebar collapses to a slide-over below `lg`. Navigation is a real
 * `<nav>` with `aria-current`, and the palette is reachable with Cmd/Ctrl-K.
 */
import {
  Activity,
  BookOpen,
  Command,
  FileText,
  LayoutDashboard,
  Menu,
  Network,
  ScanLine,
  Settings,
  Shield,
  X,
} from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom';
import { useHealth } from '@/hooks/useApi';
import { cn } from '@/lib/utils';

interface NavItem {
  to: string;
  label: string;
  icon: typeof LayoutDashboard;
  description: string;
}

const NAV_ITEMS: NavItem[] = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard, description: 'Security overview and recent activity' },
  { to: '/scan', label: 'Scanner', icon: ScanLine, description: 'Check a URL, SMS, email or screenshot' },
  { to: '/intelligence', label: 'Intelligence', icon: Network, description: 'Indicator relationship graph' },
  { to: '/reports', label: 'Reports', icon: FileText, description: 'Scan history, export and community reports' },
  { to: '/learn', label: 'Learn', icon: BookOpen, description: 'Scam simulator and safety guidance' },
  { to: '/settings', label: 'Settings', icon: Settings, description: 'Models, privacy and capabilities' },
];

export function Shell({ children }: { children: React.ReactNode }) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const location = useLocation();

  // Close the slide-over on navigation.
  useEffect(() => setMobileOpen(false), [location.pathname]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setPaletteOpen((open) => !open);
      }
      if (event.key === 'Escape') {
        setPaletteOpen(false);
        setMobileOpen(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  return (
    <div className="min-h-screen bg-canvas">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[100] focus:rounded-lg focus:bg-brand-500 focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-slate-950"
      >
        Skip to main content
      </a>

      {/* Desktop sidebar */}
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-60 border-r border-hairline bg-surface/60 backdrop-blur-sm lg:block">
        <SidebarContent />
      </aside>

      {/* Mobile slide-over */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div
            className="absolute inset-0 bg-black/70 backdrop-blur-sm"
            onClick={() => setMobileOpen(false)}
            aria-hidden="true"
          />
          <aside className="absolute inset-y-0 left-0 w-64 animate-fade-up border-r border-hairline bg-surface">
            <button
              onClick={() => setMobileOpen(false)}
              className="absolute right-3 top-3 rounded-lg p-2 text-slate-400 hover:bg-white/5 hover:text-white"
              aria-label="Close navigation"
            >
              <X className="h-4 w-4" />
            </button>
            <SidebarContent />
          </aside>
        </div>
      )}

      <div className="lg:pl-60">
        <Header onMenuClick={() => setMobileOpen(true)} onSearchClick={() => setPaletteOpen(true)} />
        <main id="main" className="mx-auto max-w-[1400px] px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
          {children}
        </main>
      </div>

      {paletteOpen && <CommandPalette onClose={() => setPaletteOpen(false)} />}
    </div>
  );
}

function SidebarContent() {
  return (
    <div className="flex h-full flex-col">
      <Link
        to="/"
        className="flex items-center gap-2.5 px-5 py-5 transition-opacity hover:opacity-80"
      >
        <Shield className="h-6 w-6 text-brand-400" strokeWidth={2} />
        <span className="text-lg font-semibold tracking-tight text-white">SCAMX</span>
      </Link>

      <nav aria-label="Main" className="flex-1 space-y-0.5 px-3">
        {NAV_ITEMS.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            className={({ isActive }) =>
              cn(
                'group flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition-colors',
                isActive
                  ? 'bg-brand-500/10 font-medium text-brand-300'
                  : 'text-slate-400 hover:bg-white/5 hover:text-slate-200',
              )
            }
          >
            {({ isActive }) => (
              <>
                <item.icon
                  className={cn('h-4 w-4 shrink-0', isActive ? 'text-brand-400' : 'text-slate-500')}
                  strokeWidth={1.8}
                />
                {item.label}
              </>
            )}
          </NavLink>
        ))}
      </nav>

      <BackendStatus />
    </div>
  );
}

/** Honest backend status: names the failing component rather than a generic dot. */
function BackendStatus() {
  const { data, isError, isLoading } = useHealth();

  const tone = isLoading
    ? 'bg-slate-500'
    : isError
      ? 'bg-verdict-dangerous'
      : data?.status === 'ok'
        ? 'bg-verdict-safe'
        : 'bg-verdict-suspicious';

  const label = isLoading
    ? 'Checking API...'
    : isError
      ? 'API unreachable'
      : data?.status === 'ok'
        ? 'API healthy'
        : 'API degraded';

  const missing = data
    ? Object.entries(data.models)
        .filter(([, ok]) => !ok)
        .map(([name]) => name)
    : [];

  return (
    <div className="border-t border-hairline px-5 py-4">
      <div className="flex items-center gap-2">
        <span className={cn('h-1.5 w-1.5 shrink-0 rounded-full', tone)} aria-hidden="true" />
        <span className="text-2xs text-slate-400">{label}</span>
      </div>
      {data && (
        <p className="mt-1.5 text-2xs leading-relaxed text-slate-600">
          {missing.length === 0 ? 'Models loaded' : `Models unavailable: ${missing.join(', ')}`}
          {' · '}
          {data.ocr ? 'OCR ready' : 'OCR off'}
        </p>
      )}
      {isError && (
        <p className="mt-1.5 text-2xs leading-relaxed text-slate-600">
          Start it with{' '}
          <code className="font-mono text-slate-500">./scripts/devserver.sh start</code>
        </p>
      )}
    </div>
  );
}

function Header({
  onMenuClick,
  onSearchClick,
}: {
  onMenuClick: () => void;
  onSearchClick: () => void;
}) {
  const location = useLocation();
  const current = NAV_ITEMS.find((item) => location.pathname.startsWith(item.to));
  const title = current?.label ?? (location.pathname.startsWith('/investigations') ? 'Investigation' : 'SCAMX');

  return (
    <header className="sticky top-0 z-20 border-b border-hairline bg-canvas/85 backdrop-blur-md">
      <div className="mx-auto flex h-14 max-w-[1400px] items-center gap-3 px-4 sm:px-6 lg:px-8">
        <button
          onClick={onMenuClick}
          className="-ml-2 rounded-lg p-2 text-slate-400 hover:bg-white/5 hover:text-white lg:hidden"
          aria-label="Open navigation"
        >
          <Menu className="h-5 w-5" />
        </button>

        <div className="min-w-0 flex-1">
          <h1 className="truncate text-sm font-medium text-slate-200">{title}</h1>
          {current && (
            <p className="hidden truncate text-2xs text-slate-500 sm:block">{current.description}</p>
          )}
        </div>

        <button
          onClick={onSearchClick}
          className="inline-flex h-8 items-center gap-2 rounded-lg border border-hairline bg-surface px-3 text-xs text-slate-400 transition-colors hover:border-slate-600 hover:text-slate-200"
        >
          <Command className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Jump to</span>
          <kbd className="hidden rounded border border-hairline bg-canvas px-1.5 py-0.5 font-mono text-2xs text-slate-500 sm:inline">
            {navigator.platform.toLowerCase().includes('mac') ? '⌘' : 'Ctrl'}K
          </kbd>
        </button>

        <NavLink
          to="/scan"
          className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-brand-500 px-3 text-xs font-semibold text-slate-950 transition-colors hover:bg-brand-400"
        >
          <ScanLine className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">New scan</span>
        </NavLink>
      </div>
    </header>
  );
}

function CommandPalette({ onClose }: { onClose: () => void }) {
  const [query, setQuery] = useState('');
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => inputRef.current?.focus(), []);

  const matches = NAV_ITEMS.filter(
    (item) =>
      item.label.toLowerCase().includes(query.toLowerCase()) ||
      item.description.toLowerCase().includes(query.toLowerCase()),
  );

  const go = (to: string) => {
    navigate(to);
    onClose();
  };

  return (
    <div className="fixed inset-0 z-[60] flex items-start justify-center p-4 pt-[12vh]">
      <div className="absolute inset-0 bg-black/70 backdrop-blur-sm" onClick={onClose} aria-hidden="true" />
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Jump to a page"
        className="panel relative w-full max-w-lg animate-fade-up overflow-hidden"
      >
        <div className="flex items-center gap-3 border-b border-hairline px-4 py-3">
          <Activity className="h-4 w-4 shrink-0 text-slate-500" />
          <input
            ref={inputRef}
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'Enter' && matches[0]) go(matches[0].to);
            }}
            placeholder="Jump to a page..."
            className="w-full bg-transparent text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none"
          />
          <kbd className="rounded border border-hairline bg-canvas px-1.5 py-0.5 font-mono text-2xs text-slate-500">
            esc
          </kbd>
        </div>

        <ul className="max-h-80 overflow-y-auto p-2">
          {matches.length === 0 && (
            <li className="px-3 py-6 text-center text-xs text-slate-500">No pages match.</li>
          )}
          {matches.map((item) => (
            <li key={item.to}>
              <button
                onClick={() => go(item.to)}
                className="flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left transition-colors hover:bg-white/5"
              >
                <item.icon className="h-4 w-4 shrink-0 text-slate-500" strokeWidth={1.8} />
                <span className="min-w-0">
                  <span className="block text-sm text-slate-200">{item.label}</span>
                  <span className="block truncate text-2xs text-slate-500">{item.description}</span>
                </span>
              </button>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
