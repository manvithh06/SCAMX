/**
 * Typed API client.
 *
 * All requests go through `request()`, which normalises the backend's
 * `{error: {code, message}}` envelope into an `ApiError` carrying the code. UI
 * code can then branch on the code (e.g. `rate_limited`) instead of parsing
 * message strings.
 */
import type {
  AiAnalysisResponse,
  AnalyticsOverview,
  CommunityReport,
  GraphResponse,
  HealthResponse,
  IndicatorNeighbourhood,
  ModelHistoryResponse,
  ModerationStatus,
  ModelStatusResponse,
  Page,
  PublicConfig,
  ScanDetail,
  ScanSummary,
  ScreenshotScanResponse,
  TimelineResponse,
} from '@/types/api';

/** Empty by default so the Vite dev proxy (and same-origin production) is used. */
const BASE = (import.meta.env.VITE_API_BASE_URL ?? '').replace(/\/$/, '');
const PREFIX = `${BASE}/api/v1`;

export class ApiError extends Error {
  constructor(
    public readonly code: string,
    message: string,
    public readonly status: number,
    public readonly details?: unknown,
  ) {
    super(message);
    this.name = 'ApiError';
  }

  /** True when retrying later is the correct remedy. */
  get isTransient(): boolean {
    return this.code === 'rate_limited' || this.status >= 500;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${PREFIX}${path}`, {
      ...init,
      headers: {
        Accept: 'application/json',
        ...(init?.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
        ...init?.headers,
      },
    });
  } catch (cause) {
    throw new ApiError(
      'network_error',
      'Could not reach the SCAMX API. Check that the backend is running.',
      0,
      cause,
    );
  }

  if (response.status === 204) return undefined as T;

  const text = await response.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      // Fall through: a non-JSON body is reported with the raw text below.
    }
  }

  if (!response.ok) {
    const body = parsed as { error?: { code?: string; message?: string; details?: unknown } } | null;
    throw new ApiError(
      body?.error?.code ?? 'http_error',
      body?.error?.message ?? `Request failed with status ${response.status}.`,
      response.status,
      body?.error?.details,
    );
  }

  return parsed as T;
}

const json = (body: unknown): RequestInit => ({ method: 'POST', body: JSON.stringify(body) });

export const api = {
  health: () => request<HealthResponse>('/health'),
  config: () => request<PublicConfig>('/config/public'),
  models: () => request<ModelStatusResponse>('/models/status'),
  modelHistory: () => request<ModelHistoryResponse>('/models/history'),
  analytics: (days = 14) => request<AnalyticsOverview>(`/analytics/overview?days=${days}`),

  scanUrl: (url: string, isDemo = false) =>
    request<ScanDetail>('/scans/url', json({ url, is_demo: isDemo })),
  scanWebsite: (url: string, isDemo = false) =>
    request<ScanDetail>('/scans/website', json({ url, is_demo: isDemo })),
  scanSms: (text: string, isDemo = false) =>
    request<ScanDetail>('/scans/sms', json({ text, is_demo: isDemo })),
  scanEmail: (content: string, isDemo = false) =>
    request<ScanDetail>('/scans/email', json({ content, is_demo: isDemo })),

  scanEmailFile: (file: File, isDemo = false) => {
    const form = new FormData();
    form.append('file', file);
    form.append('is_demo', String(isDemo));
    return request<ScanDetail>('/scans/email/file', { method: 'POST', body: form });
  },

  scanScreenshot: (file: File, opts: { confirmedText?: string; isDemo?: boolean } = {}) => {
    const form = new FormData();
    form.append('file', file);
    if (opts.confirmedText) form.append('confirmed_text', opts.confirmedText);
    form.append('is_demo', String(opts.isDemo ?? false));
    return request<ScreenshotScanResponse>('/scans/screenshot', { method: 'POST', body: form });
  },

  listScans: (params: {
    limit?: number;
    offset?: number;
    scan_type?: string;
    verdict?: string;
    category?: string;
    search?: string;
    include_demo?: boolean;
  } = {}) => {
    const query = new URLSearchParams();
    Object.entries(params).forEach(([key, value]) => {
      if (value !== undefined && value !== '' && value !== null) query.set(key, String(value));
    });
    return request<Page<ScanSummary>>(`/scans?${query.toString()}`);
  },

  getScan: (id: string) => request<ScanDetail>(`/scans/${id}`),
  scanTimeline: (id: string) => request<TimelineResponse>(`/scans/${id}/timeline`),
  aiAnalysis: (id: string, refresh = false) =>
    request<AiAnalysisResponse>(`/scans/${id}/ai-analysis${refresh ? '?refresh=true' : ''}`, {
      method: 'POST',
    }),
  deleteScan: (id: string) => request<void>(`/scans/${id}`, { method: 'DELETE' }),
  submitFeedback: (id: string, verdict: string, comment?: string) =>
    request<{ status: string; note: string }>(
      `/scans/${id}/feedback`,
      json({ verdict, comment: comment ?? null }),
    ),

  graph: (params: {
    node_limit?: number;
    include_demo?: boolean;
    kind?: string[];
    search?: string;
    scan_id?: string;
    min_occurrences?: number;
  } = {}) => {
    const query = new URLSearchParams();
    Object.entries(params).forEach(([key, value]) => {
      if (Array.isArray(value)) value.forEach((v) => query.append(key, v));
      else if (value !== undefined && value !== '' && value !== null) query.set(key, String(value));
    });
    return request<GraphResponse>(`/intelligence/graph?${query.toString()}`);
  },

  indicator: (kind: string, value: string) =>
    request<IndicatorNeighbourhood>(
      `/intelligence/indicators/${encodeURIComponent(kind)}/${encodeURIComponent(value)}`,
    ),

  createReport: (body: {
    indicator_kind: string;
    indicator_value: string;
    category?: string | null;
    context?: string | null;
  }) => request<CommunityReport>('/reports', json(body)),

  listReports: (params: { limit?: number; offset?: number; status?: string; kind?: string } = {}) => {
    const query = new URLSearchParams();
    Object.entries(params).forEach(([key, value]) => {
      if (value !== undefined && value !== null && value !== '') query.set(key, String(value));
    });
    return request<Page<CommunityReport>>(`/reports?${query.toString()}`);
  },

  /**
   * The token is supplied per call by the operator and sent only as a header.
   * It is never part of the bundle, the URL, or any persisted query key.
   */
  moderateReport: (id: string, status: ModerationStatus, token: string, note?: string) =>
    request<CommunityReport>(`/reports/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status, note: note?.trim() || null }),
      headers: { 'X-Moderation-Token': token },
    }),
};
