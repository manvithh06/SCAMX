/** TanStack Query bindings for the SCAMX API. */
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, ApiError } from '@/lib/api';
import type { AiAnalysis, AiAnalysisResponse, ModerationStatus, ScanDetail } from '@/types/api';

export const queryKeys = {
  health: ['health'] as const,
  config: ['config'] as const,
  models: ['models'] as const,
  modelHistory: ['models', 'history'] as const,
  analytics: (days: number) => ['analytics', days] as const,
  scans: (params: Record<string, unknown>) => ['scans', params] as const,
  scan: (id: string) => ['scan', id] as const,
  // Nested under the scan key so invalidating a scan (e.g. after feedback)
  // refreshes its timeline too.
  scanTimeline: (id: string) => ['scan', id, 'timeline'] as const,
  graph: (params: Record<string, unknown>) => ['graph', params] as const,
  indicator: (kind: string, value: string) => ['indicator', kind, value] as const,
  reports: (params: Record<string, unknown>) => ['reports', params] as const,
  // Not nested under the scan key: invalidating a scan must not re-run the model.
  aiAnalysis: (id: string) => ['ai-analysis', id] as const,
};

/** Health is polled so the sidebar reflects a backend going up or down. */
export function useHealth() {
  return useQuery({
    queryKey: queryKeys.health,
    queryFn: api.health,
    refetchInterval: 30_000,
    retry: 1,
    staleTime: 10_000,
  });
}

export function useConfig() {
  return useQuery({
    queryKey: queryKeys.config,
    queryFn: api.config,
    // Capabilities only change on a backend restart.
    staleTime: 5 * 60_000,
  });
}

export function useModels() {
  return useQuery({ queryKey: queryKeys.models, queryFn: api.models, staleTime: 5 * 60_000 });
}

export function useModelHistory() {
  return useQuery({
    queryKey: queryKeys.modelHistory,
    queryFn: api.modelHistory,
    staleTime: 5 * 60_000,
  });
}

export function useAnalytics(days = 14) {
  return useQuery({ queryKey: queryKeys.analytics(days), queryFn: () => api.analytics(days) });
}

export function useScans(params: Parameters<typeof api.listScans>[0] = {}) {
  return useQuery({
    queryKey: queryKeys.scans(params as Record<string, unknown>),
    queryFn: () => api.listScans(params),
  });
}

export function useScan(id: string | undefined) {
  return useQuery({
    queryKey: queryKeys.scan(id ?? ''),
    queryFn: () => api.getScan(id as string),
    enabled: Boolean(id),
  });
}

/**
 * The AI analyst's write-up. Generated on first request and cached server-side,
 * so this is fetched once per scan; `regenerate` forces a fresh one.
 */
export function useAiAnalysis(id: string, enabled: boolean, cached?: AiAnalysis | null) {
  const client = useQueryClient();
  const query = useQuery({
    queryKey: queryKeys.aiAnalysis(id),
    queryFn: () => api.aiAnalysis(id),
    enabled: enabled && !cached,
    staleTime: Infinity,
    retry: false,
    initialData: cached
      ? ({ available: true, cached: true, analysis: cached, reason: null, provider: cached.provider, model: cached.model } satisfies AiAnalysisResponse)
      : undefined,
  });
  const regenerate = useMutation({
    mutationFn: () => api.aiAnalysis(id, true),
    onSuccess: (data) => client.setQueryData(queryKeys.aiAnalysis(id), data),
  });
  return { query, regenerate };
}

export function useScanTimeline(id: string | undefined) {
  return useQuery({
    queryKey: queryKeys.scanTimeline(id ?? ''),
    queryFn: () => api.scanTimeline(id as string),
    enabled: Boolean(id),
  });
}

export function useGraph(params: Parameters<typeof api.graph>[0] = {}) {
  return useQuery({
    queryKey: queryKeys.graph(params as Record<string, unknown>),
    queryFn: () => api.graph(params),
  });
}

export function useIndicator(kind: string | undefined, value: string | undefined) {
  return useQuery({
    queryKey: queryKeys.indicator(kind ?? '', value ?? ''),
    queryFn: () => api.indicator(kind as string, value as string),
    enabled: Boolean(kind && value),
    retry: false,
  });
}

export function useReports(params: Parameters<typeof api.listReports>[0] = {}) {
  return useQuery({
    queryKey: queryKeys.reports(params as Record<string, unknown>),
    queryFn: () => api.listReports(params),
  });
}

/**
 * Invalidate everything a completed scan changes: history, analytics and the
 * graph all derive from scan rows.
 */
function useScanInvalidation() {
  const client = useQueryClient();
  return () => {
    void client.invalidateQueries({ queryKey: ['scans'] });
    void client.invalidateQueries({ queryKey: ['analytics'] });
    void client.invalidateQueries({ queryKey: ['graph'] });
  };
}

export function useScanMutation<TArgs>(fn: (args: TArgs) => Promise<ScanDetail>) {
  const invalidate = useScanInvalidation();
  return useMutation<ScanDetail, ApiError, TArgs>({
    mutationFn: fn,
    onSuccess: invalidate,
  });
}

export function useScreenshotMutation() {
  const invalidate = useScanInvalidation();
  return useMutation({
    mutationFn: ({ file, confirmedText, isDemo }: { file: File; confirmedText?: string; isDemo?: boolean }) =>
      api.scanScreenshot(file, { confirmedText, isDemo }),
    onSuccess: invalidate,
  });
}

export function useDeleteScan() {
  const invalidate = useScanInvalidation();
  return useMutation({ mutationFn: api.deleteScan, onSuccess: invalidate });
}

export function useFeedback() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({ id, verdict, comment }: { id: string; verdict: string; comment?: string }) =>
      api.submitFeedback(id, verdict, comment),
    onSuccess: (_data, variables) => {
      void client.invalidateQueries({ queryKey: queryKeys.scan(variables.id) });
    },
  });
}

export function useCreateReport() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: api.createReport,
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['reports'] });
      void client.invalidateQueries({ queryKey: ['analytics'] });
    },
  });
}

export function useModerateReport() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: ({
      id,
      status,
      token,
      note,
    }: {
      id: string;
      status: ModerationStatus;
      token: string;
      note?: string;
    }) => api.moderateReport(id, status, token, note),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['reports'] });
      void client.invalidateQueries({ queryKey: ['analytics'] });
    },
  });
}
