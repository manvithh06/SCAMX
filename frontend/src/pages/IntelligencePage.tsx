/**
 * Scam DNA intelligence graph.
 *
 * Every node and edge here is a database row produced by a real scan. Two
 * things are deliberately absent:
 *
 *  - There is no "same operator" or "same actor" edge. Shared infrastructure
 *    and shared message templates are measurable; common ownership is an
 *    attribution claim this evidence cannot support, so the graph does not make
 *    it and the legend says so.
 *  - Risk styling is a *hint* derived from verdicts of scans that referenced a
 *    node. It is never presented as the node's reputation.
 */
import {
  AtSign,
  Building2,
  Fingerprint,
  Filter,
  Globe,
  Info,
  Link2,
  Network,
  Phone,
  ScanLine,
  Search,
  Tag,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import ReactFlow, {
  Background,
  BackgroundVariant,
  Controls,
  MarkerType,
  Position,
  type Edge,
  type Node,
  type NodeMouseHandler,
} from 'reactflow';
import 'reactflow/dist/style.css';
import { ApiErrorNotice } from '@/components/ui/ApiErrorNotice';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  EmptyState,
  Input,
  LoadingSkeleton,
  Tooltip,
} from '@/components/ui/Primitives';
import { UntrustedText } from '@/components/ui/UntrustedText';
import { useGraph, useIndicator } from '@/hooks/useApi';
import { formatRelative } from '@/lib/utils';
import type { GraphNode, GraphNodeType, GraphResponse } from '@/types/api';

const NODE_ICON: Record<GraphNodeType, typeof Globe> = {
  scan: ScanLine,
  domain: Globe,
  url: Link2,
  email_address: AtSign,
  phone_number: Phone,
  scam_category: Tag,
  brand: Building2,
  fingerprint: Fingerprint,
};

const NODE_TYPES: Array<{ id: GraphNodeType; label: string }> = [
  { id: 'domain', label: 'Domains' },
  { id: 'url', label: 'URLs' },
  { id: 'phone_number', label: 'Phones' },
  { id: 'email_address', label: 'Addresses' },
  { id: 'brand', label: 'Brands' },
  { id: 'scam_category', label: 'Categories' },
  { id: 'fingerprint', label: 'Templates' },
];

const RISK_STYLE: Record<string, { border: string; text: string }> = {
  dangerous: { border: 'rgb(var(--dangerous) / 0.55)', text: 'rgb(var(--dangerous))' },
  suspicious: { border: 'rgb(var(--suspicious) / 0.55)', text: 'rgb(var(--suspicious))' },
  safe: { border: 'rgb(var(--safe) / 0.55)', text: 'rgb(var(--safe))' },
  unknown: { border: 'rgb(var(--rule))', text: 'rgb(var(--n-400))' },
};

/**
 * Lays nodes out in concentric rings: scans in the middle column, indicators
 * fanned around them. A deterministic layout beats a force simulation here -
 * the same data always draws the same picture, which matters when the graph is
 * being used as evidence.
 */
function layout(graph: GraphResponse): { nodes: Node[]; edges: Edge[] } {
  const scans = graph.nodes.filter((node) => node.type === 'scan');
  const indicators = graph.nodes.filter((node) => node.type !== 'scan');

  const nodes: Node[] = [];

  const scanColumnX = 0;
  scans.forEach((node, index) => {
    nodes.push(buildNode(node, { x: scanColumnX, y: index * 110 }));
  });

  // Group indicators by kind so each kind occupies its own column.
  const byKind = new Map<string, GraphNode[]>();
  indicators.forEach((node) => {
    const bucket = byKind.get(node.type) ?? [];
    bucket.push(node);
    byKind.set(node.type, bucket);
  });

  let column = 1;
  for (const [, bucket] of [...byKind.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    bucket.forEach((node, index) => {
      nodes.push(
        buildNode(node, {
          x: column * 290,
          y: index * 92 - (bucket.length * 92) / 2 + (scans.length * 110) / 2,
        }),
      );
    });
    column += 1;
  }

  const edges: Edge[] = graph.edges.map((edge) => ({
    id: edge.id,
    source: edge.source,
    target: edge.target,
    label: edge.relationship.replace(/_/g, ' '),
    // The note is the tooltip, so hovering any edge explains why it exists.
    data: { note: edge.evidence_note, confidence: edge.confidence },
    animated: edge.relationship === 'shares_fingerprint',
    style: { stroke: 'rgb(var(--rule))', strokeWidth: 1.25 },
    labelStyle: { fill: 'rgb(var(--n-500))', fontSize: 9, fontFamily: '"IBM Plex Mono", ui-monospace, monospace' },
    labelBgStyle: { fill: 'rgb(var(--canvas))', fillOpacity: 0.95 },
    labelBgPadding: [4, 2] as [number, number],
    labelBgBorderRadius: 3,
    markerEnd: { type: MarkerType.ArrowClosed, color: 'rgb(var(--rule))', width: 14, height: 14 },
  }));

  return { nodes, edges };
}

function buildNode(node: GraphNode, position: { x: number; y: number }): Node {
  const risk = RISK_STYLE[node.risk_hint ?? 'unknown'] ?? RISK_STYLE.unknown;
  return {
    id: node.id,
    position,
    data: { graphNode: node },
    type: 'default',
    sourcePosition: Position.Right,
    targetPosition: Position.Left,
    style: {
      background: node.type === 'scan' ? 'rgb(var(--elevated))' : 'rgb(var(--surface))',
      border: `1px solid ${risk?.border ?? 'rgb(var(--rule))'}`,
      borderRadius: 6,
      padding: 0,
      width: 230,
      color: 'rgb(var(--n-100))',
      boxShadow: '0 1px 2px rgb(var(--shadow) / 0.06)',
      fontSize: 11,
    },
  } as Node;
}

export function IntelligencePage() {
  const [search, setSearch] = useState('');
  const [kinds, setKinds] = useState<GraphNodeType[]>([]);
  const [includeDemo, setIncludeDemo] = useState(true);
  const [minOccurrences, setMinOccurrences] = useState(1);
  const [selected, setSelected] = useState<GraphNode | null>(null);

  const params = useMemo(
    () => ({
      node_limit: 300,
      include_demo: includeDemo,
      kind: kinds.length ? kinds : undefined,
      search: search.trim() || undefined,
      min_occurrences: minOccurrences,
    }),
    [includeDemo, kinds, search, minOccurrences],
  );

  const { data, isLoading, isError, error, refetch } = useGraph(params);

  const flow = useMemo(() => (data ? layout(data) : { nodes: [], edges: [] }), [data]);

  // Attach the rendered label after layout so the node renderer stays simple.
  const renderedNodes = useMemo(
    () =>
      flow.nodes.map((node) => {
        const graphNode = (node.data as { graphNode: GraphNode }).graphNode;
        return { ...node, data: { ...node.data, label: <NodeCard node={graphNode} /> } };
      }),
    [flow.nodes],
  );

  const onNodeClick = useCallback<NodeMouseHandler>((_event, node) => {
    setSelected((node.data as { graphNode: GraphNode }).graphNode);
  }, []);

  useEffect(() => setSelected(null), [params]);

  const toggleKind = (kind: GraphNodeType) =>
    setKinds((current) =>
      current.includes(kind) ? current.filter((k) => k !== kind) : [...current, kind],
    );

  return (
    <div className="space-y-5">
      <Card>
        <CardHeader
          icon={<Network className="h-4 w-4" />}
          title="Scam DNA intelligence graph"
          description="Indicators extracted from your scans, and the evidence-typed relationships between them. Every edge names why it exists."
          action={
            data && (
              <span className="flex items-center gap-2">
                <Badge tone="neutral">{data.nodes.length} nodes</Badge>
                <Badge tone="neutral">{data.edges.length} edges</Badge>
              </span>
            )
          }
        />

        <div className="flex flex-col gap-3">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <Input
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search indicator values..."
              className="pl-9"
              aria-label="Search indicators"
            />
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <Filter className="h-3.5 w-3.5 text-slate-600" />
            {NODE_TYPES.map((type) => (
              <button
                key={type.id}
                onClick={() => toggleKind(type.id)}
                aria-pressed={kinds.includes(type.id)}
                className={[
                  'rounded-md border px-2 py-0.5 text-2xs transition-colors',
                  kinds.includes(type.id)
                    ? 'border-brand-500/40 bg-brand-500/[0.06] text-brand-300'
                    : 'border-hairline bg-surface text-slate-400 hover:border-slate-600 hover:text-slate-200',
                ].join(' ')}
              >
                {type.label}
              </button>
            ))}

            <label className="ml-auto flex cursor-pointer items-center gap-2 text-2xs text-slate-400">
              <input
                type="checkbox"
                checked={minOccurrences > 1}
                onChange={(event) => setMinOccurrences(event.target.checked ? 2 : 1)}
                className="h-3.5 w-3.5 rounded border-hairline bg-canvas accent-brand-500"
              />
              <Tooltip label="Show only indicators that appeared in more than one scan - these are the ones that connect separate reports.">
                <span className="cursor-help border-b border-dotted border-slate-700">
                  Repeated only
                </span>
              </Tooltip>
            </label>

            <label className="flex cursor-pointer items-center gap-2 text-2xs text-slate-400">
              <input
                type="checkbox"
                checked={includeDemo}
                onChange={(event) => setIncludeDemo(event.target.checked)}
                className="h-3.5 w-3.5 rounded border-hairline bg-canvas accent-brand-500"
              />
              Include demo data
            </label>
          </div>
        </div>
      </Card>

      {isError ? (
        <ApiErrorNotice error={error} onRetry={() => void refetch()} />
      ) : isLoading ? (
        <Card>
          <LoadingSkeleton rows={10} />
        </Card>
      ) : !data || data.nodes.length === 0 ? (
        <Card>
          <EmptyState
            icon={<Network className="h-6 w-6" />}
            title="No indicators yet"
            description="The graph is built from indicators your scans extract. Scan a message containing a link or phone number and nodes will appear here."
            action={
              <Link to="/scan">
                <Button size="sm">Run a scan</Button>
              </Link>
            }
          />
        </Card>
      ) : (
        <div className="grid gap-5 lg:grid-cols-[1fr_20rem]">
          <div className="panel-flat h-[36rem] overflow-hidden bg-canvas">
            <ReactFlow
              nodes={renderedNodes}
              edges={flow.edges}
              onNodeClick={onNodeClick}
              fitView
              minZoom={0.15}
              maxZoom={1.6}
              proOptions={{ hideAttribution: true }}
              nodesDraggable
              nodesConnectable={false}
              elementsSelectable
            >
              <Background variant={BackgroundVariant.Dots} gap={22} size={1} color="rgb(var(--rule))" />
              <Controls
                showInteractive={false}
                className="!border-hairline !bg-surface [&>button]:!border-hairline [&>button]:!bg-surface [&>button]:!fill-slate-400"
              />
            </ReactFlow>
          </div>

          <div className="space-y-5">
            {selected ? (
              <NodeDetailPanel node={selected} onClose={() => setSelected(null)} />
            ) : (
              <Card>
                <CardHeader
                  icon={<Info className="h-4 w-4" />}
                  title="Select a node"
                  description="Click any node to see every scan that referenced it."
                />
              </Card>
            )}

            <Card>
              <CardHeader title="Relationship types" description="What each edge means." />
              <dl className="space-y-3">
                {Object.entries(data.relationship_legend).map(([key, meaning]) => (
                  <div key={key}>
                    <dt className="font-mono text-2xs text-brand-300">{key}</dt>
                    <dd className="mt-0.5 text-2xs leading-relaxed text-slate-400">{meaning}</dd>
                  </div>
                ))}
              </dl>
              <p className="mt-4 border-t border-hairline pt-3 text-2xs leading-relaxed text-slate-600">
                There is deliberately no "same attacker" relationship. Shared templates and shared
                infrastructure are measurable facts; who operates them is not something this
                evidence can establish.
              </p>
            </Card>

            {data.includes_demo_data && (
              <div className="rounded-lg border border-brand-500/25 bg-brand-500/[0.035] p-3">
                <Badge tone="brand">Contains demo data</Badge>
                <p className="mt-2 text-2xs leading-relaxed text-slate-400">
                  Some nodes come from scans marked as demo data. Untick "Include demo data" above to
                  see only real scans.
                </p>
              </div>
            )}

            {data.truncated && (
              <p className="text-2xs leading-relaxed text-slate-500">
                The graph hit its {data.node_limit}-node limit, so older activity is not shown.
                Narrow the filters to focus on a subset.
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function NodeCard({ node }: { node: GraphNode }) {
  const Icon = NODE_ICON[node.type];
  const risk = RISK_STYLE[node.risk_hint ?? 'unknown'] ?? RISK_STYLE.unknown;
  const isScan = node.type === 'scan';

  return (
    <div className="px-3 py-2 text-left">
      <div className="flex items-center gap-1.5">
        <Icon className="h-3 w-3 shrink-0" style={{ color: risk?.text }} strokeWidth={2} />
        <span className="text-[9px] uppercase tracking-wider text-slate-500">
          {node.type.replace(/_/g, ' ')}
        </span>
        {node.occurrence_count > 1 && (
          <span className="ml-auto rounded bg-white/[0.06] px-1 font-mono text-[9px] text-slate-300">
            &times;{node.occurrence_count}
          </span>
        )}
      </div>
      {/* React escapes this; untrusted indicator values never reach an HTML sink. */}
      <div
        dir="ltr"
        className="mt-1 truncate font-mono text-[10px] leading-tight"
        style={{ color: isScan ? risk?.text : 'rgb(var(--n-200))' }}
      >
        {node.label}
      </div>
    </div>
  );
}

function NodeDetailPanel({ node, onClose }: { node: GraphNode; onClose: () => void }) {
  const isScan = node.type === 'scan';
  const value = typeof node.detail.value === 'string' ? node.detail.value : undefined;
  const { data } = useIndicator(isScan ? undefined : node.type, value);

  const Icon = NODE_ICON[node.type];

  return (
    <Card>
      <div className="mb-4 flex items-start justify-between gap-3">
        <div className="flex min-w-0 items-start gap-2.5">
          <Icon className="mt-0.5 h-4 w-4 shrink-0 text-brand-400" strokeWidth={1.8} />
          <div className="min-w-0">
            <p className="text-2xs uppercase tracking-wider text-slate-500">
              {node.type.replace(/_/g, ' ')}
            </p>
            <UntrustedText as="p" mono className="mt-0.5 text-slate-100">
              {node.label}
            </UntrustedText>
          </div>
        </div>
        <button
          onClick={onClose}
          className="shrink-0 rounded-lg p-1 text-slate-500 hover:bg-white/5 hover:text-white"
          aria-label="Close node details"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>

      {isScan ? (
        <div className="space-y-2 text-xs">
          <DetailLine label="Verdict" value={String(node.detail.verdict ?? '-')} />
          <DetailLine label="Risk score" value={String(node.detail.risk_score ?? '-')} />
          <DetailLine
            label="Scanned"
            value={
              typeof node.detail.created_at === 'string'
                ? formatRelative(node.detail.created_at)
                : '-'
            }
          />
          {node.detail.preview != null && (
            <div className="rounded-lg border border-hairline bg-canvas p-2.5">
              <UntrustedText as="p" mono clamp={4} className="text-slate-400">
                {String(node.detail.preview)}
              </UntrustedText>
            </div>
          )}
          {node.scan_id && (
            <Link to={`/investigations/${node.scan_id}`} className="block pt-1">
              <Button size="sm" variant="secondary" className="w-full">
                Open investigation
              </Button>
            </Link>
          )}
        </div>
      ) : (
        <div className="space-y-3">
          <div className="space-y-2 text-xs">
            <DetailLine label="Seen in" value={`${node.occurrence_count} scan(s)`} />
            {typeof node.detail.first_seen === 'string' && (
              <DetailLine label="First seen" value={formatRelative(node.detail.first_seen)} />
            )}
            {typeof node.detail.last_seen === 'string' && (
              <DetailLine label="Last seen" value={formatRelative(node.detail.last_seen)} />
            )}
          </div>

          {node.detail.worst_verdict != null && (
            <div className="rounded-lg border border-hairline bg-canvas/60 p-2.5">
              <p className="text-2xs text-slate-400">
                Highest verdict on any scan referencing this:{' '}
                <span className="text-slate-200">{String(node.detail.worst_verdict)}</span>
              </p>
              <p className="mt-1 text-2xs leading-relaxed text-slate-600">
                A styling hint only. It is not a reputation score and never drives a verdict by
                itself.
              </p>
            </div>
          )}

          {data && data.scans.length > 0 && (
            <div>
              <h4 className="mb-2 text-2xs font-semibold uppercase tracking-wider text-slate-500">
                Referencing scans
              </h4>
              <ul className="space-y-1.5">
                {data.scans.slice(0, 8).map((scan) => (
                  <li key={`${scan.id}-${scan.relationship_type}`}>
                    <Link
                      to={`/investigations/${scan.id}`}
                      className="block rounded-lg border border-hairline bg-surface p-2 transition-colors hover:border-brand-500/40"
                    >
                      <span className="flex items-center justify-between gap-2">
                        <span className="text-2xs uppercase tracking-wide text-slate-400">
                          {scan.scan_type}
                        </span>
                        <span className="text-2xs text-slate-500">{scan.verdict}</span>
                      </span>
                      {scan.evidence_note && (
                        <span className="mt-1 block text-2xs leading-relaxed text-slate-500">
                          {scan.evidence_note}
                        </span>
                      )}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

function DetailLine({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-baseline justify-between gap-3">
      <span className="text-2xs text-slate-500">{label}</span>
      <span className="text-xs text-slate-200">{value}</span>
    </div>
  );
}
