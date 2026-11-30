import {
  Background,
  Controls,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { AlertTriangle, CheckCircle2, XCircle } from "lucide-react";
import { formatFlowVerdict, type FormattedVerdictKind, type VerdictRecordLike } from "./verdicts";

export interface PathDiagramFlowInput {
  source?: string;
  destination?: string;
  verdicts?: VerdictRecordLike[];
}

export interface PathDiagramProps {
  devices: readonly string[];
  flows: readonly PathDiagramFlowInput[];
}

function worstKind(kinds: FormattedVerdictKind[]): FormattedVerdictKind {
  if (kinds.includes("denied")) return "denied";
  if (kinds.includes("check_needed")) return "check_needed";
  if (kinds.includes("needs_rule")) return "needs_rule";
  return "allowed";
}

function edgeColorVar(kind: FormattedVerdictKind): string {
  switch (kind) {
    case "allowed":
      return "hsl(var(--primary))";
    case "denied":
      return "hsl(var(--destructive))";
    case "needs_rule":
      return "hsl(var(--ring))";
    case "check_needed":
      return "hsl(var(--muted-foreground))";
  }
}

export function PathDiagram({ devices, flows }: PathDiagramProps) {
  const sourceLabels = new Set<string>();
  const destLabels = new Set<string>();
  const deviceKinds = new Map<string, FormattedVerdictKind[]>();

  for (const d of devices) {
    deviceKinds.set(d, []);
  }

  for (const fl of flows) {
    const verdicts = Array.isArray(fl.verdicts) ? fl.verdicts : [];
    for (const rawV of verdicts) {
      const formatted = formatFlowVerdict(rawV);
      if (formatted.ingressZone) sourceLabels.add(formatted.ingressZone);
      if (formatted.egressZone) destLabels.add(formatted.egressZone);
      const list = deviceKinds.get(formatted.deviceName) ?? [];
      list.push(formatted.kind);
      deviceKinds.set(formatted.deviceName, list);
    }
    if (fl.source && sourceLabels.size === 0) sourceLabels.add(fl.source);
    if (fl.destination && destLabels.size === 0) destLabels.add(fl.destination);
  }

  const sources = Array.from(sourceLabels);
  const fwList = Array.from(deviceKinds.keys());
  const dests = Array.from(destLabels);

  const srcTitle = sources.length > 0 ? sources.join(", ") : "Source segment";
  const dstTitle = dests.length > 0 ? dests.join(", ") : "Destination segment";

  const nodes: Node[] = [
    {
      id: "src",
      position: { x: 20, y: 80 },
      sourcePosition: Position.Right,
      targetPosition: Position.Left,
      data: { label: `Source: ${srcTitle}` },
      style: {
        background: "hsl(var(--card))",
        color: "hsl(var(--card-foreground))",
        border: "1px solid hsl(var(--border))",
        borderRadius: "8px",
        padding: "10px 14px",
        fontSize: "12px",
        fontWeight: 600,
      },
    },
  ];

  const edges: Edge[] = [];
  const fwYStart = fwList.length > 1 ? 20 : 80;

  fwList.forEach((fw, idx) => {
    const kind = worstKind(deviceKinds.get(fw) ?? ["needs_rule"]);
    const statusText =
      kind === "allowed"
        ? "Allowed"
        : kind === "denied"
          ? "Denied"
          : kind === "check_needed"
            ? "Check needed"
            : "Needs a rule";
    const stroke = edgeColorVar(kind);
    const fwId = `fw-${idx}`;
    const yPos = fwYStart + idx * 95;
    nodes.push({
      id: fwId,
      position: { x: 290, y: yPos },
      sourcePosition: Position.Right,
      targetPosition: Position.Left,
      data: { label: `${fw} (${statusText})` },
      style: {
        background: "hsl(var(--accent))",
        color: "hsl(var(--accent-foreground))",
        border: `2px solid ${stroke}`,
        borderRadius: "8px",
        padding: "10px 14px",
        fontSize: "12px",
        fontWeight: 700,
      },
    });
    edges.push({
      id: `e-src-${fwId}`,
      source: "src",
      target: fwId,
      label: statusText,
      animated: kind === "needs_rule",
      style: { stroke, strokeWidth: 2, ...(kind === "check_needed" ? { strokeDasharray: "2 4" } : {}) },
      markerEnd: { type: MarkerType.ArrowClosed, color: stroke },
    });
    edges.push({
      id: `e-${fwId}-dst`,
      source: fwId,
      target: "dst",
      style: { stroke, strokeWidth: 2 },
      markerEnd: { type: MarkerType.ArrowClosed, color: stroke },
    });
  });

  if (fwList.length === 0) {
    edges.push({
      id: "e-src-dst",
      source: "src",
      target: "dst",
      label: "Pending path",
      markerEnd: { type: MarkerType.ArrowClosed },
    });
  }

  nodes.push({
    id: "dst",
    position: { x: 580, y: 80 },
    sourcePosition: Position.Right,
    targetPosition: Position.Left,
    data: { label: `Destination: ${dstTitle}` },
    style: {
      background: "hsl(var(--card))",
      color: "hsl(var(--card-foreground))",
      border: "1px solid hsl(var(--border))",
      borderRadius: "8px",
      padding: "10px 14px",
      fontSize: "12px",
      fontWeight: 600,
    },
  });

  return (
    <div className="space-y-3">
      <div
        className="h-60 w-full rounded-md border bg-background"
        role="region"
        aria-label="Firewall path diagram"
      >
        <ReactFlow
          nodes={nodes}
          edges={edges}
          fitView
          nodesDraggable={false}
          nodesConnectable={false}
          elementsSelectable={false}
          panOnDrag
          zoomOnScroll={false}
          proOptions={{ hideAttribution: true }}
        >
          <Background />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
      <div className="flex flex-wrap items-center gap-4 text-xs text-muted-foreground">
        <span className="font-semibold text-foreground">Path diagram legend:</span>
        <span className="inline-flex items-center gap-1.5">
          <CheckCircle2 className="h-3.5 w-3.5 text-primary" aria-hidden="true" />
          <span>Solid primary line — Allowed (already permitted)</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <XCircle className="h-3.5 w-3.5 text-destructive" aria-hidden="true" />
          <span>Red line — Denied (explicit deny matched)</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <AlertTriangle className="h-3.5 w-3.5 text-foreground" aria-hidden="true" />
          <span>Dashed animated line — Needs a rule</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <AlertTriangle className="h-3.5 w-3.5 text-muted-foreground" aria-hidden="true" />
          <span>Dotted grey line — Check needed (not checked, partly allowed or conditional)</span>
        </span>
      </div>
    </div>
  );
}
