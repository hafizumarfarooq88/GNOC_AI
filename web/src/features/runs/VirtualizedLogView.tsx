import { useEffect, useRef, useState } from "react";
import type { RunLineEvent } from "./api";

const ROW_HEIGHT = 24;
const OVERSCAN_ROWS = 18;
const DEFAULT_VIEWPORT_HEIGHT = 480;

export interface VirtualizedLogViewProps {
  lines: readonly RunLineEvent[];
  autoScroll: boolean;
  searchQuery: string;
  matchedIndices: readonly number[];
  activeMatchCursor: number;
  onPauseAutoScroll: () => void;
}

function renderHighlightedText(
  text: string,
  query: string,
  isActiveLine: boolean,
) {
  const needle = query.trim();
  if (!needle) return text;
  const lowerText = text.toLowerCase();
  const lowerNeedle = needle.toLowerCase();
  const nodes: Array<string | { key: number; match: string }> = [];
  let cursor = 0;
  let matchIdx = 0;

  while (cursor < text.length) {
    const found = lowerText.indexOf(lowerNeedle, cursor);
    if (found < 0) {
      nodes.push(text.slice(cursor));
      break;
    }
    if (found > cursor) {
      nodes.push(text.slice(cursor, found));
    }
    nodes.push({
      key: matchIdx,
      match: text.slice(found, found + needle.length),
    });
    matchIdx += 1;
    cursor = found + needle.length;
  }

  return nodes.map((part, idx) =>
    typeof part === "string" ? (
      <span key={idx}>{part}</span>
    ) : (
      <mark
        key={`m-${part.key}-${idx}`}
        className={
          isActiveLine
            ? "rounded bg-primary px-0.5 font-semibold text-primary-foreground"
            : "rounded bg-secondary px-0.5 font-semibold text-foreground underline"
        }
      >
        {part.match}
      </mark>
    ),
  );
}

export function VirtualizedLogView({
  lines,
  autoScroll,
  searchQuery,
  matchedIndices,
  activeMatchCursor,
  onPauseAutoScroll,
}: VirtualizedLogViewProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(DEFAULT_VIEWPORT_HEIGHT);
  const programmaticScrollRef = useRef(false);

  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.contentRect.height > 0) {
          setViewportHeight(entry.contentRect.height);
        }
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    const el = containerRef.current;
    if (!el || !autoScroll) return;
    programmaticScrollRef.current = true;
    const targetTop = Math.max(
      0,
      lines.length * ROW_HEIGHT - (el.clientHeight || DEFAULT_VIEWPORT_HEIGHT),
    );
    el.scrollTop = targetTop;
    const raf = window.requestAnimationFrame(() => {
      programmaticScrollRef.current = false;
    });
    return () => window.cancelAnimationFrame(raf);
  }, [lines.length, autoScroll]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el || matchedIndices.length === 0) return;
    const targetLineIndex = matchedIndices.at(activeMatchCursor);
    if (targetLineIndex === undefined) return;
    const targetTop = Math.max(
      0,
      targetLineIndex * ROW_HEIGHT - Math.floor((el.clientHeight || DEFAULT_VIEWPORT_HEIGHT) / 2),
    );
    programmaticScrollRef.current = true;
    el.scrollTop = targetTop;
    const raf = window.requestAnimationFrame(() => {
      programmaticScrollRef.current = false;
      setScrollTop(targetTop);
    });
    return () => window.cancelAnimationFrame(raf);
  }, [matchedIndices, activeMatchCursor]);

  const totalHeight = lines.length * ROW_HEIGHT;
  const effectiveScrollTop = autoScroll
    ? Math.max(0, totalHeight - viewportHeight)
    : scrollTop;
  const visibleRows = Math.max(1, Math.ceil(viewportHeight / ROW_HEIGHT));
  const startIndex = Math.max(0, Math.floor(effectiveScrollTop / ROW_HEIGHT) - OVERSCAN_ROWS);
  const endIndex = Math.min(lines.length, startIndex + visibleRows + OVERSCAN_ROWS * 2);
  const slice = lines.slice(startIndex, endIndex);
  const activeMatchedLineIdx = matchedIndices.at(activeMatchCursor);

  const handleScroll = () => {
    const el = containerRef.current;
    if (!el) return;
    setScrollTop(el.scrollTop);
    if (programmaticScrollRef.current) {
      return;
    }
    const maxScrollTop = Math.max(0, el.scrollHeight - el.clientHeight);
    if (autoScroll && el.scrollTop < maxScrollTop - ROW_HEIGHT) {
      onPauseAutoScroll();
    }
  };

  return (
    <div
      ref={containerRef}
      data-testid="run-log-viewport"
      role="log"
      aria-label="Live run log output"
      onScroll={handleScroll}
      className="h-[480px] w-full overflow-auto rounded-md border bg-background font-mono text-xs leading-6 text-foreground"
    >
      {lines.length === 0 ? (
        <div className="p-4 text-muted-foreground">Waiting for log output...</div>
      ) : (
        <div style={{ height: `${totalHeight}px`, position: "relative" }} className="min-w-full">
          <div
            style={{
              transform: `translateY(${startIndex * ROW_HEIGHT}px)`,
              position: "absolute",
              top: 0,
              left: 0,
              right: 0,
            }}
          >
            {slice.map((ln, offset) => {
              const absIdx = startIndex + offset;
              const isActive = activeMatchedLineIdx === absIdx;
              return (
                <div
                  key={ln.seq}
                  data-testid="run-log-line"
                  style={{ height: `${ROW_HEIGHT}px` }}
                  className={`flex items-center gap-3 px-3 whitespace-pre ${
                    isActive ? "bg-accent" : absIdx % 2 === 1 ? "bg-muted/30" : ""
                  }`}
                >
                  <span className="w-14 shrink-0 select-none text-right text-muted-foreground">
                    {ln.seq}
                  </span>
                  <span className="min-w-0 flex-1">
                    {renderHighlightedText(ln.text, searchQuery, isActive)}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
