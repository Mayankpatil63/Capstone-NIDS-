import React, { Fragment, useEffect, useRef } from "react";
import "./AiOrbFace.css";

export interface AiResponseCitation {
  id: string;
  index: number;
  title: string;
  url?: string;
}

export interface AiResponseProps {
  text: string;
  citations?: AiResponseCitation[];
  isStreaming?: boolean;
  tone?: "default" | "blocked" | "brass";
}

const CITATION_MARKER = /^\[(\d+)\]$/;
const TOKEN_SPLIT = /(\s+|\[\d+\])/;
const HAS_WORD_CHAR = /[\p{L}\p{N}]/u;
const WHITESPACE_ONLY = /^\s+$/;

/**
 * SmoothUI ai-response adapted for InSpace Obsidian Monochrome.
 * Animates arriving words with blur-to-crisp entrance, riding caret,
 * and sharp 4px champagne brass citation pills for [1], [2] markers.
 */
export function AiResponse({
  text,
  citations = [],
  isStreaming = false,
  tone = "default",
}: AiResponseProps) {
  const tokens = text
    .split(TOKEN_SPLIT)
    .filter((v) => v !== "")
    .map((value) => {
      const m = value.match(CITATION_MARKER);
      if (!m) return { value };
      const idx = Number(m[1]);
      const citation = citations.find((c) => c.index === idx);
      return citation ? { citation, value } : { value };
    });

  const paintedRef = useRef(0);
  const firstNewIndex = paintedRef.current;

  useEffect(() => {
    paintedRef.current = tokens.length;
  }, [tokens.length]);

  const color =
    tone === "blocked" ? "#FCA5A5" : tone === "brass" ? "#F3D9A4" : "#E5E5E5";

  return (
    <div
      style={{
        margin: 0,
        color,
        fontSize: 13,
        lineHeight: 1.55,
        fontFamily: "Inter, ui-sans-serif, system-ui, sans-serif",
        whiteSpace: "pre-wrap",
        wordBreak: "break-word",
      }}
    >
      {tokens.map((token, idx) => {
        const isNew = idx >= firstNewIndex;
        if (
          WHITESPACE_ONLY.test(token.value) ||
          !(token.citation || HAS_WORD_CHAR.test(token.value))
        ) {
          return <Fragment key={idx}>{token.value}</Fragment>;
        }
        if (token.citation) {
          return (
            <span
              key={idx}
              title={token.citation.title}
              style={{
                display: "inline-flex",
                alignItems: "center",
                justifyContent: "center",
                minWidth: 16,
                height: 16,
                padding: "0 4px",
                marginLeft: 2,
                marginRight: 2,
                borderRadius: 3,
                border: "1px solid rgba(230, 194, 128, 0.45)",
                backgroundColor: "rgba(230, 194, 128, 0.14)",
                color: "#F3D9A4",
                fontFamily: "JetBrains Mono, ui-monospace, monospace",
                fontSize: 10,
                fontWeight: 700,
                verticalAlign: "super",
                lineHeight: 1,
              }}
            >
              {token.citation.index}
            </span>
          );
        }
        return (
          <span key={idx} className={isNew ? "sui-ai-word" : undefined}>
            {token.value}
          </span>
        );
      })}
      {isStreaming ? <span className="sui-ai-caret" aria-hidden="true" /> : null}
    </div>
  );
}

export default AiResponse;
