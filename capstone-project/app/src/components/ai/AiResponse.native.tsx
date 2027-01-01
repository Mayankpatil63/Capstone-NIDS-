import React from "react";
import { Text } from "react-native";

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

export function AiResponse({ text, tone = "default" }: AiResponseProps) {
  const color =
    tone === "blocked" ? "#FCA5A5" : tone === "brass" ? "#F3D9A4" : "#E5E5E5";
  return (
    <Text style={{ color, fontSize: 13, lineHeight: 20 }}>
      {text}
    </Text>
  );
}

export default AiResponse;
