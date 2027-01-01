import type { FC } from "react";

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

export const AiResponse: FC<AiResponseProps>;
export default AiResponse;
