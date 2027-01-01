import type { FC, ReactNode } from "react";

export interface AiConversationProps {
  children: ReactNode;
  contentKey?: string | number;
  maxHeight?: number;
}

export const AiConversation: FC<AiConversationProps>;
export default AiConversation;
