import React, { useRef } from "react";
import { ScrollView } from "react-native";

export interface AiConversationProps {
  children: React.ReactNode;
  contentKey?: string | number;
  maxHeight?: number;
}

export function AiConversation({ children, maxHeight = 360 }: AiConversationProps) {
  const ref = useRef<ScrollView | null>(null);
  return (
    <ScrollView
      ref={ref}
      style={{ maxHeight }}
      contentContainerStyle={{ padding: 16, gap: 12 }}
      onContentSizeChange={() => ref.current?.scrollToEnd({ animated: true })}
    >
      {children}
    </ScrollView>
  );
}

export default AiConversation;
