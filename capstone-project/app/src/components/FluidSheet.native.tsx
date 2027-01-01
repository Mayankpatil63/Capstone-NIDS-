import React from "react";
import { Modal, Pressable, View } from "react-native";

export interface FluidSheetProps {
  visible: boolean;
  onClose: () => void;
  ariaLabel?: string;
  maxWidth?: number;
  variant?: "sheet" | "centered";
  children: React.ReactNode;
}

export function FluidSheet({
  visible,
  onClose,
  ariaLabel = "Panel",
  maxWidth = 680,
  children,
}: FluidSheetProps) {
  return (
    <Modal visible={visible} transparent animationType="slide" onRequestClose={onClose}>
      <View
        className="flex-1 items-center justify-end sm:justify-center sm:p-5"
        style={{ backgroundColor: "rgba(0, 0, 0, 0.84)" }}
        accessibilityViewIsModal
        accessibilityLabel={ariaLabel}
      >
        <Pressable onPress={onClose} className="absolute inset-0" />
        <View
          style={{
            width: "100%",
            maxWidth,
            maxHeight: "88%",
            backgroundColor: "#0A0A0A",
            borderColor: "rgba(255, 255, 255, 0.20)",
            borderTopColor: "rgba(255, 255, 255, 0.34)",
            borderWidth: 1,
            borderRadius: 4,
            overflow: "hidden",
          }}
        >
          {children}
        </View>
      </View>
    </Modal>
  );
}

export default FluidSheet;
