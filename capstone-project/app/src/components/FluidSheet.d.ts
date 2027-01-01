import type { FC, ReactNode } from "react";

export interface FluidSheetProps {
  visible: boolean;
  onClose: () => void;
  ariaLabel?: string;
  maxWidth?: number;
  variant?: "sheet" | "centered";
  children: ReactNode;
}

export declare const FluidSheet: FC<FluidSheetProps>;
export default FluidSheet;
