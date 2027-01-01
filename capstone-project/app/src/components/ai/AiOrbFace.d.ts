import type { FC } from "react";

export type OrbPose =
  | "idle"
  | "listening"
  | "thinking"
  | "speaking"
  | "paused"
  | "review"
  | "done"
  | "blocked";

export interface AiOrbFaceProps {
  pose?: OrbPose;
  size?: number;
  gaze?: boolean;
  showCue?: boolean;
  statusDotColor?: string;
  ariaLabel?: string;
}

export const AiOrbFace: FC<AiOrbFaceProps>;
export default AiOrbFace;
