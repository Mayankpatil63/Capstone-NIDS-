import React from "react";
import { View } from "react-native";
import Svg, { Circle, Rect } from "react-native-svg";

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

export function AiOrbFace({
  pose = "idle",
  size = 32,
  statusDotColor,
}: AiOrbFaceProps) {
  const strokeColor =
    pose === "blocked" ? "#EF4444" : pose === "thinking" || pose === "speaking" ? "#E6C280" : "rgba(255,255,255,0.45)";
  const eyeColor = pose === "blocked" ? "#FCA5A5" : pose === "done" ? "#E6C280" : "#FFFFFF";

  return (
    <View style={{ width: size, height: size, position: "relative" }}>
      <Svg width={size} height={size} viewBox="0 0 100 100">
        <Circle cx="50" cy="50" r="46" fill="#0C0C0C" stroke={strokeColor} strokeWidth="4" />
        <Rect x="32" y="34" width="10" height="28" rx="5" fill={eyeColor} />
        <Rect x="58" y="34" width="10" height="28" rx="5" fill={eyeColor} />
      </Svg>
      {statusDotColor ? (
        <View
          style={{
            position: "absolute",
            right: -1,
            bottom: -1,
            width: 8,
            height: 8,
            borderRadius: 99,
            backgroundColor: statusDotColor,
            borderWidth: 1.5,
            borderColor: "#050505",
          }}
        />
      ) : null}
    </View>
  );
}

export default AiOrbFace;
