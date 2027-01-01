import React from "react";
import { Text, View } from "react-native";
import Svg, { Circle, Rect } from "react-native-svg";

export interface NidsSentinelLogoProps {
  variant?: "mark" | "lockup" | "hero";
  tone?: "obsidian" | "ivory" | "inverted";
  size?: number;
  subtitle?: string;
  showStatusDot?: boolean;
  statusActive?: boolean;
}

/**
 * NIDS Sentinel brand mark ("Eclipse Aperture").
 * Minimal precision ring with a clean upper-right breach gap and a solid
 * champagne brass center node. Crisp from 16px favicon to 512px icon.
 */
export function NidsSentinelLogo({
  variant = "lockup",
  tone = "obsidian",
  size,
  subtitle = "Security",
  showStatusDot = true,
  statusActive = true,
}: NidsSentinelLogoProps) {
  const iconSize = size ?? (variant === "hero" ? 56 : variant === "mark" ? 32 : 30);

  const isInverted = tone === "inverted";
  const isIvory = tone === "ivory";

  const frameBg = isInverted ? "#FFFFFF" : isIvory ? "#F5F5F4" : "#0A0A0A";
  const frameStroke = isInverted
    ? "rgba(5,5,5,0.20)"
    : isIvory
      ? "rgba(5,5,5,0.16)"
      : "rgba(255,255,255,0.18)";
  const ringStroke = isInverted ? "#050505" : isIvory ? "#0C0C0C" : "#FFFFFF";
  const centerFill = showStatusDot ? (statusActive ? "#E6C280" : "#525252") : "#E6C280";
  const wordColor = isInverted ? "#050505" : isIvory ? "#0C0C0C" : "#FFFFFF";
  const subColor = isInverted ? "rgba(5,5,5,0.58)" : "#8A8A8A";

  const mark = (
    <View style={{ width: iconSize, height: iconSize, position: "relative" }}>
      <Svg width={iconSize} height={iconSize} viewBox="0 0 100 100">
        <Rect
          x="2"
          y="2"
          width="96"
          height="96"
          rx="22"
          fill={frameBg}
          stroke={frameStroke}
          strokeWidth="2"
        />
        <Circle
          cx="50"
          cy="50"
          r="28"
          fill="none"
          stroke={ringStroke}
          strokeWidth="11.5"
          strokeDasharray="154 22"
          transform="rotate(-32 50 50)"
        />
        <Circle cx="50" cy="50" r="7.2" fill={centerFill} />
      </Svg>
    </View>
  );

  if (variant === "mark") {
    return mark;
  }

  return (
    <View className="flex-row items-center gap-2.5">
      {mark}
      <View>
        <Text
          className="font-display font-bold"
          style={{
            color: wordColor,
            fontSize: variant === "hero" ? 24 : 15,
            letterSpacing: variant === "hero" ? -0.8 : -0.35,
            lineHeight: variant === "hero" ? 26 : 17,
          }}
        >
          NIDS Sentinel
        </Text>
        {subtitle ? (
          <Text
            className="font-mono text-[9px] font-semibold uppercase"
            style={{ color: subColor, letterSpacing: 1.2, marginTop: 1 }}
          >
            {subtitle}
          </Text>
        ) : null}
      </View>
    </View>
  );
}

export default NidsSentinelLogo;
