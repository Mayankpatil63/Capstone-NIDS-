import {
  CircleExclamationPoint,
  Info,
  OctagonExclamationPoint,
  TriangleExclamationPoint,
} from "lucide-react-native";
import type { ComponentType } from "react";
import type { Severity } from "@/types/nids";

export interface SeverityVisual {
  label: Severity;
  accent: string;
  text: string;
  bg: string;
  border: string;
  icon: ComponentType<{ size?: number; color?: string }>;
}

export const SEVERITY_ORDER: Severity[] = [
  "CRITICAL",
  "HIGH",
  "MEDIUM",
  "LOW",
];

export const SEVERITY_CONFIG: Record<Severity, SeverityVisual> = {
  CRITICAL: {
    label: "CRITICAL",
    accent: "#EF4444",
    text: "#FCA5A5",
    bg: "rgba(239, 68, 68, 0.14)",
    border: "rgba(239, 68, 68, 0.48)",
    icon: OctagonExclamationPoint,
  },
  HIGH: {
    label: "HIGH",
    accent: "#E6C280",
    text: "#F3D9A4",
    bg: "rgba(230, 194, 128, 0.14)",
    border: "rgba(230, 194, 128, 0.48)",
    icon: TriangleExclamationPoint,
  },
  MEDIUM: {
    label: "MEDIUM",
    accent: "#A3A3A3",
    text: "#E5E5E5",
    bg: "rgba(255, 255, 255, 0.08)",
    border: "rgba(255, 255, 255, 0.24)",
    icon: CircleExclamationPoint,
  },
  LOW: {
    label: "LOW",
    accent: "#FFFFFF",
    text: "#FFFFFF",
    bg: "rgba(255, 255, 255, 0.06)",
    border: "rgba(255, 255, 255, 0.20)",
    icon: Info,
  },
};

export function getSeverityVisual(severity: string): SeverityVisual {
  if (severity in SEVERITY_CONFIG) {
    return SEVERITY_CONFIG[severity as Severity];
  }
  return SEVERITY_CONFIG.LOW;
}
