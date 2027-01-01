/**
 * InSpace Obsidian Monochrome Design Tokens.
 * Pitch-black void ground, ultra-clean matte charcoal surfaces,
 * sharp 4px architectural geometry, champagne brass accents (#E6C280),
 * and signal crimson (#EF4444) strictly reserved for critical threats and errors.
 */

export const SOC_COLORS = {
  bgCanvas: "#050505",
  bgSurface: "rgba(12, 12, 12, 0.86)",
  bgSurfaceSolid: "#0C0C0C",
  bgSurfaceGlass: "rgba(12, 12, 12, 0.86)",
  bgSurfaceElevated: "rgba(22, 22, 22, 0.92)",
  bgSurfaceHover: "rgba(26, 26, 26, 0.94)",
  bgNested: "rgba(18, 18, 18, 0.82)",
  bgModal: "#0A0A0A",

  // 1px specular hairline borders
  borderSubtle: "rgba(255, 255, 255, 0.12)",
  borderStrong: "rgba(255, 255, 255, 0.28)",
  borderSpecularTop: "rgba(255, 255, 255, 0.18)",
  borderModal: "rgba(255, 255, 255, 0.20)",
  borderModalTop: "rgba(255, 255, 255, 0.34)",
  borderActiveWhite: "rgba(255, 255, 255, 0.65)",
  borderActiveBrass: "rgba(230, 194, 128, 0.55)",
  borderActiveCrimson: "rgba(239, 68, 68, 0.58)",

  // Semantic border aliases kept pure monochrome/brass/crimson
  borderActiveCyan: "rgba(255, 255, 255, 0.65)",
  borderActiveEmerald: "rgba(230, 194, 128, 0.55)",
  borderActiveAmber: "rgba(230, 194, 128, 0.55)",

  // High-contrast monochrome ink hierarchy
  textPrimary: "#FFFFFF",
  textBody: "#E5E5E5",
  textSecondary: "#B3B3B3",
  textMuted: "#8A8A8A",
  inkInverted: "#050505",

  // Signature restrained accents (92% monochrome / brass / signal red)
  accentWhite: "#FFFFFF",
  accentBrass: "#E6C280",
  textBrass: "#F3D9A4",
  accentCrimson: "#EF4444",
  textCrimson: "#FCA5A5",

  // Legacy-named aliases remapped to InSpace Obsidian Monochrome
  accentCyan: "#FFFFFF",
  textCyan: "#FFFFFF",
  accentEmerald: "#E6C280",
  textEmerald: "#F3D9A4",
  accentAmber: "#E6C280",
  textAmber: "#F3D9A4",
  accentViolet: "#A3A3A3",
  textViolet: "#E5E5E5",
} as const;

export const SURFACE_CARD_STYLE = {
  backgroundColor: "rgba(12, 12, 12, 0.86)",
  borderColor: "rgba(255, 255, 255, 0.12)",
  borderTopColor: "rgba(255, 255, 255, 0.18)",
  borderRadius: 4,
} as const;

export const SURFACE_NESTED_STYLE = {
  backgroundColor: "rgba(18, 18, 18, 0.82)",
  borderColor: "rgba(255, 255, 255, 0.09)",
  borderRadius: 4,
} as const;

export const SURFACE_MODAL_STYLE = {
  backgroundColor: "#0A0A0A",
  borderColor: "rgba(255, 255, 255, 0.20)",
  borderTopColor: "rgba(255, 255, 255, 0.34)",
  borderRadius: 4,
} as const;

export const MODAL_BACKDROP_COLOR = "rgba(0, 0, 0, 0.84)";
