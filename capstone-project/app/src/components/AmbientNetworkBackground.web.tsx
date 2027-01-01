import React from "react";

/**
 * 5-Layer Eclipse Atmospheric Backdrop (100% offline SVG + CSS, zero GPU overhead).
 * Layer 1: .soc-bg-root (#050505)
 * Layer 2: .soc-eclipse-glow (dual radial white + champagne brass)
 * Layer 3: .soc-orbit-svg (1440x900 viewBox eclipse sphere, concentric rings, hairline arc, #E6C280 dots)
 * Layer 4: .soc-bg-vignette (72% edge dark)
 * Layer 5: .soc-bg-topline (1px brass crest)
 */
export default function AmbientNetworkBackground() {
  return (
    <div className="soc-bg-root" aria-hidden="true">
      <div className="soc-eclipse-glow" />

      <svg
        className="soc-orbit-svg"
        viewBox="0 0 1440 900"
        preserveAspectRatio="xMidYMid slice"
        xmlns="http://www.w3.org/2000/svg"
      >
        <defs>
          <radialGradient id="socEclipseCore" cx="50%" cy="46%" r="54%">
            <stop offset="0%" stopColor="#141414" stopOpacity="0.92" />
            <stop offset="68%" stopColor="#070707" stopOpacity="0.96" />
            <stop offset="100%" stopColor="#050505" stopOpacity="0" />
          </radialGradient>

          <linearGradient id="socRimLight" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.34" />
            <stop offset="32%" stopColor="#FFFFFF" stopOpacity="0.12" />
            <stop offset="68%" stopColor="#E6C280" stopOpacity="0.22" />
            <stop offset="100%" stopColor="#FFFFFF" stopOpacity="0.02" />
          </linearGradient>

          <linearGradient id="socHairlineArc" x1="0%" y1="100%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0" />
            <stop offset="45%" stopColor="#FFFFFF" stopOpacity="0.16" />
            <stop offset="76%" stopColor="#E6C280" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#FFFFFF" stopOpacity="0.04" />
          </linearGradient>

          <linearGradient id="socRingFade" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.10" />
            <stop offset="50%" stopColor="#FFFFFF" stopOpacity="0.04" />
            <stop offset="100%" stopColor="#FFFFFF" stopOpacity="0.01" />
          </linearGradient>
        </defs>

        {/* Primary eclipse sphere anchored upper-right */}
        <circle cx="1110" cy="210" r="340" fill="url(#socEclipseCore)" />
        <circle
          cx="1110"
          cy="210"
          r="340"
          fill="none"
          stroke="url(#socRimLight)"
          strokeWidth="1.25"
        />

        {/* Concentric orbital rings */}
        <circle
          cx="1110"
          cy="210"
          r="465"
          fill="none"
          stroke="url(#socRingFade)"
          strokeWidth="0.9"
          strokeDasharray="2 7"
        />
        <circle
          cx="1110"
          cy="210"
          r="620"
          fill="none"
          stroke="url(#socHairlineArc)"
          strokeWidth="0.85"
        />
        <circle
          cx="1110"
          cy="210"
          r="810"
          fill="none"
          stroke="rgba(255,255,255,0.045)"
          strokeWidth="0.75"
        />

        {/* Secondary subtle lower-left counter-arc */}
        <circle
          cx="120"
          cy="860"
          r="410"
          fill="none"
          stroke="rgba(255,255,255,0.045)"
          strokeWidth="0.85"
        />

        {/* Architectural hairline cross-ticks */}
        <line x1="1110" y1="538" x2="1110" y2="562" stroke="rgba(255,255,255,0.12)" strokeWidth="0.9" />
        <line x1="770" y1="210" x2="746" y2="210" stroke="rgba(255,255,255,0.12)" strokeWidth="0.9" />
        <line x1="48" y1="140" x2="76" y2="140" stroke="rgba(255,255,255,0.08)" strokeWidth="0.8" />
        <line x1="62" y1="126" x2="62" y2="154" stroke="rgba(255,255,255,0.08)" strokeWidth="0.8" />

        {/* Signature champagne brass orbital nodes (#E6C280) */}
        <circle cx="806" cy="364" r="3.4" fill="#E6C280" fillOpacity="0.88" />
        <circle cx="806" cy="364" r="9" fill="none" stroke="#E6C280" strokeOpacity="0.24" strokeWidth="0.9" />
        <circle cx="1296" cy="494" r="2.2" fill="#E6C280" fillOpacity="0.62" />
        <circle cx="496" cy="148" r="2.0" fill="#FFFFFF" fillOpacity="0.34" />
        <circle cx="386" cy="542" r="2.6" fill="#E6C280" fillOpacity="0.52" />
      </svg>

      <div className="soc-bg-vignette" />
      <div className="soc-bg-topline" />
    </div>
  );
}
