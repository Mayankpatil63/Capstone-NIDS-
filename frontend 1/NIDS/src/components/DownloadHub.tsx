import { useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { Check, Copy, Cpu, Download, FileArchive, Terminal } from 'lucide-react';
import { SpotlightSurface } from './SpotlightSurface';
import {
  type AssistantPackStatus,
  type BundleManifest,
} from '../lib/saasApi';

interface DownloadHubProps {
  manifest: BundleManifest | null;
  assistantStatus: AssistantPackStatus | null;
}

type PlatformKey = 'windows' | 'macos' | 'linux';

const SPRING = { type: 'spring' as const, stiffness: 360, damping: 36, mass: 0.9 };

const RELEASE_BASE =
  'https://github.com/Mayankpatil63/Capstone-NIDS-/releases/download/v1.0.0';

const AI_MODEL_URL =
  'https://huggingface.co/bartowski/SmolLM2-360M-Instruct-GGUF/resolve/main/SmolLM2-360M-Instruct-Q4_K_M.gguf';

const TABS: { id: PlatformKey; label: string }[] = [
  { id: 'windows', label: 'Windows (.exe)' },
  { id: 'macos', label: 'macOS (.dmg)' },
  { id: 'linux', label: 'Linux (.AppImage)' },
];

export function DownloadHub({ manifest: _manifest, assistantStatus }: DownloadHubProps) {
  const [platform, setPlatform] = useState<PlatformKey>('windows');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const copy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1600);
    } catch {
      // Clipboard may be blocked in non-HTTPS contexts
    }
  };

  const details: Record<
    PlatformKey,
    {
      title: string;
      kindLabel: string;
      filename: string;
      url: string;
      sizeLabel: string;
      description: string;
      prereq: string;
      commands: { id: string; label: string; cmd: string }[];
    }
  > = {
    windows: {
      title: 'NIDS Sentinel for Windows',
      kindLabel: 'All-in-One Installer (.exe) + AI Helper Pack',
      filename: 'NIDS-Sentinel-Setup.exe',
      url: `${RELEASE_BASE}/NIDS-Sentinel-Setup.exe`,
      sizeLabel: '~290 MB',
      description:
        'Single Windows setup executable containing the compiled Web Dashboard UI (Light/Dark mode), FastAPI backend, all trained ML/1D-CNN models, nids-sensor.exe, the 258 MB SmolLM2 AI Helper Pack, and a Desktop shortcut creator.',
      prereq:
        'Install Python 3.13 and Npcap (in WinPcap API-compatible Mode) using the commands below, then run NIDS-Sentinel-Setup.exe.',
      commands: [
        {
          id: 'win-py',
          label: '1. Install Python 3.13 (PowerShell)',
          cmd: 'winget install -e --id Python.Python.3.13',
        },
        {
          id: 'win-npcap',
          label: '2. Install Npcap capture driver (PowerShell)',
          cmd: 'winget install -e --id Insecure.Npcap',
        },
        {
          id: 'win-pip',
          label: '3. Manual pip requirements (auto-runs on first launch)',
          cmd: 'pip install -r backend/requirements.txt --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu',
        },
      ],
    },
    macos: {
      title: 'NIDS Sentinel for macOS',
      kindLabel: 'Disk Image (.dmg) containing NIDS Sentinel.app + AI Helper Pack',
      filename: 'NIDS-Sentinel-macOS.dmg',
      url: `${RELEASE_BASE}/NIDS-Sentinel-macOS.dmg`,
      sizeLabel: '~290 MB',
      description:
        'Standard macOS disk image containing NIDS Sentinel.app with the compiled Web Dashboard UI, FastAPI backend, trained ML/1D-CNN models, and the 258 MB SmolLM2 AI Helper Pack bundled inside Contents/Resources/app/.',
      prereq:
        'macOS 12+ (built-in libpcap), Python 3.10+, and administrator password when prompted for raw packet capture.',
      commands: [
        {
          id: 'mac-py',
          label: '1. Install Python 3.13 (Homebrew)',
          cmd: 'brew install python@3.13',
        },
        {
          id: 'mac-open',
          label: '2. Open app after dragging to Applications',
          cmd: 'xattr -dr com.apple.quarantine "/Applications/NIDS Sentinel.app" && open "/Applications/NIDS Sentinel.app"',
        },
      ],
    },
    linux: {
      title: 'NIDS Sentinel for Linux',
      kindLabel: 'Self-Contained .AppImage + AI Helper Pack (x86_64)',
      filename: 'NIDS-Sentinel-Linux-x86_64.AppImage',
      url: `${RELEASE_BASE}/NIDS-Sentinel-Linux-x86_64.AppImage`,
      sizeLabel: '~290 MB',
      description:
        'Single executable AppImage bundling the compiled Web Dashboard UI, FastAPI backend, trained ML/1D-CNN models, and the 258 MB SmolLM2 AI Helper Pack. Installs cleanly to ~/.local/share/nids-sentinel on first launch.',
      prereq:
        'Install Python 3, venv, and libpcap-dev, then mark the AppImage executable and run it.',
      commands: [
        {
          id: 'lin-deps',
          label: '1. Install Python + libpcap-dev (Ubuntu/Debian)',
          cmd: 'sudo apt-get update && sudo apt-get install -y python3 python3-venv python3-pip libpcap-dev libfuse2',
        },
        {
          id: 'lin-run',
          label: '2. Make executable and launch AppImage',
          cmd: 'chmod +x NIDS-Sentinel-Linux-x86_64.AppImage && ./NIDS-Sentinel-Linux-x86_64.AppImage',
        },
        {
          id: 'lin-cap',
          label: '3. Optional non-root capture capability',
          cmd: 'sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f ~/.local/share/nids-sentinel/.venv/bin/python3)',
        },
      ],
    },
  };

  const info = details[platform];
  const packSize = assistantStatus?.model_size_mb
    ? `${assistantStatus.model_size_mb.toFixed(1)} MB`
    : '258.1 MB';

  const aiCurlWin = `curl.exe -L --create-dirs -o backend\\data\\models\\SmolLM2-360M-Instruct-Q4_K_M.gguf "${AI_MODEL_URL}"`;
  const aiCurlUnix = `curl -L --create-dirs -o backend/data/models/SmolLM2-360M-Instruct-Q4_K_M.gguf "${AI_MODEL_URL}"`;

  return (
    <div className="ns-download-grid">
      <SpotlightSurface className="ns-panel ns-download-main">
        <div className="ns-segmented" role="tablist" aria-label="Choose operating system">
          {TABS.map((t) => {
            const isSelected = platform === t.id;
            return (
              <button
                key={t.id}
                type="button"
                role="tab"
                aria-selected={isSelected}
                onClick={() => setPlatform(t.id)}
                className={`ns-segmented-btn ${isSelected ? 'is-active' : ''}`}
              >
                {isSelected ? (
                  <motion.span
                    layoutId="dl-os-pill"
                    className="ns-segmented-pill"
                    transition={SPRING}
                  />
                ) : null}
                <span className="ns-segmented-label">{t.label}</span>
              </button>
            );
          })}
        </div>

        <AnimatePresence mode="wait">
          <motion.div
            key={platform}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -6 }}
            transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
            className="ns-dl-body"
          >
            <div className="ns-dl-title-row">
              <div>
                <h3>{info.title}</h3>
                <p className="ns-dl-kind">{info.kindLabel}</p>
              </div>
              <span className="ns-dl-size">{info.sizeLabel}</span>
            </div>

            <p className="ns-dl-desc">{info.description}</p>

            <div className="ns-dl-cta-row">
              <motion.a
                whileTap={{ scale: 0.98 }}
                href={info.url}
                className="ns-btn ns-btn-primary"
              >
                <Download size={15} />
                Download {info.filename}
              </motion.a>
              <a
                href="https://github.com/Mayankpatil63/Capstone-NIDS-/releases/tag/v1.0.0"
                target="_blank"
                rel="noreferrer"
                className="ns-btn ns-btn-secondary"
              >
                Release notes
              </a>
            </div>

            {info.commands.map((c, idx) => (
              <div
                key={c.id}
                className={`ns-code-block ${idx > 0 ? 'ns-code-block-muted' : ''}`}
              >
                <div className="ns-code-head">
                  <span className="ns-code-label">
                    <Terminal size={12} />
                    {c.label}
                  </span>
                  <button
                    type="button"
                    className="ns-copy-inline"
                    onClick={() => void copy(c.id, c.cmd)}
                  >
                    {copiedId === c.id ? <Check size={12} /> : <Copy size={12} />}
                    {copiedId === c.id ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <code>{c.cmd}</code>
              </div>
            ))}

            <p className="ns-dl-note">
              <strong>Requirement:</strong> {info.prereq}
            </p>
          </motion.div>
        </AnimatePresence>

        <div className="ns-checksum-bar">
          <a
            href={`${RELEASE_BASE}/SHA256SUMS.txt`}
            target="_blank"
            rel="noreferrer"
            className="ns-link-btn"
          >
            <FileArchive size={13} />
            Verify SHA256SUMS.txt (GitHub Release)
          </a>
        </div>
      </SpotlightSurface>

      {/* Standalone AI Helper Pack Mirror */}
      <SpotlightSurface as="aside" id="download-ai-pack" className="ns-panel ns-ai-pack-card">
        <div className="ns-ai-pack-head">
          <Cpu size={15} />
          <span>Included in installers</span>
        </div>
        <h3>Local AI Helper Pack</h3>
        <p className="ns-dl-desc">
          The quantized <code>SmolLM2-360M-Instruct</code> model is bundled directly inside the
          Windows <code>.exe</code>, macOS <code>.dmg</code>, and Linux <code>.AppImage</code>.
          Download it standalone below if you ever need to replace it.
        </p>

        <dl className="ns-pack-specs">
          <div>
            <dt>Model file</dt>
            <dd>SmolLM2-360M-Q4_K_M.gguf</dd>
          </div>
          <div>
            <dt>Download size</dt>
            <dd>{packSize}</dd>
          </div>
          <div>
            <dt>Mirror</dt>
            <dd>Hugging Face CDN</dd>
          </div>
          <div>
            <dt>Execution</dt>
            <dd>On-device CPU</dd>
          </div>
        </dl>

        <motion.a
          whileTap={{ scale: 0.98 }}
          href={AI_MODEL_URL}
          target="_blank"
          rel="noreferrer"
          className="ns-btn ns-btn-signal ns-btn-full"
        >
          <Download size={14} />
          Get helper model ({packSize})
        </motion.a>

        <div className="ns-code-block ns-code-block-muted">
          <div className="ns-code-head">
            <span className="ns-code-label">
              <Terminal size={12} />
              Windows command
            </span>
            <button
              type="button"
              className="ns-copy-inline"
              onClick={() => void copy('ai-win', aiCurlWin)}
            >
              {copiedId === 'ai-win' ? <Check size={12} /> : <Copy size={12} />}
              {copiedId === 'ai-win' ? 'Copied' : 'Copy'}
            </button>
          </div>
          <code>{aiCurlWin}</code>
        </div>

        <div className="ns-code-block ns-code-block-muted">
          <div className="ns-code-head">
            <span className="ns-code-label">
              <Terminal size={12} />
              Linux / macOS command
            </span>
            <button
              type="button"
              className="ns-copy-inline"
              onClick={() => void copy('ai-unix', aiCurlUnix)}
            >
              {copiedId === 'ai-unix' ? <Check size={12} /> : <Copy size={12} />}
              {copiedId === 'ai-unix' ? 'Copied' : 'Copy'}
            </button>
          </div>
          <code>{aiCurlUnix}</code>
        </div>
      </SpotlightSurface>
    </div>
  );
}
