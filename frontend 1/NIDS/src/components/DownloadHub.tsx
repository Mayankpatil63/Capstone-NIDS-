import { useMemo, useState } from 'react';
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

type PlatformKey = 'full' | 'windows' | 'linux' | 'macos';

const SPRING = { type: 'spring' as const, stiffness: 360, damping: 36, mass: 0.9 };

const AI_MODEL_URL =
  'https://huggingface.co/bartowski/SmolLM2-360M-Instruct-GGUF/resolve/main/SmolLM2-360M-Instruct-Q4_K_M.gguf';

const TABS: { id: PlatformKey; label: string }[] = [
  { id: 'full', label: 'Complete App (.zip)' },
  { id: 'windows', label: 'Win Sensor (.zip)' },
  { id: 'linux', label: 'Linux Sensor' },
  { id: 'macos', label: 'macOS Sensor' },
];

export function DownloadHub({ manifest, assistantStatus }: DownloadHubProps) {
  const [platform, setPlatform] = useState<PlatformKey>('full');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [showChecksums, setShowChecksums] = useState(false);

  const copy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1600);
    } catch {
      // Clipboard may be blocked in non-HTTPS contexts
    }
  };

  const artifacts = useMemo(() => {
    const byId = new Map((manifest?.artifacts ?? []).map((a) => [a.id, a]));
    return {
      full: byId.get('full-app'),
      windows: byId.get('windows-sensor'),
      linux: byId.get('linux-sensor'),
      macos: byId.get('macos-sensor'),
    };
  }, [manifest]);

  const active = artifacts[platform];

  const details: Record<
    PlatformKey,
    {
      title: string;
      kindLabel: string;
      description: string;
      prereq: string;
      commands: { id: string; label: string; cmd: string }[];
      fallbackUrl: string;
      fallbackName: string;
      fallbackSize: string;
    }
  > = {
    full: {
      title: 'Complete NIDS Sentinel App',
      kindLabel: 'All-in-One: Web UI + FastAPI + ML/1D-CNN + Sensor',
      description:
        'Everything needed to run NIDS Sentinel on your PC: the compiled React/Expo dashboard (with Light/Dark mode), FastAPI backend, all trained models (Random Forest, Isolation Forest, PyTorch 1D-CNN), nids-sensor.exe, and 1-click startup scripts.',
      prereq:
        'Install Python and Npcap (Windows) or libpcap-dev (Linux) using the separate commands below, then run START-NIDS-SENTINEL.bat or ./START-NIDS-SENTINEL.sh.',
      commands: [
        {
          id: 'full-py-win',
          label: '1. Install Python 3.13 (Windows PowerShell)',
          cmd: 'winget install -e --id Python.Python.3.13',
        },
        {
          id: 'full-npcap-win',
          label: '2. Install Npcap driver (Windows PowerShell)',
          cmd: 'winget install -e --id Insecure.Npcap',
        },
        {
          id: 'full-linux-deps',
          label: 'Linux (Ubuntu/Debian) Python + libpcap',
          cmd: 'sudo apt-get update && sudo apt-get install -y python3 python3-venv python3-pip libpcap-dev',
        },
        {
          id: 'full-pip',
          label: '3. Install Python packages (optional manual)',
          cmd: 'pip install -r backend/requirements.txt --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu',
        },
        {
          id: 'full-start',
          label: '4. Launch full app (Windows / Linux & macOS)',
          cmd: '.\\START-NIDS-SENTINEL.bat   # Linux/macOS: sudo ./START-NIDS-SENTINEL.sh',
        },
      ],
      fallbackUrl: '/downloads/nids-sentinel-app.zip',
      fallbackName: 'nids-sentinel-app.zip',
      fallbackSize: '~30 MB',
    },
    windows: {
      title: 'Windows Remote Sensor (CLI Only)',
      kindLabel: 'Add-on forwarder for extra monitored laptops',
      description:
        'Slim 12.4 MB executable (inside a zip) with no UI or Python required. Use this only on secondary Windows PCs to forward live traffic to your main NIDS Sentinel host.',
      prereq:
        'Install Npcap in WinPcap API-compatible Mode and run PowerShell as Administrator. Allow inbound TCP port 8005 on the host firewall.',
      commands: [
        {
          id: 'win-npcap',
          label: '1. Install Npcap driver (PowerShell)',
          cmd: 'winget install -e --id Insecure.Npcap',
        },
        {
          id: 'win-run',
          label: '2. Run remote sensor (Admin PowerShell)',
          cmd: '.\\nids-sensor.exe --server http://<SERVER_IP>:8005 --sensor-id win-node-1 --api-key <KEY>',
        },
      ],
      fallbackUrl: '/downloads/nids-sensor-windows.zip',
      fallbackName: 'nids-sensor-windows.zip',
      fallbackSize: '12.23 MB',
    },
    linux: {
      title: 'Linux Remote Sensor Bundle',
      kindLabel: 'Portable source bundle + ELF builder',
      description:
        'Lightweight capture agent for Ubuntu, Debian, Fedora, Arch, and Kali servers forwarding live packets to your main NIDS Sentinel host.',
      prereq:
        'Python 3.10+ and libpcap-dev. Run with sudo, or grant raw-socket capabilities once via setcap.',
      commands: [
        {
          id: 'lin-deps',
          label: '1. Install Python + libpcap-dev',
          cmd: 'sudo apt-get update && sudo apt-get install -y python3 python3-venv python3-pip libpcap-dev',
        },
        {
          id: 'lin-setup',
          label: '2. Extract and run setup script',
          cmd: 'tar -xzf nids-sensor-linux.tar.gz && cd nids-sensor-linux && ./install-linux.sh',
        },
        {
          id: 'lin-cap',
          label: '3. Optional non-root capture capability',
          cmd: 'sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f .venv/bin/python3)',
        },
      ],
      fallbackUrl: '/downloads/nids-sensor-linux.tar.gz',
      fallbackName: 'nids-sensor-linux.tar.gz',
      fallbackSize: '20 KB',
    },
    macos: {
      title: 'macOS Remote Sensor Bundle',
      kindLabel: 'Portable source bundle + Mach-O builder',
      description:
        'Supports Apple Silicon (arm64) and Intel Macs using built-in libpcap to forward packets to your main NIDS Sentinel host.',
      prereq: 'macOS 12+, Python 3.10+, and sudo privileges for raw BPF packet capture.',
      commands: [
        {
          id: 'mac-py',
          label: '1. Install Python 3.13 (Homebrew)',
          cmd: 'brew install python@3.13',
        },
        {
          id: 'mac-setup',
          label: '2. Extract and run setup script',
          cmd: 'tar -xzf nids-sensor-macos.tar.gz && cd nids-sensor-macos && ./install-macos.sh',
        },
        {
          id: 'mac-run',
          label: '3. Start forwarding packets',
          cmd: 'sudo ./run-sensor.sh --server http://<SERVER_IP>:8005 --sensor-id mac-node-1 --api-key <KEY>',
        },
      ],
      fallbackUrl: '/downloads/nids-sensor-macos.tar.gz',
      fallbackName: 'nids-sensor-macos.tar.gz',
      fallbackSize: '20 KB',
    },
  };

  const info = details[platform];
  const dlUrl = active?.url ?? info.fallbackUrl;
  const dlName = active?.filename ?? info.fallbackName;
  const dlSize = active
    ? active.size_mb >= 1
      ? `${active.size_mb.toFixed(2)} MB`
      : `${Math.round(active.size_bytes / 1024)} KB`
    : info.fallbackSize;

  const packMeta = manifest?.ai_helper_pack;
  const packSize = assistantStatus?.model_size_mb
    ? `${assistantStatus.model_size_mb.toFixed(1)} MB`
    : packMeta?.size_mb
      ? `${packMeta.size_mb.toFixed(1)} MB`
      : '258.1 MB';

  const aiCurlWin = `curl.exe -L --create-dirs -o backend\\data\\models\\SmolLM2-360M-Instruct-Q4_K_M.gguf "${AI_MODEL_URL}"`;
  const aiCurlUnix = `curl -L --create-dirs -o backend/data/models/SmolLM2-360M-Instruct-Q4_K_M.gguf "${AI_MODEL_URL}"`;

  const checksumRows = (manifest?.artifacts ?? []).filter((a) => a.id !== 'web-dashboard');

  return (
    <div className="ns-download-grid">
      <SpotlightSurface className="ns-panel ns-download-main">
        <div className="ns-segmented" role="tablist" aria-label="Download bundle">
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
              <span className="ns-dl-size">{dlSize}</span>
            </div>

            <p className="ns-dl-desc">{info.description}</p>

            <div className="ns-dl-cta-row">
              <motion.a
                whileTap={{ scale: 0.98 }}
                href={dlUrl}
                download={dlName}
                className="ns-btn ns-btn-primary"
              >
                <Download size={15} />
                Get {dlName}
              </motion.a>
              {active?.sha256 ? (
                <button
                  type="button"
                  className="ns-btn ns-btn-secondary"
                  onClick={() => void copy(`sha-${platform}`, active.sha256)}
                >
                  {copiedId === `sha-${platform}` ? <Check size={14} /> : <Copy size={14} />}
                  {copiedId === `sha-${platform}` ? 'SHA-256 copied' : 'Copy SHA-256'}
                </button>
              ) : null}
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
          <button
            type="button"
            className="ns-link-btn"
            onClick={() => setShowChecksums((v) => !v)}
          >
            <FileArchive size={13} />
            {showChecksums ? 'Hide SHA-256 manifest' : 'Verify SHA-256 checksums'}
          </button>
          <a href="/downloads/SHA256SUMS.txt" download="SHA256SUMS.txt" className="ns-link-btn">
            SHA256SUMS.txt
          </a>
        </div>

        <AnimatePresence>
          {showChecksums && manifest ? (
            <motion.div
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: 'auto' }}
              exit={{ opacity: 0, height: 0 }}
              transition={{ duration: 0.2 }}
              className="ns-checksum-table-wrap"
            >
              <table className="ns-table ns-table-compact">
                <thead>
                  <tr>
                    <th>File</th>
                    <th>Size</th>
                    <th>SHA-256</th>
                  </tr>
                </thead>
                <tbody>
                  {checksumRows.map((item) => (
                    <tr key={item.id}>
                      <td className="ns-mono">{item.filename}</td>
                      <td className="ns-mono ns-tabular">
                        {item.size_mb >= 1
                          ? `${item.size_mb} MB`
                          : `${Math.round(item.size_bytes / 1024)} KB`}
                      </td>
                      <td className="ns-mono ns-hash">{item.sha256.slice(0, 20)}...</td>
                    </tr>
                  ))}
                  {manifest.ai_helper_pack.sha256 ? (
                    <tr>
                      <td className="ns-mono">{manifest.ai_helper_pack.filename}</td>
                      <td className="ns-mono ns-tabular">{manifest.ai_helper_pack.size_mb} MB</td>
                      <td className="ns-mono ns-hash">
                        {manifest.ai_helper_pack.sha256.slice(0, 20)}...
                      </td>
                    </tr>
                  ) : null}
                </tbody>
              </table>
            </motion.div>
          ) : null}
        </AnimatePresence>
      </SpotlightSurface>

      {/* Optional AI Helper Pack — Direct Hugging Face Download + CLI */}
      <SpotlightSurface as="aside" id="download-ai-pack" className="ns-panel ns-ai-pack-card">
        <div className="ns-ai-pack-head">
          <Cpu size={15} />
          <span>Optional add-on</span>
        </div>
        <h3>Local AI Helper Pack</h3>
        <p className="ns-dl-desc">
          Quantized <code>SmolLM2-360M-Instruct</code> model for on-device Q&amp;A over local
          docs and NIDS logs. Hosted on Hugging Face for fast, unrestricted downloads.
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
            <dt>Source</dt>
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
          Download helper pack ({packSize})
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

        <p className="ns-ai-pack-foot">
          Run the command inside the extracted <code>nids-sentinel-app/</code> folder. Core
          packet detection and dashboard work with or without this pack.
        </p>
      </SpotlightSurface>
    </div>
  );
}
