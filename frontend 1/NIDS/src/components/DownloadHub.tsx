import { useMemo, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { Check, Copy, Cpu, Download, FileArchive, Terminal } from 'lucide-react';
import { SpotlightSurface } from './SpotlightSurface';
import {
  getAiPackDownloadUrl,
  type AssistantPackStatus,
  type BundleManifest,
} from '../lib/saasApi';

interface DownloadHubProps {
  manifest: BundleManifest | null;
  assistantStatus: AssistantPackStatus | null;
}

type PlatformKey = 'windows' | 'linux' | 'macos';

const SPRING = { type: 'spring' as const, stiffness: 360, damping: 36, mass: 0.9 };

const TABS: { id: PlatformKey; label: string }[] = [
  { id: 'windows', label: 'Windows (.zip)' },
  { id: 'linux', label: 'Linux (.tar.gz)' },
  { id: 'macos', label: 'macOS (.tar.gz)' },
];

export function DownloadHub({ manifest, assistantStatus }: DownloadHubProps) {
  const [platform, setPlatform] = useState<PlatformKey>('windows');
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
      installAllCmd: string;
      installAllNote: string;
      command: string;
      secondaryCmd?: { label: string; cmd: string };
      fallbackUrl: string;
      fallbackName: string;
      fallbackSize: string;
    }
  > = {
    windows: {
      title: 'Windows Remote Sensor',
      kindLabel: 'Native x64 executable',
      description:
        'Single-file binary with embedded icon and Npcap startup checks. No Python or Git required on the monitored PC.',
      prereq:
        'Install Npcap in WinPcap API-compatible Mode and run PowerShell as Administrator. Allow inbound TCP port 8005 on the host firewall.',
      installAllCmd:
        'winget install -e --id Python.Python.3.13; winget install -e --id Insecure.Npcap; pip install -r capstone-project/backend/requirements.txt --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu',
      installAllNote:
        'Installs Python 3.13, Npcap, FastAPI, Scapy, ML/1D-CNN, and CPU AI helper packages in one go (skip Python if using only nids-sensor.exe).',
      command:
        '.\\nids-sensor.exe --server http://<SERVER_IP>:8005 --sensor-id win-node-1 --api-key <KEY>',
      fallbackUrl: '/downloads/nids-sensor-windows.zip',
      fallbackName: 'nids-sensor-windows.zip',
      fallbackSize: '12.23 MB',
    },
    linux: {
      title: 'Linux Sensor Bundle',
      kindLabel: 'Portable source bundle + ELF builder',
      description:
        'Self-contained archive with Scapy capture modules, venv setup, and a one-command native ELF binary builder for Ubuntu, Debian, Fedora, Arch, and Kali.',
      prereq:
        'Python 3.10+ and libpcap-dev. Run with sudo, or grant raw-socket capabilities once via setcap.',
      installAllCmd:
        'sudo apt-get update && sudo apt-get install -y python3 python3-venv python3-pip libpcap-dev && python3 -m venv .venv && source .venv/bin/activate && pip install --upgrade pip && pip install -r capstone-project/backend/requirements.txt',
      installAllNote:
        'Installs Python, venv, libpcap-dev, Scapy, FastAPI, ML/1D-CNN, and local AI packages in one command (Ubuntu/Debian).',
      command:
        'tar -xzf nids-sensor-linux.tar.gz && cd nids-sensor-linux && ./install-linux.sh',
      secondaryCmd: {
        label: 'Grant non-root capture capability',
        cmd: 'sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f .venv/bin/python3)',
      },
      fallbackUrl: '/downloads/nids-sensor-linux.tar.gz',
      fallbackName: 'nids-sensor-linux.tar.gz',
      fallbackSize: '20 KB',
    },
    macos: {
      title: 'macOS Sensor Bundle',
      kindLabel: 'Portable source bundle + Mach-O builder',
      description:
        'Supports Apple Silicon (arm64) and Intel Macs using built-in libpcap. Includes venv setup and a one-command native Mach-O build script.',
      prereq: 'macOS 12+, Python 3.10+, and sudo privileges for raw BPF packet capture.',
      installAllCmd:
        'brew install python@3.13 && python3 -m venv .venv && source .venv/bin/activate && pip install --upgrade pip && pip install -r capstone-project/backend/requirements.txt',
      installAllNote:
        'Installs Python 3.13 and all backend, Scapy, ML/1D-CNN, and AI helper requirements in one command (macOS ships libpcap built-in).',
      command:
        'tar -xzf nids-sensor-macos.tar.gz && cd nids-sensor-macos && ./install-macos.sh',
      secondaryCmd: {
        label: 'Start forwarding packets',
        cmd: 'sudo ./run-sensor.sh --server http://<SERVER_IP>:8005 --sensor-id mac-node-1 --api-key <KEY>',
      },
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
  const packAvailable = Boolean(assistantStatus?.model_installed || packMeta?.available);
  const packSize = assistantStatus?.model_size_mb
    ? `${assistantStatus.model_size_mb.toFixed(1)} MB`
    : packMeta?.size_mb
      ? `${packMeta.size_mb.toFixed(1)} MB`
      : '258.1 MB';

  const checksumRows = (manifest?.artifacts ?? []).filter((a) => a.id !== 'web-dashboard');

  return (
    <div className="ns-download-grid">
      <SpotlightSurface className="ns-panel ns-download-main">
        <div className="ns-segmented" role="tablist" aria-label="Target operating system">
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

            <div className="ns-code-block">
              <div className="ns-code-head">
                <span className="ns-code-label">
                  <Terminal size={12} />
                  Quick start (sensor)
                </span>
                <button
                  type="button"
                  className="ns-copy-inline"
                  onClick={() => void copy(`cmd-${platform}`, info.command)}
                >
                  {copiedId === `cmd-${platform}` ? <Check size={12} /> : <Copy size={12} />}
                  {copiedId === `cmd-${platform}` ? 'Copied' : 'Copy'}
                </button>
              </div>
              <code>{info.command}</code>
            </div>

            <div className="ns-code-block ns-code-block-muted">
              <div className="ns-code-head">
                <span className="ns-code-label">
                  <Terminal size={12} />
                  Install Python + all requirements (one command)
                </span>
                <button
                  type="button"
                  className="ns-copy-inline"
                  onClick={() => void copy(`deps-${platform}`, info.installAllCmd)}
                >
                  {copiedId === `deps-${platform}` ? <Check size={12} /> : <Copy size={12} />}
                  {copiedId === `deps-${platform}` ? 'Copied' : 'Copy'}
                </button>
              </div>
              <code>{info.installAllCmd}</code>
            </div>
            <p className="ns-dl-note ns-dl-note-tight">{info.installAllNote}</p>

            {info.secondaryCmd ? (
              <div className="ns-code-block ns-code-block-muted">
                <div className="ns-code-head">
                  <span className="ns-code-label">{info.secondaryCmd.label}</span>
                  <button
                    type="button"
                    className="ns-copy-inline"
                    onClick={() => void copy(`cmd2-${platform}`, info.secondaryCmd!.cmd)}
                  >
                    {copiedId === `cmd2-${platform}` ? <Check size={12} /> : <Copy size={12} />}
                    {copiedId === `cmd2-${platform}` ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <code>{info.secondaryCmd.cmd}</code>
              </div>
            ) : null}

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

      {/* Optional AI Helper Pack */}
      <SpotlightSurface as="aside" id="download-ai-pack" className="ns-panel ns-ai-pack-card">
        <div className="ns-ai-pack-head">
          <Cpu size={15} />
          <span>Optional add-on</span>
        </div>
        <h3>Local AI Helper Pack</h3>
        <p className="ns-dl-desc">
          Quantized <code>SmolLM2-360M-Instruct</code> model with local ChromaDB documentation.
          Answers software and log questions without training on your data or writing code.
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
            <dt>Server status</dt>
            <dd>{packAvailable ? 'Installed on host' : 'Not detected'}</dd>
          </div>
          <div>
            <dt>Execution</dt>
            <dd>On-device CPU</dd>
          </div>
        </dl>

        {packAvailable ? (
          <motion.a
            whileTap={{ scale: 0.98 }}
            href={getAiPackDownloadUrl()}
            download="SmolLM2-360M-Instruct-Q4_K_M.gguf"
            className="ns-btn ns-btn-signal ns-btn-full"
          >
            <Download size={14} />
            Get helper pack ({packSize})
          </motion.a>
        ) : (
          <p className="ns-dl-note">
            Place the GGUF file in <code>backend/data/models/</code> on your host to enable direct
            downloads.
          </p>
        )}

        <p className="ns-ai-pack-foot">
          Import the downloaded <code>.gguf</code> file once inside the desktop app. Core packet
          detection runs with or without this pack.
        </p>
      </SpotlightSurface>
    </div>
  );
}
