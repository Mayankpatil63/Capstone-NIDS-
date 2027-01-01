# NIDS Sentinel — SaaS Landing Page, Auth Portal & Web Console

Separate React 19 + Vite 6 frontend serving:
1. **Landing Page (`/`)**: Obsidian monochrome SaaS overview, live telemetry snapshot, interactive signal-filter demo, honest NSL-KDD vs KDDTest+ benchmark chart, and real deployment guide.
2. **Download Hub (`/#downloads` & `/#download-ai-pack`)**:
   - `downloads/nids-sensor.exe` — Native Windows x64 binary (12.39 MB, embedded icon, Npcap checks)
   - `downloads/nids-sensor-linux.tar.gz` — Portable Linux bundle (`install-linux.sh`, `run-sensor.sh`, `build-native-binary.sh`)
   - `downloads/nids-sensor-macos.tar.gz` — Portable macOS bundle (`install-macos.sh`, `run-sensor.sh`, `build-native-binary.sh`)
   - `downloads/nids-sentinel-dashboard-web.zip` — Self-hostable compiled SOC web dashboard
   - Optional AI Helper Pack (`SmolLM2-360M-Instruct-Q4_K_M.gguf`, 258.1 MB) streamed directly from `GET http://localhost:8005/api/assistant/download-pack`
   - `downloads/SHA256SUMS.txt` & `downloads/manifest.json`
3. **Auth Portal (`Sign in` / `Create account`)**: Wired to `POST /api/auth/login`, `POST /api/auth/register`, and `GET /api/auth/me` on the FastAPI backend (`:8005`).
4. **Built-in Web Console (`/#console`)**: Preserved workspace console (`src/ConsoleApp.tsx`) with direct handoff to the full Expo SOC Command Center (`:8081`).

## Run Locally

```bash
npm install
npm run dev
```

Open `http://localhost:5173`. Ensure `python capstone-project/run_local.py` is running for live metrics, auth, and AI Helper Pack download.

## Environment Variables (Optional)

- `VITE_API_URL` (default: `http://localhost:8005`)
- `VITE_DASHBOARD_URL` (default: `http://localhost:8081`)

## Build Production Assets

```bash
npm run build
```

Output lands in `dist/` (including `dist/downloads/`).
