"""Curated NIDS Sentinel navigation & detection knowledge base stored in ChromaDB."""

from __future__ import annotations

from pathlib import Path
from typing import Any

ASSISTANT_DATA_DIR = Path(__file__).resolve().parent.parent / "data"
CHROMA_DIR = ASSISTANT_DATA_DIR / "assistant_chroma"
COLLECTION_NAME = "nids_sentinel_guide"

# Concise, factual software navigation & triage docs (indexed locally in ChromaDB).
NIDS_DOCS: list[dict[str, str]] = [
    {
        "id": "nav-live-monitor",
        "title": "Live Monitor Tab",
        "text": (
            "Live Monitor (home route /) shows real-time packet inspection. "
            "Top row holds 4 KPI cards: Traffic Checked (white hero card), Active Threats, "
            "Flagged IPs, and Model Confidence. Below are the Throughput Chart, "
            "Live Capture Controls (pause/resume NICs or toggle Demo Sandbox), "
            "Attack Breakdown, and the live alert feed. Click any alert row to open "
            "its detail sheet with plain-English explanation and Contain Host action."
        ),
    },
    {
        "id": "nav-alert-history",
        "title": "Alert History & CSV Export",
        "text": (
            "Open Alert History (/alerts) from the top navigation bar (or bottom tab bar on mobile). "
            "You can search by IP or attack type, filter by severity (ALL, CRITICAL, HIGH, MEDIUM, LOW), "
            "protocol (TCP, UDP, ICMP), or sensor ID, and sort by Newest, Confidence, or Severity. "
            "Click Export CSV to download a formula-safe spreadsheet report of alerts. "
            "Inside NDR Investigation & Containment Views, inspect Attack Stories (MITRE), "
            "Host Risk Profiles, Containment blocks, and Coverage & Audit."
        ),
    },
    {
        "id": "nav-how-it-works",
        "title": "How It Works & Rule Tuning",
        "text": (
            "Open How It Works (/architecture) to view the live 5-stage detection pipeline "
            "(Traffic Capture -> Traffic Summary -> Security & AI Check -> Risk Grader -> Final Action), "
            "model diagnostics and confusion matrix, Detection Rules threshold sliders, "
            "Allowlist exceptions, and dataset retraining. "
            "To suppress false positives for a trusted IP/port, add it to the Allowlist panel "
            "or adjust rule thresholds—changes apply live without restarting the server."
        ),
    },
    {
        "id": "feature-sandbox",
        "title": "Demo Sandbox & PCAP Replay",
        "text": (
            "On Live Monitor inside Live Capture Controls, toggle Demo Sandbox to safely "
            "simulate attacks (SYN Flood, Port Scan, ICMP Sweep, Brute Force, SQL Injection, "
            "Mixed Activity) without polluting real SQLite Alert History. "
            "If live capture is unavailable on Windows, install Npcap in WinPcap API-compatible mode, "
            "or upload a .pcap/.pcapng file via offline PCAP replay."
        ),
    },
    {
        "id": "feature-connect-device",
        "title": "Connect Remote Device (nids-sensor.exe)",
        "text": (
            "Click Connect Device inside Alert History -> NDR Investigation Views "
            "to download the standalone Windows sensor executable (nids-sensor.exe) "
            "and generate a scoped sensor API key so remote laptops or servers can "
            "stream packet telemetry into this workstation."
        ),
    },
    {
        "id": "feature-shortcuts",
        "title": "Keyboard Shortcuts & Command Palette",
        "text": (
            "Press Ctrl+K (or Cmd+K on macOS) or click Search in the top bar to open "
            "the Command Palette to jump between tabs, run quick actions, or open the helper. "
            "Use Arrow Left / Arrow Right while focused on top navigation tabs to switch views, "
            "and press Escape to dismiss any open sheet or modal."
        ),
    },
    {
        "id": "rules-detections",
        "title": "Detection Rules & What To Do",
        "text": (
            "SYN_FLOOD (CRITICAL, DoS): >50 unacknowledged TCP SYNs in 5s. Action: verify source IP, "
            "use Contain Host (15m) or rate-limit upstream firewall. "
            "SQLI_SIGNATURE (CRITICAL, R2L): matches SQL injection payloads (UNION SELECT, DROP TABLE, SLEEP()). "
            "Action: block offending IP, inspect web app logs, and enforce parameterized queries. "
            "BRUTE_FORCE (HIGH, R2L): >8 auth-port retries (21,22,23,445,3389,5900) or HTTP 401/403 bursts in 15s. "
            "Action: check failed logins, enable MFA/key auth, and contain repeat offenders. "
            "PORT_SCAN (HIGH, Probe): >15 distinct ports from one source in 10s. Action: verify if authorized scanner; "
            "if not, block or monitor closely. "
            "ICMP_SWEEP (MEDIUM, Probe): >12 distinct ping targets in 10s. Action: check LAN diagnostics or firewall ICMP."
        ),
    },
    {
        "id": "ui-colors",
        "title": "Severity Colors & Theme Guide",
        "text": (
            "The Obsidian UI uses restrained monochrome styling: "
            "White inverted KPI card highlights Traffic Checked. "
            "Champagne Brass (#E6C280) indicates AI Ready status, HIGH severity, and orbital indicators. "
            "Signal Crimson (#EF4444) is strictly reserved for CRITICAL threats, containment actions, and system faults. "
            "Medium alerts use neutral silver (#A3A3A3), and Low alerts use crisp white."
        ),
    },
    {
        "id": "assistant-pack",
        "title": "AI Helper Pack & Connectivity",
        "text": (
            "The Sentinel Helper orb uses the optional ~270 MB SmolLM2-360M-Instruct (.gguf) "
            "model pack downloaded from the NIDS Sentinel web download page. "
            "Once imported via the Helper modal (or placed in backend/data/models/), "
            "inference runs locally on-device while checking internet connectivity before answering. "
            "It only answers questions about NIDS Sentinel software navigation and your network logs."
        ),
    },
]


class KnowledgeStore:
    """ChromaDB-backed local retriever with automatic lexical fallback."""

    def __init__(self) -> None:
        self._client: Any = None
        self._collection: Any = None
        self._chroma_ok = False
        self._initialized = False

    def ensure_indexed(self) -> None:
        if self._initialized:
            return
        self._initialized = True
        try:
            import chromadb  # type: ignore

            CHROMA_DIR.mkdir(parents=True, exist_ok=True)
            self._client = chromadb.PersistentClient(path=str(CHROMA_DIR))
            self._collection = self._client.get_or_create_collection(
                name=COLLECTION_NAME,
                metadata={"hnsw:space": "cosine"},
            )
            existing = self._collection.count()
            if existing < len(NIDS_DOCS):
                self._collection.upsert(
                    ids=[d["id"] for d in NIDS_DOCS],
                    documents=[f"{d['title']}: {d['text']}" for d in NIDS_DOCS],
                    metadatas=[{"title": d["title"]} for d in NIDS_DOCS],
                )
            self._chroma_ok = True
        except Exception:
            self._chroma_ok = False

    @property
    def chromadb_available(self) -> bool:
        try:
            import chromadb  # noqa: F401

            return True
        except Exception:
            return False

    @property
    def docs_count(self) -> int:
        if self._chroma_ok and self._collection is not None:
            try:
                return int(self._collection.count())
            except Exception:
                pass
        return len(NIDS_DOCS)

    def search(self, query: str, top_k: int = 3) -> list[dict[str, str]]:
        self.ensure_indexed()
        if self._chroma_ok and self._collection is not None:
            try:
                res = self._collection.query(query_texts=[query], n_results=top_k)
                docs = (res.get("documents") or [[]])[0]
                metas = (res.get("metadatas") or [[]])[0]
                ids = (res.get("ids") or [[]])[0]
                results: list[dict[str, str]] = []
                for idx, doc_text in enumerate(docs):
                    title = (
                        metas[idx].get("title", "NIDS Guide")
                        if idx < len(metas) and isinstance(metas[idx], dict)
                        else "NIDS Guide"
                    )
                    doc_id = ids[idx] if idx < len(ids) else f"doc-{idx}"
                    results.append({"id": str(doc_id), "title": str(title), "text": str(doc_text)})
                if results:
                    return results
            except Exception:
                pass

        # Fast lexical fallback (no crash if embedding model cannot load)
        q_terms = {t for t in query.lower().replace("?", "").replace(".", "").split() if len(t) > 2}
        scored: list[tuple[int, dict[str, str]]] = []
        for doc in NIDS_DOCS:
            hay = f"{doc['title']} {doc['text']}".lower()
            score = sum(2 if t in doc["title"].lower() else 1 for t in q_terms if t in hay)
            scored.append((score, doc))
        scored.sort(key=lambda item: item[0], reverse=True)
        return [d for s, d in scored[:top_k] if s > 0] or NIDS_DOCS[:2]
