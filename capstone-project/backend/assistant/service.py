"""Lightweight local NIDS Sentinel helper service (SmolLM2 GGUF + ChromaDB + internet gate)."""

from __future__ import annotations

import asyncio
import re
import socket
import threading
import time
from pathlib import Path
from typing import Any

from backend.assistant.knowledge import ASSISTANT_DATA_DIR, KnowledgeStore
from backend.storage.database import list_allowlist_rules, list_blocked_hosts, query_alerts

MODELS_DIR = ASSISTANT_DATA_DIR / "models"
DEFAULT_MODEL_FILENAME = "SmolLM2-360M-Instruct-Q4_K_M.gguf"

REFUSAL_MESSAGE = (
    "I can't write code or answer unrelated questions—I only help you navigate NIDS Sentinel "
    "and understand your network logs."
)
OFFLINE_MESSAGE = (
    "No internet connection detected. Connect to the internet to ask the Sentinel Helper."
)
MISSING_PACK_MESSAGE = (
    "AI Helper Pack not installed (~270 MB). Download the SmolLM2-360M-Instruct (.gguf) "
    "add-on from the NIDS Sentinel web page, then click Import .gguf inside this helper."
)


def map_display_progress(raw_pct: float) -> int:
    """User-specified stepped progress mapping: 25-50% -> 10%, >50-75%+ -> 15%, 100% -> 100%."""
    if raw_pct >= 100.0:
        return 100
    if raw_pct > 50.0:
        return 15
    if raw_pct >= 25.0:
        return 10
    return 0


_CODE_REQUEST_PATTERNS = re.compile(
    r"\b(write|generate|create|give me|make|code|program|script|function|snippet)\b.{0,30}"
    r"\b(c code|c\+\+|cpp|python|java|javascript|typescript|react|html|css|bash|powershell|"
    r"php|rust|golang|go code|assembly|c#|csharp|sql query|binary search|linked list|fibonacci|"
    r"sorting|palindrome|hello world|calculator|game|bot|app|website|algorithm)\b",
    re.IGNORECASE,
)

_GREETING_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (
        re.compile(r"^\s*(hi|hello|hey|heyy|hii|yo|hola|namaste|sup|good\s+(morning|afternoon|evening))\b[\s!.,?]*$", re.IGNORECASE),
        "greeting",
        "Hey! I'm the Sentinel Helper. Ask me where to find anything in NIDS Sentinel, or ask what your latest network logs mean.",
    ),
    (
        re.compile(r"\b(how are you|how r u|how's it going|what's up|whats up)\b", re.IGNORECASE),
        "greeting",
        "All systems ready. Ask me how to navigate NIDS Sentinel or check what your recent alerts mean.",
    ),
    (
        re.compile(r"\b(who are you|what can you do|what do you do|introduce yourself)\b", re.IGNORECASE),
        "greeting",
        "I'm the NIDS Sentinel Helper. I show you where features live (Live Monitor, Alert History, CSV Export, Rules, Allowlist, Demo Sandbox) and explain what your current logs mean.",
    ),
    (
        re.compile(r"^\s*(thanks|thank you|thank u|thx|ty|appreciate it|great|awesome|nice|cool|ok|okay|got it|sounds good)\b[\s!.,]*$", re.IGNORECASE),
        "greeting",
        "Anytime! Let me know if you need help navigating NIDS Sentinel or checking an alert.",
    ),
    (
        re.compile(r"^\s*(bye|goodbye|see you|see ya|good night|gn|take care|later)\b[\s!.,]*$", re.IGNORECASE),
        "greeting",
        "See you later. Stay safe—click the orb anytime you need help with NIDS Sentinel.",
    ),
]


def match_social_intent(question: str) -> tuple[str, str] | None:
    """Handle natural greetings, gestures, thanks, and sign-offs warmly."""
    q = question.strip()
    for pattern, status, reply in _GREETING_PATTERNS:
        if pattern.search(q):
            return status, reply
    return None

# Strict NIDS software / navigation / log scope keywords
_IN_SCOPE_TERMS = {
    "nids", "sentinel", "alert", "alerts", "log", "logs", "packet", "packets",
    "traffic", "threat", "threats", "attack", "attacks", "scan", "port", "ports",
    "syn", "flood", "brute", "sqli", "sql", "injection", "icmp", "sweep", "dos",
    "probe", "r2l", "u2r", "anomaly", "ip", "ips", "host", "hosts", "sensor",
    "exe", "download", "connect", "device", "allowlist", "whitelist", "block",
    "blocked", "contain", "containment", "unblock", "rule", "rules", "threshold",
    "thresholds", "tune", "tuning", "false", "positive", "mitre", "incident",
    "incidents", "story", "stories", "sandbox", "demo", "pcap", "capture", "nic",
    "wifi", "ethernet", "npcap", "live", "monitor", "history", "architecture",
    "how", "works", "tab", "tabs", "page", "button", "where", "find", "navigate",
    "open", "menu", "search", "palette", "shortcut", "shortcuts", "ctrl", "cmd",
    "export", "csv", "report", "posture", "audit", "selftest", "coverage", "model",
    "models", "cnn", "forest", "retrain", "dataset", "accuracy", "confidence",
    "severity", "critical", "high", "medium", "low", "color", "colors", "brass",
    "dashboard", "chart", "throughput", "status", "offline", "degraded", "orb",
    "helper", "assistant", "pack", "gguf", "smollm", "software", "app", "ui",
    "what should i do", "what do", "explain", "summary", "latest", "recent",
    "flagged", "blocked", "risk", "profile", "security", "network", "firewall",
    "tcp", "udp", "ssh", "http", "https", "dns", "ftp", "rdp", "smb", "445", "22",
    "3389", "80", "443", "5900", "21", "23",
}

_OFF_TOPIC_PATTERNS = re.compile(
    r"\b(recipe|cook|pasta|pizza|cake|movie|song|lyric|poem|story about|joke|meme|"
    r"weather|forecast|football|cricket|basketball|nba|fifa|match score|"
    r"president|prime minister|capital of|history of rome|ww2|homework|"
    r"solve this math|integral|derivative|translate to spanish|horoscope|"
    r"girlfriend|boyfriend|dating|workout|diet|stock price|bitcoin price)\b",
    re.IGNORECASE,
)


def is_in_scope(question: str) -> bool:
    q = question.strip().lower()
    if len(q) < 2:
        return False
    if _CODE_REQUEST_PATTERNS.search(q):
        return False
    if _OFF_TOPIC_PATTERNS.search(q):
        return False
    # Check multi-word phrases first
    for phrase in ("what should i do", "what do", "how it works", "false positive"):
        if phrase in q:
            return True
    tokens = set(re.findall(r"[a-z0-9]+", q))
    if tokens & _IN_SCOPE_TERMS:
        return True
    # Allow brief generic navigation prompts ("help", "start", "guide")
    if tokens & {"help", "guide", "start", "tutorial", "overview", "meaning"}:
        return True
    return False


class AssistantService:
    def __init__(self) -> None:
        self.knowledge = KnowledgeStore()
        self._lock = threading.Lock()
        self._llm: Any = None
        self._loaded_model_path: str | None = None
        self._internet_cache: tuple[float, bool] = (0.0, False)

    def get_model_path(self) -> Path | None:
        MODELS_DIR.mkdir(parents=True, exist_ok=True)
        preferred = MODELS_DIR / DEFAULT_MODEL_FILENAME
        if preferred.is_file() and preferred.stat().st_size > 10_000_000:
            return preferred
        for candidate in sorted(MODELS_DIR.glob("*.gguf")):
            if candidate.is_file() and candidate.stat().st_size > 10_000_000:
                return candidate
        return None

    def invalidate_model(self) -> None:
        with self._lock:
            self._llm = None
            self._loaded_model_path = None

    def check_internet_online(self, timeout: float = 1.6, force: bool = False) -> bool:
        now = time.monotonic()
        cached_at, cached_val = self._internet_cache
        if not force and (now - cached_at) < 5.0:
            return cached_val
        online = False
        for host, port in (("1.1.1.1", 443), ("8.8.8.8", 443)):
            try:
                with socket.create_connection((host, port), timeout=timeout):
                    online = True
                    break
            except OSError:
                continue
        self._internet_cache = (now, online)
        return online

    def llama_cpp_available(self) -> bool:
        try:
            import llama_cpp  # noqa: F401

            return True
        except Exception:
            return False

    def get_status(self) -> dict[str, Any]:
        model_path = self.get_model_path()
        llama_ok = self.llama_cpp_available()
        chroma_ok = self.knowledge.chromadb_available
        online = self.check_internet_online()
        size_mb = round(model_path.stat().st_size / (1024 * 1024), 1) if model_path else 0.0
        return {
            "internet_online": online,
            "llama_cpp_installed": llama_ok,
            "chromadb_installed": chroma_ok,
            "model_installed": model_path is not None,
            "model_filename": model_path.name if model_path else DEFAULT_MODEL_FILENAME,
            "model_size_mb": size_mb,
            "models_dir": str(MODELS_DIR),
            "docs_indexed": self.knowledge.docs_count,
            "ready": bool(model_path is not None and online and llama_ok),
        }

    def _ensure_llm(self, model_path: Path) -> Any:
        with self._lock:
            if self._llm is not None and self._loaded_model_path == str(model_path):
                return self._llm
            from llama_cpp import Llama  # type: ignore

            self._llm = Llama(
                model_path=str(model_path),
                n_ctx=2048,
                n_threads=4,
                verbose=False,
            )
            self._loaded_model_path = str(model_path)
            return self._llm

    async def _build_live_log_summary(self, runtime: Any) -> tuple[str, bool]:
        """Read-only snapshot of live telemetry + recent SQLite alerts."""
        lines: list[str] = []
        has_alerts = False
        try:
            lines.append(
                f"Capture mode: {runtime.mode} | Scenario: {runtime.scenario} | "
                f"Models loaded: {bool(getattr(runtime.ml_engine, 'loaded', False))} | "
                f"Packets seen: {runtime.total_packets} | Total alerts: {runtime.total_alerts} | "
                f"Severity counts: {runtime.severity_counts}"
            )
            if runtime.fallback_reason:
                lines.append(f"Capture note: {runtime.fallback_reason}")
        except Exception:
            pass

        try:
            alerts, total = await query_alerts(limit=8, offset=0)
            if alerts:
                has_alerts = True
                lines.append(f"Latest {len(alerts)} of {total} stored alerts:")
                for a in alerts[:6]:
                    rule = a.get("rule_triggered") or a.get("attack_family") or "ALERT"
                    sev = a.get("severity") or "INFO"
                    src = a.get("src_ip") or "?"
                    dst = a.get("dst_ip") or "?"
                    action = a.get("recommended_action") or ""
                    status = a.get("status") or "new"
                    lines.append(
                        f"- [{sev}] {rule} {src}->{dst} (status={status})"
                        + (f" Action: {str(action)[:90]}" if action else "")
                    )
            else:
                lines.append("Stored alerts: none yet (network looks quiet or monitoring just started).")
        except Exception:
            lines.append("Stored alerts: unavailable right now.")

        try:
            allow_rules = await list_allowlist_rules()
            blocks = await list_blocked_hosts()
            lines.append(f"Allowlist rules: {len(allow_rules)} | Currently contained hosts: {len(blocks)}")
        except Exception:
            pass

        return "\n".join(lines), has_alerts

    def _run_llm(
        self,
        model_path: Path,
        question: str,
        docs: list[dict[str, str]],
        log_summary: str,
    ) -> str:
        llm = self._ensure_llm(model_path)
        context_parts = [f"[{i}] {d['text']}" for i, d in enumerate(docs, start=1)]
        context_parts.append(f"[{len(docs) + 1}] Live NIDS Log Snapshot:\n{log_summary}")
        context_block = "\n\n".join(context_parts)

        system_prompt = (
            "You are the NIDS Sentinel Helper assistant. "
            "Answer the user's question directly and concisely in 1 to 3 short plain-English sentences "
            "using ONLY the facts in Context. Name the exact tab or button to click, "
            "add [1] or [2] citations when relevant, and tell the user what to do."
        )

        resp = llm.create_chat_completion(
            messages=[
                {"role": "system", "content": system_prompt},
                {
                    "role": "user",
                    "content": f"Context:\n{context_block}\n\nQuestion: {question}",
                },
            ],
            max_tokens=160,
            temperature=0.2,
            stop=["</s>", "<|im_end|>"],
        )
        choices = resp.get("choices") or []
        if choices:
            content = (choices[0].get("message") or {}).get("content", "")
            text = str(content).strip()
            if text:
                return text
        return ""

    def _deterministic_fallback(
        self,
        question: str,
        docs: list[dict[str, str]],
        log_summary: str,
        has_alerts: bool,
    ) -> str:
        q = question.lower()
        live_idx = len(docs) + 1
        is_log_query = any(
            k in q for k in ("latest", "recent", "my alert", "my log", "what should i do", "flagged", "what happened")
        ) and not any(k in q for k in ("where", "export", "csv", "how do i"))
        if is_log_query:
            if has_alerts:
                lines = [ln for ln in log_summary.splitlines() if ln.startswith("- [") or ln.startswith("Latest ")]
                summary = " ".join(lines[:3]) if lines else log_summary
                return (
                    f"{summary} [{live_idx}]. "
                    "Open Alert History to inspect plain-English remediation steps or click Contain Host (15m) on high-risk IPs [1]."
                )
            return (
                f"There are no stored intrusion alerts yet [{live_idx}]. "
                "Open Live Monitor and toggle Demo Sandbox to test detections safely, "
                "or verify live NIC capture is active in Live Capture Controls [1]."
            )
        top = docs[0]["text"]
        return f"{top} [1]"

    async def ask(self, question: str, runtime: Any) -> dict[str, Any]:
        clean_q = question.strip()
        if not clean_q:
            return {
                "status": "out_of_scope",
                "answer": "Ask a short question about navigating NIDS Sentinel or checking your logs.",
                "citations": [],
            }

        # Requirement 1A: only answer if connected to the internet
        if not await asyncio.to_thread(self.check_internet_online, 1.8, True):
            return {
                "status": "offline",
                "answer": OFFLINE_MESSAGE,
                "citations": [],
            }

        # Requirement 5: require optional downloaded AI Helper Pack
        model_path = self.get_model_path()
        if model_path is None:
            return {
                "status": "missing_pack",
                "answer": MISSING_PACK_MESSAGE,
                "citations": [],
            }

        # Natural greetings / gestures / thanks / goodbyes
        social = match_social_intent(clean_q)
        if social is not None:
            st, reply = social
            return {
                "status": st,
                "answer": reply,
                "citations": [],
                "progress": 100,
            }

        # Requirement 4: strict NIDS-only scope (blocks code generation & off-topic)
        if not is_in_scope(clean_q):
            return {
                "status": "out_of_scope",
                "answer": REFUSAL_MESSAGE,
                "citations": [],
                "progress": 100,
            }

        docs = await asyncio.to_thread(self.knowledge.search, clean_q, 2)
        log_summary, has_alerts = await self._build_live_log_summary(runtime)

        citations = [
            {"id": d["id"], "index": i, "title": d["title"]}
            for i, d in enumerate(docs, start=1)
        ]
        citations.append(
            {
                "id": "live-logs",
                "index": len(docs) + 1,
                "title": "Live NIDS Log Snapshot",
            }
        )

        answer = ""
        engine = "fallback"
        if self.llama_cpp_available():
            try:
                answer = await asyncio.to_thread(
                    self._run_llm, model_path, clean_q, docs, log_summary
                )
                engine = "smollm2-360m-gguf"
            except Exception:
                answer = ""

        if not answer:
            answer = self._deterministic_fallback(clean_q, docs, log_summary, has_alerts)

        return {
            "status": "ok",
            "answer": answer,
            "citations": citations,
            "engine": engine,
            "progress": 100,
        }

    def _stream_llm_sync(
        self,
        model_path: Path,
        question: str,
        docs: list[dict[str, str]],
        log_summary: str,
    ):
        llm = self._ensure_llm(model_path)
        context_parts = [f"[{i}] {d['text']}" for i, d in enumerate(docs, start=1)]
        context_parts.append(f"[{len(docs) + 1}] Live NIDS Log Snapshot:\n{log_summary}")
        context_block = "\n\n".join(context_parts)
        system_prompt = (
            "You are the NIDS Sentinel Helper assistant. "
            "Answer the user's question directly and concisely in 1 to 3 short plain-English sentences "
            "using ONLY the facts in Context. Name the exact tab or button to click, "
            "add [1] or [2] citations when relevant, and tell the user what to do."
        )
        stream = llm.create_chat_completion(
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": f"Context:\n{context_block}\n\nQuestion: {question}"},
            ],
            max_tokens=160,
            temperature=0.2,
            stop=["</s>", "<|im_end|>"],
            stream=True,
        )
        for chunk in stream:
            choices = chunk.get("choices") or []
            if choices:
                delta = (choices[0].get("delta") or {}).get("content", "")
                if delta:
                    yield str(delta)

    async def ask_stream(self, question: str, runtime: Any):
        """Yield SSE event dicts with custom stepped progress (10% -> 15% -> 100%)."""
        clean_q = question.strip()
        yield {"type": "progress", "progress": map_display_progress(25), "raw_pct": 25, "stage": "Checking connection..."}

        if not await asyncio.to_thread(self.check_internet_online, 1.8, True):
            yield {
                "type": "done",
                "status": "offline",
                "answer": OFFLINE_MESSAGE,
                "citations": [],
                "progress": 100,
            }
            return

        model_path = self.get_model_path()
        if model_path is None:
            yield {
                "type": "done",
                "status": "missing_pack",
                "answer": MISSING_PACK_MESSAGE,
                "citations": [],
                "progress": 100,
            }
            return

        # Natural greetings / gestures / thanks / bye
        social = match_social_intent(clean_q)
        if social is not None:
            st, reply = social
            yield {"type": "progress", "progress": map_display_progress(60), "raw_pct": 60, "stage": "Replying..."}
            yield {"type": "done", "status": st, "answer": reply, "citations": [], "progress": 100}
            return

        if not is_in_scope(clean_q):
            yield {"type": "done", "status": "out_of_scope", "answer": REFUSAL_MESSAGE, "citations": [], "progress": 100}
            return

        # Stage 2: ChromaDB retrieval (25-50% raw -> 10% displayed)
        yield {"type": "progress", "progress": map_display_progress(40), "raw_pct": 40, "stage": "Searching guide..."}
        docs = await asyncio.to_thread(self.knowledge.search, clean_q, 2)

        # Stage 3: Live log snapshot (50-75% raw -> 15% displayed)
        yield {"type": "progress", "progress": map_display_progress(62), "raw_pct": 62, "stage": "Reading NIDS logs..."}
        log_summary, has_alerts = await self._build_live_log_summary(runtime)

        citations = [
            {"id": d["id"], "index": i, "title": d["title"]}
            for i, d in enumerate(docs, start=1)
        ]
        citations.append(
            {
                "id": "live-logs",
                "index": len(docs) + 1,
                "title": "Live NIDS Log Snapshot",
            }
        )

        # Stage 4: Stream SmolLM2 tokens (stays at 15% until 100% done)
        emitted_parts: list[str] = []
        engine = "fallback"
        if self.llama_cpp_available():
            try:
                queue: asyncio.Queue[str | None] = asyncio.Queue()
                loop = asyncio.get_running_loop()

                def producer() -> None:
                    try:
                        for token in self._stream_llm_sync(model_path, clean_q, docs, log_summary):
                            loop.call_soon_threadsafe(queue.put_nowait, token)
                    except Exception:
                        pass
                    finally:
                        loop.call_soon_threadsafe(queue.put_nowait, None)

                fut = loop.run_in_executor(None, producer)
                while True:
                    tok = await queue.get()
                    if tok is None:
                        break
                    emitted_parts.append(tok)
                    est_raw = min(95.0, 62.0 + len(emitted_parts) * 0.9)
                    yield {
                        "type": "delta",
                        "delta": tok,
                        "progress": map_display_progress(est_raw),
                        "raw_pct": round(est_raw, 1),
                    }
                await fut
                if emitted_parts:
                    engine = "smollm2-360m-gguf"
            except Exception:
                emitted_parts = []

        final_answer = "".join(emitted_parts).strip()
        if not final_answer:
            final_answer = self._deterministic_fallback(clean_q, docs, log_summary, has_alerts)

        yield {
            "type": "done",
            "status": "ok",
            "answer": final_answer,
            "citations": citations,
            "engine": engine,
            "progress": 100,
        }


assistant_service = AssistantService()
