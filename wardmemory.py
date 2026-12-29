#!/usr/bin/env python3
"""Wardmemory — a shared-memory fraud team for ContextCon.

Five small agents share one memory (a Meko datapack in production,
a local store for offline demo/tests):

  Intake   -> normalises the suspicious message, extracts entities
  Pattern  -> deterministic scam-pattern checks (the verdict authority)
  Entity   -> looks up shared memory: has this wallet/link/handle
              appeared in an earlier case another agent handled?
  Verdict  -> combines pattern score + shared-memory hits into a
              plain-language verdict with a decision trace
  Auditor  -> writes the trace back to shared memory so the next
              agent inherits *why*, not just *what*

Deterministic rules decide. No model can override a verdict.
"""
import json, os, re, sys, urllib.request
from dataclasses import dataclass, field, asdict

MEKO_URL = os.environ.get("MEKO_MCP_URL", "https://mcp.mekodata.ai/mcp")

# ---------------- shared memory backends ----------------
class LocalMemory:
    """Offline stand-in with the same contract as the Meko datapack."""
    name = "local-demo-memory"
    def __init__(self): self.rows = []
    def add(self, kind, text, meta=None):
        self.rows.append({"kind": kind, "text": text, "meta": meta or {}})
        return {"stored": True, "backend": self.name}
    def search(self, needle):
        n = needle.lower()
        return [r for r in self.rows if n in r["text"].lower()]

class MekoMemory:
    """Real Meko Context Engine client (MCP over HTTPS, JSON-RPC).

    Set MEKO_API_KEY (mko_tkn_...) and MEKO_DATAPACK_ID. Every agent
    reads/writes the same datapack, which is the shared memory.
    """
    name = "meko-datapack"
    def __init__(self, api_key=None, datapack_id=None, url=MEKO_URL):
        self.key = api_key or os.environ.get("MEKO_API_KEY", "")
        self.datapack = datapack_id or os.environ.get("MEKO_DATAPACK_ID", "")
        self.url = url
        if not self.key:
            raise ValueError("MEKO_API_KEY not set")
    def _call(self, tool, arguments):
        if self.datapack:
            arguments = {**arguments, "datapack_id": self.datapack}
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": tool, "arguments": arguments}}).encode()
        req = urllib.request.Request(self.url, data=body, headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.key}",
            "User-Agent": "wardmemory/1.0"})
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read())
    def add(self, kind, text, meta=None):
        return self._call("add_memory", {"content": f"[wardmemory:{kind}] {text}",
                                         "metadata": meta or {}})
    def search(self, needle):
        out = self._call("search_memory", {"query": needle})
        return out.get("result", {}).get("content", []) if isinstance(out, dict) else []

def default_memory():
    if os.environ.get("MEKO_API_KEY"):
        return MekoMemory()
    return LocalMemory()

# ---------------- deterministic patterns ----------------
PATTERNS = [
    ("fake-escrow", 40, [
        r"escrow", r"release fee|unlock fee|clearance fee",
        r"payment (proof|receipt|screenshot)|paid,? (check|see) (the )?(proof|screenshot)",
        r"token (is )?(down|devalued|worthless|lost value)|your token dropped"]),
    ("send-first", 35, [r"send (the )?(crypto|usdt|eth|btc|money) first",
                        r"pay (a )?(small )?(fee|deposit) (first|to (unlock|release|claim))"]),
    ("seed-phrase", 50, [r"seed phrase|recovery phrase|private key|12 words|24 words"]),
    ("guaranteed-return", 25, [r"guaranteed (profit|return)|double your|100% (profit|return)|risk[- ]free"]),
    ("urgency-pressure", 15, [r"act now|expires? in|only \d+ (spots|slots)|hurry|immediately"]),
    ("impersonation", 25, [r"official (support|admin|team).{0,40}(dm|message|contact)",
                           r"verify your (wallet|account) (here|now|at)"]),
    ("job-task-scam", 30, [r"earn .{0,30}(per day|daily).{0,60}(task|like|review)",
                           r"pay .{0,20}to (start|join|activate).{0,30}(job|task|work)"]),
]
URL_RE = re.compile(r"https?://[^\s)]+|(?:[a-z0-9-]+\.)+(?:com|io|xyz|top|click|site|online|app|link|live|finance|exchange)\b", re.I)
WALLET_RE = re.compile(r"0x[a-fA-F0-9]{40}|bc1[a-z0-9]{20,}|T[a-zA-Z0-9]{33}")

@dataclass
class Trace:
    agent: str; action: str; detail: str

@dataclass
class Case:
    text: str
    entities: list = field(default_factory=list)
    hits: list = field(default_factory=list)
    memory_hits: list = field(default_factory=list)
    score: int = 0
    verdict: str = "UNCHECKED"
    trace: list = field(default_factory=list)

# ---------------- agents ----------------
class IntakeAgent:
    name = "intake"
    def run(self, case):
        case.entities = sorted(set(URL_RE.findall(case.text) + WALLET_RE.findall(case.text)))
        case.trace.append(Trace(self.name, "extract-entities",
                                f"{len(case.entities)} entities: {case.entities}"))
        return case

class PatternAgent:
    name = "pattern"
    def run(self, case):
        low = case.text.lower()
        for name, weight, regexes in PATTERNS:
            matched = [r for r in regexes if re.search(r, low)]
            # fake-escrow is a sequence: need escrow + at least 2 more legs
            if name == "fake-escrow":
                if len(matched) >= 3:
                    case.hits.append({"pattern": name, "weight": weight,
                                      "legs": len(matched), "sequence": True})
                    case.score += weight
                continue
            if matched:
                case.hits.append({"pattern": name, "weight": weight, "legs": len(matched)})
                case.score += weight
        case.trace.append(Trace(self.name, "deterministic-checks",
                                f"hits={[h['pattern'] for h in case.hits]} score={case.score}"))
        return case

class EntityAgent:
    """The shared-memory step: reuse what other agents already learned."""
    name = "entity-memory"
    def __init__(self, memory): self.memory = memory
    def run(self, case):
        for e in case.entities:
            found = self.memory.search(e)
            for row in found:
                case.memory_hits.append({"entity": e, "prior": row.get("text", str(row))[:160]})
        if case.memory_hits:
            case.score += 20
        case.trace.append(Trace(self.name, "shared-memory-lookup",
                                f"{len(case.memory_hits)} prior sightings via {self.memory.name}"))
        return case

class VerdictAgent:
    name = "verdict"
    def run(self, case):
        case.verdict = ("SCAM — do not pay" if case.score >= 40 else
                        "HIGH RISK — verify independently" if case.score >= 25 else
                        "CAUTION — weak signals" if case.score >= 10 else
                        "NO PATTERN FOUND — still verify the sender")
        case.trace.append(Trace(self.name, "verdict", f"{case.verdict} (score {case.score})"))
        return case

class AuditorAgent:
    name = "auditor"
    def __init__(self, memory): self.memory = memory
    def run(self, case):
        summary = (f"verdict={case.verdict} score={case.score} "
                   f"patterns={[h['pattern'] for h in case.hits]} entities={case.entities}")
        self.memory.add("decision-trace", summary,
                        {"trace": [asdict(t) for t in case.trace]})
        case.trace.append(Trace(self.name, "write-decision-trace",
                                f"stored to {self.memory.name} for the next agent"))
        return case

class FraudTeam:
    def __init__(self, memory=None):
        self.memory = memory or default_memory()
        self.agents = [IntakeAgent(), PatternAgent(), EntityAgent(self.memory),
                       VerdictAgent(), AuditorAgent(self.memory)]
    def check(self, text):
        case = Case(text=text)
        for agent in self.agents:
            case = agent.run(case)
        return case

def render(case):
    lines = [f"VERDICT: {case.verdict}  (score {case.score})",
             f"Patterns: {', '.join(h['pattern'] for h in case.hits) or 'none'}",
             f"Entities: {', '.join(case.entities) or 'none'}",
             f"Shared-memory prior sightings: {len(case.memory_hits)}", "",
             "Decision trace (shared with every agent):"]
    lines += [f"  [{t.agent}] {t.action}: {t.detail}" for t in case.trace]
    return "\n".join(lines)

DEMO_CASES = [
    "Your token dropped in value so we moved the deal to our escrow partner. "
    "Open secure-escrow-release.top, I already paid, check the payment proof screenshot, "
    "then pay the small release fee to unlock your funds. Wallet 0x1234567890abcdef1234567890abcdef12345678",
    "Same escrow desk again: secure-escrow-release.top says pay the release fee, "
    "payment proof attached, your token is down. Act now.",
    "Hi, this is the community mod. The meetup moved to Saturday 4pm, same venue. See you there.",
]

if __name__ == "__main__":
    team = FraudTeam()
    texts = DEMO_CASES if len(sys.argv) < 2 else [" ".join(sys.argv[1:])]
    for i, text in enumerate(texts, 1):
        print(f"\n=== CASE {i} ===\nINPUT: {text}\n")
        print(render(team.check(text)))
