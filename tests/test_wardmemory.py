import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
from wardmemory import FraudTeam, LocalMemory, DEMO_CASES

def test_fake_escrow_sequence_flagged():
    c = FraudTeam(LocalMemory()).check(DEMO_CASES[0])
    assert c.verdict.startswith("SCAM")
    assert any(h["pattern"] == "fake-escrow" and h.get("sequence") for h in c.hits)

def test_shared_memory_reuse_across_agents():
    team = FraudTeam(LocalMemory())
    first = team.check(DEMO_CASES[0])
    second = team.check(DEMO_CASES[1])  # same escrow domain, new message
    assert first.memory_hits == []
    assert len(second.memory_hits) >= 1  # inherited from case 1 via shared memory
    assert second.score > 40

def test_benign_message_not_flagged():
    c = FraudTeam(LocalMemory()).check(DEMO_CASES[2])
    assert c.score < 10 and "NO PATTERN" in c.verdict

def test_seed_phrase_and_send_first():
    c = FraudTeam(LocalMemory()).check("Send the USDT first and share your seed phrase to verify")
    assert c.verdict.startswith("SCAM")

def test_decision_trace_written():
    mem = LocalMemory()
    FraudTeam(mem).check(DEMO_CASES[0])
    assert mem.rows and mem.rows[0]["kind"] == "decision-trace"
    assert "fake-escrow" in mem.rows[0]["text"]
