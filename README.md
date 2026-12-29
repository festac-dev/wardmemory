# Wardmemory

**A fraud team that remembers.** Five small agents share one memory, so a scam
one agent saw yesterday protects the person another agent helps today.

Built for **ContextCon: Remember Everything** (Yugabyte / Meko, HackerEarth),
fraud-detection theme. Deadline 17 January 2027, 11:59 PM PT.

## The problem

Scam messages rotate accounts, domains and wording. A checker that judges each
message alone misses the strongest signal: *this exact escrow domain / wallet /
handle already burned someone in an earlier case.* That signal only exists if
agents share memory — and share *why* they decided, not just the verdict.

## How it works

| Agent | Job |
|---|---|
| Intake | Normalises the message, extracts links and wallet addresses |
| Pattern | Deterministic scam-pattern checks — **the verdict authority** |
| Entity-Memory | Looks entities up in shared memory (the Meko datapack) |
| Verdict | Plain-language verdict + score, no model override |
| Auditor | Writes the full decision trace back to shared memory |

Patterns include the full **fake-escrow sequence** (devalued-token approach →
third-party escrow link → forged payment proof → release-fee demand, flagged
only as a sequence), send-first, seed-phrase requests, guaranteed returns,
impersonation, urgency pressure and job-task scams.

## Shared memory: Meko

Production memory is a **Meko Context Engine datapack** (YugabyteDB), reached
through the single MCP endpoint. Every agent reads and writes the same
datapack: entity sightings, verdicts and decision traces.

```bash
export MEKO_API_KEY="mko_tkn_..."      # from cloud.mekodata.ai → Settings → API Keys
export MEKO_DATAPACK_ID="<datapack>"   # your Wardmemory datapack
python3 wardmemory.py
```

Without a key it runs on a local demo memory with the identical contract, so
anyone can run the demo offline. The demo shows the point in 3 cases: case 2
is caught partly because case 1's trace is already in shared memory.

## Run it

```bash
python3 wardmemory.py                 # 3-case demo
python3 wardmemory.py "your suspicious message here"
python3 -m pytest tests/ -q           # 5 tests
```

No dependencies. Python 3.10+.

## Honest limits

Deterministic patterns catch known shapes, not novel ones; a clean result is
"no pattern found", never "safe". Entity memory is only as good as cases
already seen. This is a hackathon build, not a consumer safety product yet.

## License

MIT. Synthetic demo data only — no real user messages, wallets or keys.
