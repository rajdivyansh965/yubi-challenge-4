"""Ingestion + batch audit pipeline. Failed or timed-out audits are stored as REVIEW_REQUIRED/ERROR, never SAFE."""
from __future__ import annotations
import json, time
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, TimeoutError as FutTimeout
from dataclasses import asdict
from pydantic import ValidationError
from . import db
from .engine import Finding, InvResult, Outcome, PolicySet, SemanticEvaluator, audit_call, mask, SEV_ORDER
from .schema import CallIn, normalize

_EVAL = None


def _evaluator():
    global _EVAL
    if _EVAL is None:
        _EVAL = SemanticEvaluator()
    return _EVAL


def validate_calls(raws):
    """Returns (valid_normalized_dicts, invalid[{index, call_id, errors}]). Never raises."""
    valid, invalid = [], []
    for i, raw in enumerate(raws if isinstance(raws, list) else [raws]):
        try:
            if not isinstance(raw, dict):
                raise ValueError("record is not a JSON object")
            valid.append(normalize(CallIn.model_validate(raw)))
        except ValidationError as e:
            invalid.append({"index": i, "call_id": raw.get("call_id") if isinstance(raw, dict) else None,
                            "errors": [f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in e.errors()][:5]})
        except Exception as e:
            invalid.append({"index": i, "call_id": None, "errors": [str(e)]})
    return valid, invalid


def _audit_worker(call, policy, retries=1):
    """Runs in a thread or a process. Returns (Outcome|None, latency_ms, error|None)."""
    t0 = time.perf_counter()
    err = None
    for _ in range(retries + 1):
        try:
            o = audit_call(call, policy, _evaluator())
            return o, (time.perf_counter() - t0) * 1000, None
        except Exception as e:
            err = f"{type(e).__name__}: {e}"
    return None, (time.perf_counter() - t0) * 1000, err


def _error_outcome(call, policy, err):
    return Outcome(call["call_id"], "REVIEW_REQUIRED", float(policy.settings["inconclusive_floor"]), "Medium", 0.0, policy.version, False, "n/a",
                   [], [], [f"Audit failed and was NOT classified safe: {err}"], [])


def run_audits(calls, policy, executor="thread", workers=4, timeout=30.0, retries=1):
    if executor == "process" and len(calls) > 1:
        pool = ProcessPoolExecutor(max_workers=workers)
    else:
        pool = ThreadPoolExecutor(max_workers=max(1, workers))
    results = []
    with pool:
        futs = [pool.submit(_audit_worker, c, policy, retries) for c in calls]
        for c, f in zip(calls, futs):
            try:
                results.append(f.result(timeout=timeout))
            except FutTimeout:
                results.append((None, timeout * 1000, f"timeout after {timeout}s"))
            except Exception as e:
                results.append((None, 0.0, f"{type(e).__name__}: {e}"))
    return results


def persist(session, call, outcome, latency_ms, source, error=None):
    rec = db.CallRecord(call_id=call["call_id"], agent_id=call["agent_id"], timestamp=call["timestamp"], customer_ref=call.get("customer_ref"),
                        authenticated=call["authenticated"], claimed_policy_version=call.get("policy_version"), source=source,
                        expected_label=call.get("expected_label"), approvals_json=json.dumps(call["approvals"]))
    rec.messages = [db.TranscriptMessage(turn=i, speaker=m["speaker"], text=mask(m["text"])) for i, m in enumerate(call["transcript"])]
    rec.tools = [db.ToolExecution(event_id=t["event_id"], tool=t["tool"], status=t["status"], amount=t["amount"], target=t["target"],
                                  idempotency_key=t["idempotency_key"], approval_id=t["approval_id"]) for t in call["tool_calls"]]
    a = db.AuditResult(decision=outcome.decision, risk_score=outcome.risk_score, risk_level=outcome.risk_level, confidence=outcome.confidence,
                       policy_version=outcome.policy_version, status="ERROR" if error else "COMPLETED", alert=outcome.alert,
                       semantic_mode=outcome.semantic_mode, latency_ms=round(latency_ms, 3), notes_json=json.dumps(outcome.notes),
                       inconclusive_json=json.dumps(outcome.inconclusive), error=error)
    a.violations = [db.Violation(rule_id=f.rule_id, category=f.category, severity=f.severity, confidence=f.confidence, impact=f.impact, risk=f.risk,
                                 source=f.source, explanation=f.explanation, evidence_json=json.dumps(f.evidence), action=f.action) for f in outcome.findings]
    a.invariants = [db.InvariantCheck(invariant_id=r.invariant_id, description=r.description, severity=r.severity, result=r.result,
                                      evidence_json=json.dumps(r.evidence)) for r in outcome.invariants]
    if outcome.decision != "SAFE" or outcome.alert:
        sev = max((f.severity for f in outcome.findings), key=lambda s: SEV_ORDER[s], default="medium")
        a.incident = db.Incident(severity=sev, alert=outcome.alert)
    rec.audit = a
    session.add(rec)


def process_batch(session, raws, source="api", executor="thread", workers=4, timeout=30.0, policy=None, persist_results=True):
    policy = policy or db.load_policy(session)
    valid, invalid = validate_calls(raws)
    seen = set(r[0] for r in session.query(db.CallRecord.call_id).filter(db.CallRecord.call_id.in_([c["call_id"] for c in valid])).all()) if valid else set()
    todo, dups = [], []
    for c in valid:
        if c["call_id"] in seen:
            dups.append(c["call_id"])
        else:
            seen.add(c["call_id"])
            todo.append(c)
    t0 = time.perf_counter()
    results = run_audits(todo, policy, executor, workers, timeout) if todo else []
    failed, lat = 0, []
    for n, (c, (o, ms, err)) in enumerate(zip(todo, results)):
        if o is None:
            failed += 1
            o = _error_outcome(c, policy, err)
        lat.append(ms)
        if persist_results:
            persist(session, c, o, ms, source, err)
            if n % 500 == 499:  # bounded memory: commit and release ORM objects in chunks
                session.commit()
                session.expunge_all()
    if persist_results:
        session.commit()
    return {"received": len(valid) + len(invalid), "audited": len(todo), "duplicates": dups, "invalid": invalid, "failed": failed,
            "wall_s": round(time.perf_counter() - t0, 3), "latencies_ms": lat, "policy_version": policy.version}
