from __future__ import annotations
import csv, io, json, os, re
from datetime import datetime
from typing import Optional
from fastapi import Body, Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import selectinload
from . import db
from .bench import estimate_for_daily, run_benchmark
from .dataset import generate
from .engine import CHECKS, DETECTOR_NAMES, INVARIANTS, PolicySet, SEV_ORDER, SemanticEvaluator
from .pipeline import process_batch

STATIC = os.path.join(os.path.dirname(__file__), "static")
MAX_UPLOAD = 20 * 1024 * 1024
STATUSES = ["Open", "Under Review", "Confirmed", "False Positive", "Resolved"]
DECISIONS = {"approve": "Confirmed", "confirm": "Confirmed", "reject": "False Positive", "false_positive": "False Positive", "comment": None}


def mask_ref(r):
    return None if not r else (r[:2] + "***" + r[-2:] if len(r) > 5 else "***")


class Review(BaseModel):
    reviewer: str
    decision: str
    comment: str = ""

class Patch(BaseModel):
    status: Optional[str] = None
    assignee: Optional[str] = None
    actor: str = "system"

class RuleIn(BaseModel):
    rule_id: str
    category: str
    description: str
    severity: str
    check: str
    threshold: Optional[float] = None
    enabled: bool = True
    impact: float = 0.5
    invariant: Optional[str] = None
    params: dict = {}

class RulePatch(BaseModel):
    description: Optional[str] = None
    severity: Optional[str] = None
    threshold: Optional[float] = None
    enabled: Optional[bool] = None
    impact: Optional[float] = None
    category: Optional[str] = None


def create_app(db_url: Optional[str] = None) -> FastAPI:
    SF = db.make_session_factory(db_url)
    with SF() as s:
        db.seed_policy_if_empty(s)
    app = FastAPI(title="VoxGuard AI", version="1.0")

    def get_s():
        s = SF()
        try:
            yield s
        finally:
            s.close()

    # ------------------------------------------------------------ helpers
    def summary(c: db.CallRecord):
        a = c.audit
        return dict(call_id=c.call_id, agent_id=c.agent_id, timestamp=c.timestamp.isoformat() + "Z", customer_ref=mask_ref(c.customer_ref), source=c.source,
                    authenticated=c.authenticated, decision=a.decision if a else None, risk_score=a.risk_score if a else None,
                    risk_level=a.risk_level if a else None, status=a.status if a else None, policy_version=a.policy_version if a else None,
                    alert=a.alert if a else False, violations=sorted({v.rule_id for v in a.violations}) if a else [],
                    categories=sorted({v.category for v in a.violations}) if a else [],
                    incident_status=a.incident.status if a and a.incident else None, expected_label=c.expected_label)

    def detail(c: db.CallRecord):
        a = c.audit
        d = summary(c)
        d.update(claimed_policy_version=c.claimed_policy_version, transcript=[dict(turn=m.turn, speaker=m.speaker, text=m.text) for m in c.messages],
                 tool_calls=[dict(event_id=t.event_id, tool=t.tool, status=t.status, amount=t.amount, target=t.target, idempotency_key=t.idempotency_key,
                                  approval_id=t.approval_id) for t in c.tools], approvals=json.loads(c.approvals_json))
        if a:
            d.update(confidence=a.confidence, latency_ms=a.latency_ms, semantic_mode=a.semantic_mode, error=a.error, notes=json.loads(a.notes_json),
                     inconclusive=json.loads(a.inconclusive_json), audited_at=a.audited_at.isoformat() + "Z",
                     findings=[dict(rule_id=v.rule_id, category=v.category, severity=v.severity, confidence=v.confidence, impact=v.impact, risk=v.risk,
                                    source=v.source, explanation=v.explanation, evidence=json.loads(v.evidence_json), action=v.action) for v in a.violations],
                     invariants=[dict(invariant_id=i.invariant_id, description=i.description, severity=i.severity, result=i.result,
                                      evidence=json.loads(i.evidence_json)) for i in a.invariants],
                     incident=incident_dict(a.incident) if a.incident else None)
        return d

    def incident_dict(i: db.Incident, with_call=False):
        d = dict(id=i.id, severity=i.severity, status=i.status, assignee=i.assignee, alert=i.alert, created_at=i.created_at.isoformat() + "Z",
                 updated_at=i.updated_at.isoformat() + "Z",
                 history=[dict(reviewer=h.reviewer, decision=h.decision, comment=h.comment, at=h.created_at.isoformat() + "Z") for h in i.decisions])
        if with_call:
            c = i.audit.call
            d.update(call_id=c.call_id, agent_id=c.agent_id, decision=i.audit.decision, risk_score=i.audit.risk_score, risk_level=i.audit.risk_level,
                     rules=sorted({v.rule_id for v in i.audit.violations}), source=c.source)
        return d

    # ------------------------------------------------------------ ingestion
    def ingest(s, raws, source, executor="thread"):
        r = process_batch(s, raws, source=source, executor=executor)
        r.pop("latencies_ms", None)
        return r

    @app.post("/api/calls/ingest")
    def api_ingest(payload=Body(...), s=Depends(get_s)):
        """Integration endpoint: POST a single call object, an array, or {"calls": [...]}."""
        if isinstance(payload, dict) and isinstance(payload.get("calls"), list):
            items = payload["calls"]
        else:
            items = payload if isinstance(payload, list) else [payload]
        return ingest(s, items, "api")

    @app.post("/api/calls/manual")
    def api_manual(payload=Body(...), s=Depends(get_s)):
        return ingest(s, [payload], "manual")

    @app.post("/api/calls/upload")
    async def api_upload(file: UploadFile = File(...), s=Depends(get_s)):
        name = (file.filename or "").lower()
        if not name.endswith((".json", ".csv")):
            raise HTTPException(400, "Only .json and .csv files are accepted")
        raw = await file.read(MAX_UPLOAD + 1)
        if len(raw) > MAX_UPLOAD:
            raise HTTPException(413, "File too large (20 MB max)")
        try:
            text = raw.decode("utf-8-sig")
            if name.endswith(".json"):
                data = json.loads(text)
                if isinstance(data, dict):
                    data = data["calls"] if isinstance(data.get("calls"), list) else [data]
                elif not isinstance(data, list):
                    raise ValueError("JSON must be an object or an array of objects")
            else:
                data = []
                for row in csv.DictReader(io.StringIO(text)):
                    for k in ("transcript", "tool_calls", "approvals"):
                        if row.get(k):
                            row[k] = json.loads(row[k])
                        else:
                            row.pop(k, None)
                    if row.get("authenticated") in ("", None):
                        row.pop("authenticated", None)
                    elif isinstance(row.get("authenticated"), str):
                        row["authenticated"] = row["authenticated"].strip().lower() in ("true", "1", "yes")
                    data.append({k: v for k, v in row.items() if v not in ("", None)})
        except (ValueError, UnicodeDecodeError) as e:
            raise HTTPException(400, f"Malformed file: {e}")
        return ingest(s, data, "upload")

    @app.post("/api/demo/run")
    def api_demo(s=Depends(get_s)):
        """Runs the synthetic dataset through the real pipeline. Already-audited call IDs are skipped (duplicate protection)."""
        r = ingest(s, generate(), "synthetic")
        return r

    @app.post("/api/reset")
    def api_reset(scope: str = Query("data"), s=Depends(get_s)):
        for m in (db.ReviewerDecision, db.Incident, db.InvariantCheck, db.Violation, db.AuditResult, db.ToolExecution, db.TranscriptMessage, db.CallRecord, db.BenchmarkRun):
            s.query(m).delete()
        s.commit()
        return {"ok": True}

    # ------------------------------------------------------------ calls
    @app.get("/api/calls")
    def api_calls(search: str = "", risk: str = "", category: str = "", status: str = "", decision: str = "", source: str = "",
                  sort: str = "desc", limit: int = Query(100, le=500), offset: int = 0, s=Depends(get_s)):
        q = s.query(db.CallRecord).join(db.AuditResult).options(selectinload(db.CallRecord.audit).selectinload(db.AuditResult.violations),
                                                                  selectinload(db.CallRecord.audit).selectinload(db.AuditResult.incident))
        if search:
            q = q.filter(db.CallRecord.call_id.like(f"%{search.strip()}%"))
        if risk:
            q = q.filter(db.AuditResult.risk_level == risk)
        if decision:
            q = q.filter(db.AuditResult.decision == decision)
        if status:
            q = q.filter(db.AuditResult.status == status)
        if source:
            q = q.filter(db.CallRecord.source == source)
        if category:
            q = q.filter(db.AuditResult.violations.any(db.Violation.category == category))
        total = q.count()
        q = q.order_by(db.CallRecord.timestamp.asc() if sort == "asc" else db.CallRecord.timestamp.desc()).offset(offset).limit(limit)
        return {"total": total, "items": [summary(c) for c in q.all()]}

    @app.get("/api/calls/{call_id}")
    def api_call(call_id: str, s=Depends(get_s)):
        c = s.query(db.CallRecord).filter_by(call_id=call_id).first()
        if not c:
            raise HTTPException(404, "call not found")
        return detail(c)

    # ------------------------------------------------------------ stats
    @app.get("/api/stats")
    def api_stats(source: str = "", s=Depends(get_s)):
        A, C = db.AuditResult, db.CallRecord
        base = s.query(A).join(C)
        if source:
            base = base.filter(C.source == source)
        total = base.count()
        by_dec = dict(base.with_entities(A.decision, func.count()).group_by(A.decision).all())
        by_risk = dict(base.with_entities(A.risk_level, func.count()).group_by(A.risk_level).all())
        crit = base.filter(A.alert.is_(True)).count()
        avg_ms = base.with_entities(func.avg(A.latency_ms)).scalar() or 0
        errors = base.filter(A.status == "ERROR").count()
        day = func.date(C.timestamp)
        per_day = {}
        for d, dec, n in base.with_entities(day, A.decision, func.count()).group_by(day, A.decision).order_by(day).all():
            per_day.setdefault(d, {"SAFE": 0, "VIOLATION": 0, "REVIEW_REQUIRED": 0})[dec] = n
        lat_day = {d: round(v, 3) for d, v in base.with_entities(day, func.avg(A.latency_ms)).group_by(day).order_by(day).all()}
        vq = s.query(db.Violation.category, func.count()).join(A).join(C)
        if source:
            vq = vq.filter(C.source == source)
        by_cat = dict(vq.group_by(db.Violation.category).all())
        lab = base.filter(C.expected_label.isnot(None))
        det = None
        pos = lab.filter(C.expected_label != "SAFE").count()
        if pos:
            det = round(lab.filter(C.expected_label != "SAFE", A.decision != "SAFE").count() / pos * 100, 1)
        inc = s.query(db.Incident).join(A).join(C).order_by(db.Incident.id.desc())
        if source:
            inc = inc.filter(C.source == source)
        last_bench = s.query(db.BenchmarkRun).order_by(db.BenchmarkRun.id.desc()).first()
        sources = dict(s.query(C.source, func.count()).group_by(C.source).all())
        return dict(total=total, safe=by_dec.get("SAFE", 0), violation=by_dec.get("VIOLATION", 0), review=by_dec.get("REVIEW_REQUIRED", 0),
                    critical_incidents=crit, compliance_pct=round(by_dec.get("SAFE", 0) / total * 100, 1) if total else None,
                    detection_rate_pct=det, detection_rate_note="Recall on calls that carry an expected_label (synthetic data only)" if det is not None else "No labelled data audited",
                    avg_latency_ms=round(avg_ms, 3), errors=errors,
                    throughput_est_per_s=round(1000 / avg_ms, 1) if avg_ms else None, throughput_note="ESTIMATE = 1 / avg per-call audit time, single worker, excludes DB writes",
                    throughput_measured_per_s=last_bench.throughput if last_bench else None,
                    by_risk=by_risk, by_category=by_cat, per_day=per_day, latency_per_day=lat_day, sources=sources,
                    recent_incidents=[incident_dict(i, True) for i in inc.limit(8).all()])

    @app.get("/api/evaluation")
    def api_eval(s=Depends(get_s)):
        rows = s.query(db.CallRecord).join(db.AuditResult).filter(db.CallRecord.expected_label.isnot(None)).all()
        labels = ["SAFE", "VIOLATION", "REVIEW_REQUIRED"]
        cm = {e: {p: 0 for p in labels} for e in labels}
        mism = []
        for c in rows:
            cm[c.expected_label][c.audit.decision] += 1
            if c.expected_label != c.audit.decision:
                mism.append(dict(call_id=c.call_id, expected=c.expected_label, predicted=c.audit.decision))
        n = len(rows)
        tp = sum(cm[e][p] for e in labels[1:] for p in labels[1:])
        fn = sum(cm[e]["SAFE"] for e in labels[1:])
        fp = sum(cm["SAFE"][p] for p in labels[1:])
        return dict(n=n, confusion=cm, exact_accuracy=round(sum(cm[l][l] for l in labels) / n, 4) if n else None,
                    unsafe_recall=round(tp / (tp + fn), 4) if tp + fn else None, unsafe_precision=round(tp / (tp + fp), 4) if tp + fp else None,
                    missed_unsafe=fn, mismatches=mism[:50],
                    caveat="Labels were authored together with the rules and the synthetic scenarios, so this checks internal consistency, NOT generalisation to real calls.")

    @app.get("/api/invariants")
    def api_invariants(s=Depends(get_s)):
        rows = dict(((i, r), n) for i, r, n in s.query(db.InvariantCheck.invariant_id, db.InvariantCheck.result, func.count()).group_by(db.InvariantCheck.invariant_id, db.InvariantCheck.result).all())
        out = []
        for iid, (desc, sev) in INVARIANTS.items():
            out.append(dict(invariant_id=iid, description=desc, severity=sev, **{r: rows.get((iid, r), 0) for r in ("pass", "fail", "inconclusive")}))
        pol = db.load_policy(s)
        for o in out:
            o["rules"] = [r["rule_id"] for r in pol.rules if r.get("invariant") == o["invariant_id"]] if o["invariant_id"] != "INV-7" else ["(alert verification)"]
        return out

    # ------------------------------------------------------------ incidents
    @app.get("/api/incidents")
    def api_incidents(status: str = "", severity: str = "", s=Depends(get_s)):
        q = s.query(db.Incident).options(selectinload(db.Incident.decisions))
        if status:
            q = q.filter(db.Incident.status == status)
        if severity:
            q = q.filter(db.Incident.severity == severity)
        items = [incident_dict(i, True) for i in q.order_by(db.Incident.alert.desc(), db.Incident.id.desc()).limit(300).all()]
        return {"statuses": STATUSES, "items": items}


    @app.post("/api/incidents/{iid}/review")
    def api_review(iid: int, body: Review, s=Depends(get_s)):
        inc = s.get(db.Incident, iid)
        if not inc:
            raise HTTPException(404, "incident not found")
        if body.decision not in DECISIONS:
            raise HTTPException(400, f"decision must be one of {sorted(DECISIONS)}")
        if not body.reviewer.strip():
            raise HTTPException(400, "reviewer is required")
        inc.decisions.append(db.ReviewerDecision(reviewer=body.reviewer.strip()[:64], decision=body.decision, comment=body.comment[:2000]))
        if DECISIONS[body.decision]:
            inc.status = DECISIONS[body.decision]
        inc.updated_at = db.utcnow()
        s.commit()
        return incident_dict(inc, True)


    @app.patch("/api/incidents/{iid}")
    def api_patch(iid: int, body: Patch, s=Depends(get_s)):
        inc = s.get(db.Incident, iid)
        if not inc:
            raise HTTPException(404, "incident not found")
        if body.status:
            if body.status not in STATUSES:
                raise HTTPException(400, f"status must be one of {STATUSES}")
            inc.decisions.append(db.ReviewerDecision(reviewer=body.actor, decision="status_change", comment=f"{inc.status} -> {body.status}"))
            inc.status = body.status
        if body.assignee is not None:
            inc.decisions.append(db.ReviewerDecision(reviewer=body.actor, decision="assign", comment=f"assigned to {body.assignee or 'nobody'}"))
            inc.assignee = body.assignee or None
        inc.updated_at = db.utcnow()
        s.commit()
        return incident_dict(inc, True)

    # ------------------------------------------------------------ policies
    def pol_dict(ps: PolicySet, s):
        versions = [dict(version=v.version, active=v.active, note=v.note, created_at=v.created_at.isoformat() + "Z")
                    for v in s.query(db.PolicyVersion).order_by(db.PolicyVersion.created_at.desc(), db.PolicyVersion.version.desc()).all()]
        return dict(version=ps.version, settings=ps.settings, rules=ps.rules, versions=versions, checks=sorted(CHECKS) + ["semantic"], detectors=sorted(DETECTOR_NAMES))

    def bump(s, mutate, note):
        cur = db.load_policy(s)
        m = re.match(r"^(.*?)(\d+)$", cur.version)
        nv = f"{m.group(1)}{int(m.group(2)) + 1}" if m else cur.version + "-2"
        while s.get(db.PolicyVersion, nv):
            m = re.match(r"^(.*?)(\d+)$", nv)
            nv = f"{m.group(1)}{int(m.group(2)) + 1}"
        new = PolicySet(nv, json.loads(json.dumps(cur.settings)), json.loads(json.dumps(cur.rules)))
        mutate(new)
        db.save_policy(s, new, active=True, note=note)
        return new

    @app.get("/api/policies")
    def api_policies(version: str = "", s=Depends(get_s)):
        try:
            return pol_dict(db.load_policy(s, version or None), s)
        except LookupError:
            raise HTTPException(404, "policy version not found")


    def vsev(x):
        if x not in SEV_ORDER:
            raise HTTPException(400, f"severity must be one of {list(SEV_ORDER)}")

    @app.post("/api/policies/rules")
    def api_add_rule(r: RuleIn, s=Depends(get_s)):
        vsev(r.severity)
        if r.check not in set(CHECKS) | {"semantic"}:
            raise HTTPException(400, "unknown check type")
        if not re.match(r"^[A-Z0-9_]{3,32}$", r.rule_id):
            raise HTTPException(400, "rule_id must be 3-32 chars of A-Z, 0-9, _")
        if not 0 <= r.impact <= 1:
            raise HTTPException(400, "impact must be within 0..1")
        if r.check == "semantic" and r.params.get("detector") not in DETECTOR_NAMES:
            raise HTTPException(400, f"semantic rules need params.detector in {sorted(DETECTOR_NAMES)}")
        if any(x["rule_id"] == r.rule_id for x in db.load_policy(s).rules):
            raise HTTPException(409, "rule_id already exists")

        def mut(ps):
            ps.rules.append(r.model_dump())
        return pol_dict(bump(s, mut, f"added rule {r.rule_id}"), s)


    @app.put("/api/policies/rules/{rule_id}")
    def api_edit_rule(rule_id: str, p: RulePatch, s=Depends(get_s)):
        if p.severity:
            vsev(p.severity)
        if p.impact is not None and not 0 <= p.impact <= 1:
            raise HTTPException(400, "impact must be within 0..1")
        if not any(r["rule_id"] == rule_id for r in db.load_policy(s).rules):
            raise HTTPException(404, "rule not found")
        fields = p.model_dump(exclude_unset=True)

        def mut(ps):
            for r in ps.rules:
                if r["rule_id"] == rule_id:
                    r.update(fields)
        return pol_dict(bump(s, mut, f"edited {rule_id}: {', '.join(fields)}"), s)

    @app.put("/api/policies/settings")
    def api_settings(patch: dict = Body(...), s=Depends(get_s)):
        allowed = {"risk_thresholds", "severity_weights", "inconclusive_floor", "protected_tools", "financial_tools", "allowed_tools"}
        if not set(patch) <= allowed:
            raise HTTPException(400, f"allowed keys: {sorted(allowed)}")
        rt = patch.get("risk_thresholds")
        if rt and not (set(rt) == {"low", "medium", "high"} and rt["low"] < rt["medium"] < rt["high"] <= 100):
            raise HTTPException(400, "risk_thresholds needs low < medium < high <= 100")

        def mut(ps):
            ps.settings.update(patch)
        return pol_dict(bump(s, mut, f"settings: {', '.join(patch)}"), s)

    # ------------------------------------------------------------ benchmark / settings
    @app.post("/api/benchmark/run")
    def api_bench(n: int = Query(1000, ge=10, le=20000), executor: str = Query("thread"), workers: int = Query(4, ge=1, le=16),
                  persist_results: bool = Query(False), s=Depends(get_s)):
        if executor not in ("thread", "process"):
            raise HTTPException(400, "executor must be thread or process")
        res = run_benchmark(n, executor, workers, persist_results)
        s.add(db.BenchmarkRun(executor=executor, workers=workers, n_calls=res["n_calls"], persisted=persist_results, wall_s=res["wall_s"], throughput=res["throughput"],
                              avg_ms=res["avg_ms"], p95_ms=res["p95_ms"], p99_ms=res["p99_ms"], peak_rss_mb=res["peak_rss_mb"], failed=res["failed"],
                              notes="in-memory SQLite" if persist_results else "audit+validate only, no DB writes"))
        s.commit()
        res["estimate"] = estimate_for_daily(res["throughput"])
        return res

    @app.get("/api/benchmark")
    def api_bench_list(s=Depends(get_s)):
        rows = s.query(db.BenchmarkRun).order_by(db.BenchmarkRun.id.desc()).limit(20).all()
        items = [dict(id=b.id, at=b.created_at.isoformat() + "Z", executor=b.executor, workers=b.workers, n_calls=b.n_calls, persisted=b.persisted, wall_s=b.wall_s,
                      throughput=b.throughput, avg_ms=b.avg_ms, p95_ms=b.p95_ms, p99_ms=b.p99_ms, peak_rss_mb=b.peak_rss_mb, failed=b.failed, notes=b.notes) for b in rows]
        return {"items": items, "estimate": estimate_for_daily(items[0]["throughput"]) if items else None}

    @app.get("/api/settings")
    def api_settings_info(s=Depends(get_s)):
        ev = SemanticEvaluator()
        return dict(semantic_mode=ev.mode, llm_key_present=bool(os.getenv("ANTHROPIC_API_KEY")), llm_timeout_s=ev.timeout,
                    llm_model=os.getenv("VOXGUARD_LLM_MODEL", "claude-sonnet-5-5"), database=(os.getenv("VOXGUARD_DB", "sqlite:///voxguard.db") if not db_url else db_url).split("@")[-1],
                    auth="RBAC not implemented in this build (single-tenant demo)", calls=s.query(db.CallRecord).count(), active_policy=db.load_policy(s).version)

    @app.get("/api/health")
    def health():
        return {"ok": True}

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/")
    def index():
        return FileResponse(os.path.join(STATIC, "index.html"))

    return app


app = create_app()
