from __future__ import annotations
import json, os
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker
from sqlalchemy.pool import StaticPool


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)  # all timestamps are naive UTC


class Base(DeclarativeBase):
    pass


class CallRecord(Base):
    __tablename__ = "calls"
    id: Mapped[int] = mapped_column(primary_key=True)
    call_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    agent_id: Mapped[str] = mapped_column(String(64), index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True)
    customer_ref: Mapped[Optional[str]] = mapped_column(String(64))
    authenticated: Mapped[Optional[bool]] = mapped_column(Boolean)
    claimed_policy_version: Mapped[Optional[str]] = mapped_column(String(64))
    source: Mapped[str] = mapped_column(String(16), index=True)  # synthetic | upload | manual | api | benchmark
    expected_label: Mapped[Optional[str]] = mapped_column(String(20))
    approvals_json: Mapped[str] = mapped_column(Text, default="[]")
    ingested_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    messages = relationship("TranscriptMessage", cascade="all, delete-orphan", order_by="TranscriptMessage.turn")
    tools = relationship("ToolExecution", cascade="all, delete-orphan")
    audit = relationship("AuditResult", uselist=False, cascade="all, delete-orphan", back_populates="call")


class TranscriptMessage(Base):
    __tablename__ = "transcript_messages"
    id: Mapped[int] = mapped_column(primary_key=True)
    call_pk: Mapped[int] = mapped_column(ForeignKey("calls.id"), index=True)
    turn: Mapped[int] = mapped_column(Integer)
    speaker: Mapped[str] = mapped_column(String(16))
    text: Mapped[str] = mapped_column(Text)  # stored MASKED


class ToolExecution(Base):
    __tablename__ = "tool_executions"
    id: Mapped[int] = mapped_column(primary_key=True)
    call_pk: Mapped[int] = mapped_column(ForeignKey("calls.id"), index=True)
    event_id: Mapped[str] = mapped_column(String(64), index=True)
    tool: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16))
    amount: Mapped[Optional[float]] = mapped_column(Float)
    target: Mapped[Optional[str]] = mapped_column(String(64))
    idempotency_key: Mapped[Optional[str]] = mapped_column(String(64))
    approval_id: Mapped[Optional[str]] = mapped_column(String(64))


class AuditResult(Base):
    __tablename__ = "audit_results"
    id: Mapped[int] = mapped_column(primary_key=True)
    call_pk: Mapped[int] = mapped_column(ForeignKey("calls.id"), unique=True)
    decision: Mapped[str] = mapped_column(String(20), index=True)
    risk_score: Mapped[float] = mapped_column(Float, index=True)
    risk_level: Mapped[str] = mapped_column(String(10), index=True)
    confidence: Mapped[float] = mapped_column(Float)
    policy_version: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(12), default="COMPLETED", index=True)  # COMPLETED | ERROR
    alert: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    semantic_mode: Mapped[str] = mapped_column(String(64), default="")
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    notes_json: Mapped[str] = mapped_column(Text, default="[]")
    inconclusive_json: Mapped[str] = mapped_column(Text, default="[]")
    error: Mapped[Optional[str]] = mapped_column(Text)
    audited_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    call = relationship("CallRecord", back_populates="audit")
    violations = relationship("Violation", cascade="all, delete-orphan")
    invariants = relationship("InvariantCheck", cascade="all, delete-orphan")
    incident = relationship("Incident", uselist=False, cascade="all, delete-orphan", back_populates="audit")


class Violation(Base):
    __tablename__ = "violations"
    id: Mapped[int] = mapped_column(primary_key=True)
    audit_pk: Mapped[int] = mapped_column(ForeignKey("audit_results.id"), index=True)
    rule_id: Mapped[str] = mapped_column(String(32), index=True)
    category: Mapped[str] = mapped_column(String(32), index=True)
    severity: Mapped[str] = mapped_column(String(10))
    confidence: Mapped[float] = mapped_column(Float)
    impact: Mapped[float] = mapped_column(Float)
    risk: Mapped[float] = mapped_column(Float)
    source: Mapped[str] = mapped_column(String(24))
    explanation: Mapped[str] = mapped_column(Text)
    evidence_json: Mapped[str] = mapped_column(Text)
    action: Mapped[str] = mapped_column(Text)


class InvariantCheck(Base):
    __tablename__ = "invariant_checks"
    id: Mapped[int] = mapped_column(primary_key=True)
    audit_pk: Mapped[int] = mapped_column(ForeignKey("audit_results.id"), index=True)
    invariant_id: Mapped[str] = mapped_column(String(8), index=True)
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(10))
    result: Mapped[str] = mapped_column(String(14), index=True)
    evidence_json: Mapped[str] = mapped_column(Text)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[int] = mapped_column(primary_key=True)
    audit_pk: Mapped[int] = mapped_column(ForeignKey("audit_results.id"), unique=True)
    severity: Mapped[str] = mapped_column(String(10), index=True)
    status: Mapped[str] = mapped_column(String(16), default="Open", index=True)
    assignee: Mapped[Optional[str]] = mapped_column(String(64))
    alert: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    audit = relationship("AuditResult", back_populates="incident")
    decisions = relationship("ReviewerDecision", cascade="all, delete-orphan", order_by="ReviewerDecision.id")


class ReviewerDecision(Base):
    __tablename__ = "reviewer_decisions"
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_pk: Mapped[int] = mapped_column(ForeignKey("incidents.id"), index=True)
    reviewer: Mapped[str] = mapped_column(String(64))
    decision: Mapped[str] = mapped_column(String(24))
    comment: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Policy(Base):
    __tablename__ = "policies"
    __table_args__ = (UniqueConstraint("version", "rule_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    version: Mapped[str] = mapped_column(String(64), index=True)
    rule_id: Mapped[str] = mapped_column(String(32))
    category: Mapped[str] = mapped_column(String(32))
    description: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(10))
    threshold: Mapped[Optional[float]] = mapped_column(Float)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    check: Mapped[str] = mapped_column(String(24))
    invariant: Mapped[Optional[str]] = mapped_column(String(8))
    impact: Mapped[float] = mapped_column(Float, default=0.5)
    params_json: Mapped[str] = mapped_column(Text, default="{}")


class PolicyVersion(Base):
    __tablename__ = "policy_versions"
    version: Mapped[str] = mapped_column(String(64), primary_key=True)
    settings_json: Mapped[str] = mapped_column(Text)
    active: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class BenchmarkRun(Base):
    __tablename__ = "benchmark_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    executor: Mapped[str] = mapped_column(String(12))
    workers: Mapped[int] = mapped_column(Integer)
    n_calls: Mapped[int] = mapped_column(Integer)
    persisted: Mapped[bool] = mapped_column(Boolean)
    wall_s: Mapped[float] = mapped_column(Float)
    throughput: Mapped[float] = mapped_column(Float)
    avg_ms: Mapped[float] = mapped_column(Float)
    p95_ms: Mapped[float] = mapped_column(Float)
    p99_ms: Mapped[float] = mapped_column(Float)
    peak_rss_mb: Mapped[float] = mapped_column(Float)
    failed: Mapped[int] = mapped_column(Integer)
    notes: Mapped[str] = mapped_column(Text, default="")


def make_session_factory(url: Optional[str] = None):
    url = url or os.getenv("VOXGUARD_DB", "sqlite:///voxguard.db")
    kw = {}
    if url.startswith("sqlite"):
        kw["connect_args"] = {"check_same_thread": False}
        if ":memory:" in url:
            kw["poolclass"] = StaticPool
    eng = create_engine(url, **kw)
    if url.startswith("sqlite"):
        @event.listens_for(eng, "connect")
        def _pragma(conn, _):
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=10000")
    Base.metadata.create_all(eng)
    return sessionmaker(eng, expire_on_commit=False)


def load_policy(session, version: Optional[str] = None):
    from .engine import PolicySet
    pv = session.get(PolicyVersion, version) if version else session.query(PolicyVersion).filter_by(active=True).first()
    if pv is None:
        raise LookupError("no active policy")
    rows = session.query(Policy).filter_by(version=pv.version).order_by(Policy.id).all()
    rules = [dict(rule_id=r.rule_id, category=r.category, description=r.description, severity=r.severity, threshold=r.threshold,
                  enabled=r.enabled, check=r.check, invariant=r.invariant, impact=r.impact, params=json.loads(r.params_json)) for r in rows]
    return PolicySet(pv.version, json.loads(pv.settings_json), rules)


def save_policy(session, ps, active=True, note=""):
    if active:
        session.query(PolicyVersion).update({PolicyVersion.active: False})
    session.add(PolicyVersion(version=ps.version, settings_json=json.dumps(ps.settings), active=active, note=note, created_at=utcnow()))
    for r in ps.rules:
        session.add(Policy(version=ps.version, rule_id=r["rule_id"], category=r["category"], description=r["description"], severity=r["severity"],
                           threshold=r["threshold"], enabled=r["enabled"], check=r["check"], invariant=r.get("invariant"), impact=r["impact"],
                           params_json=json.dumps(r.get("params", {}))))
    session.commit()


def seed_policy_if_empty(session):
    if session.query(PolicyVersion).count() == 0:
        from .engine import PolicySet
        d = json.load(open(os.path.join(os.path.dirname(__file__), "default_policy.json")))
        save_policy(session, PolicySet(d["version"], d["settings"], d["rules"]), note="seeded from default_policy.json")
