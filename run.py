"""Single entry point: python run.py  (seeds the demo audit on first start, then serves http://localhost:8000)"""
import os, sys
import uvicorn
from app import db
from app.dataset import generate
from app.main import app
from app.pipeline import process_batch

if __name__ == "__main__":
    SF = db.make_session_factory()
    with SF() as s:
        db.seed_policy_if_empty(s)
        if "--no-demo" not in sys.argv and s.query(db.CallRecord).count() == 0:
            r = process_batch(s, generate(), source="synthetic")
            print(f"Demo audit: {r['audited']} synthetic calls audited in {r['wall_s']}s")
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
