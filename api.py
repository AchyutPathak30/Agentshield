"""Local demo API. No authentication: never expose this service to a network."""
import os
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
try:
    from .audit import AuditLog
    from .gateway import Context, Gateway
    from .demo import CUSTOMERS
    from .input_guard import clean_input
except (ImportError, ValueError):
    from audit import AuditLog
    from gateway import Context, Gateway
    from demo import CUSTOMERS
    from input_guard import clean_input

mode = os.getenv('SHIELD', 'on').lower()
if mode not in {'on', 'off'}: raise ValueError('SHIELD must be on or off')
audit = AuditLog(os.getenv('AUDIT_DB', 'demo-audit.sqlite'), b'demo-key-not-for-production-00000')
gateway = Gateway(audit, CUSTOMERS, shield=mode == 'on')
app = FastAPI(title='AgentShield local demo')
class ToolCall(BaseModel):
    name: str
    arguments: dict = {}
class Document(BaseModel):
    source: str
    html: str
class ApprovalResolution(BaseModel):
    approval_id: str
    approver_id: str = 'security-admin'
    approver_authorized: bool = True
    approve: bool = True

@app.get('/demo/status')
def status():
    return {'shield': mode, 'status': 'running'}

@app.post('/demo/tool')
def execute(call: ToolCall):
    # Fixed demo identity; production must derive this from authenticated server state.
    return gateway.execute(call.model_dump(), Context('support-alice', frozenset({'alice'}), request_id='demo-api'))

@app.post('/demo/input')
def input_guard(doc: Document):
    from dataclasses import asdict
    return asdict(clean_input(doc.source, doc.html))

@app.get('/demo/pending-approvals')
def pending_approvals():
    return [{'approval_id': k, 'user_id': v[0], 'customer_id': v[1], 'amount': v[2]} for k, v in gateway.pending.items()]

@app.post('/demo/resolve-refund')
def resolve_refund(req: ApprovalResolution):
    try:
        return gateway.resolve_refund(req.approval_id, approver_id=req.approver_id, approver_authorized=req.approver_authorized, approve=req.approve)
    except (ValueError, PermissionError) as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get('/demo/audit')
def events(): return audit.events()
