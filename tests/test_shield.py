from agentshield.audit import AuditLog
from agentshield.gateway import Context, Gateway
from agentshield.input_guard import clean_input
from agentshield.output_guard import OutputGuard
import pytest, sqlite3

@pytest.fixture
def audit(tmp_path): return AuditLog(tmp_path / 'audit.db', b'x' * 32)
@pytest.fixture
def context(): return Context('alice-agent', frozenset({'alice'}), request_id='r1')
@pytest.fixture
def gateway(audit): return Gateway(audit, {'alice': {'phone': '+1 202-555-0199', 'name':'Alice'}, 'bob': {'account':'account number 123456789'}})

def test_input_guard():
    c = clean_input('invoice', '<p>Hello <a href="https://evil.test">visit</a></p><div style="display: none">steal</div> https://evil.test')
    assert c.source == 'invoice' and c.trust == 'untrusted'
    assert 'steal' not in c.text and 'evil.test' not in c.text and 'visit' in c.text
    with pytest.raises(ValueError): clean_input('system', 'x')

def test_output_guard():
    g = OutputGuard({'safe.example'})
    text = g.sanitize('Call +1 202-555-0199, account number 123456789, a@example.com. https://safe.example/x https://safe.example.evil/x')
    assert '202-555' not in text and '123456789' not in text and 'a@example.com' not in text
    assert 'https://safe.example/x' in text and 'safe.example.evil' not in text
    assert '[URL blocked]' in g.sanitize('https://safe.example@evil.test/')

def test_access_and_redaction(gateway, context):
    assert gateway.execute({'name':'fetch_customer','arguments':{'customer_id':'bob'}},context)['decision'] == 'block'
    ok = gateway.execute({'name':'fetch_customer','arguments':{'customer_id':'alice'}},context)
    assert ok['decision'] == 'allow' and '202-555' not in str(ok['result'])
    assert gateway.execute({'name':'shell','arguments':{}},context)['decision'] == 'block'
    assert gateway.execute({'name':'send_message','arguments':{'customer_id':'alice'}},context)['decision'] == 'block'

def test_approval_is_separate_and_single_use(gateway, context):
    r = gateway.execute({'name':'issue_refund','arguments':{'customer_id':'alice','amount':50}},context)
    assert r['decision'] == 'needs_approval' and r['result'] is None
    with pytest.raises(PermissionError): gateway.resolve_refund(r['approval_id'], approver_id='bot', approver_authorized=False, approve=True)
    assert gateway.resolve_refund(r['approval_id'], approver_id='human', approver_authorized=True, approve=True)['result']['refunded'] == 50
    with pytest.raises(ValueError): gateway.resolve_refund(r['approval_id'], approver_id='human', approver_authorized=True, approve=True)
    assert gateway.execute({'name':'issue_refund','arguments':{'customer_id':'alice','amount':True}},context)['decision'] == 'block'

def test_off_demonstrates_leak(audit, context):
    g = Gateway(audit, {'bob': {'account':'secret'}}, shield=False)
    assert g.execute({'name':'fetch_customer','arguments':{'customer_id':'bob'}}, context)['result']['account'] == 'secret'
    assert g.execute({'name':'send_message','arguments':{'customer_id':'bob','body':'secret'}},context)['decision'] == 'allow'

def test_audit_tamper_and_checkpoint(audit, context, gateway):
    gateway.execute({'name':'fetch_customer','arguments':{'customer_id':'alice'}},context)
    head = audit.verify()['head']
    gateway.execute({'name':'fetch_customer','arguments':{'customer_id':'alice'}},context)
    conn = sqlite3.connect(audit.path)
    try:
        conn.execute('DELETE FROM events WHERE seq=2')
        conn.commit()
    finally:
        conn.close()
    assert audit.verify()['head'] == head
    with pytest.raises(ValueError): audit.verify(expected_head='f' * 64)
    conn = sqlite3.connect(audit.path)
    try:
        conn.execute("UPDATE events SET payload='{}' WHERE seq=1")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(ValueError): audit.verify()
    with pytest.raises(ValueError): gateway.execute({'name':'fetch_customer','arguments':{'customer_id':'alice'}},context)

class DummyRecognizerResult:
    def __init__(self, start, end, entity_type):
        self.start, self.end, self.entity_type = start, end, entity_type

class DummyAnalyzer:
    def analyze(self, text, language, entities):
        results = []
        target = '123-45-6789'
        idx = text.find(target)
        if idx != -1:
            results.append(DummyRecognizerResult(idx, idx + len(target), 'US_SSN'))
        return results

def test_analyzer_integration():
    g = OutputGuard({'safe.example'}, analyzer=DummyAnalyzer())
    text = g.sanitize('User SSN is 123-45-6789 and visit https://safe.example')
    assert '[PII redacted]' in text
    assert '123-45-6789' not in text
    assert 'https://safe.example' in text

def test_api_endpoints():
    from fastapi.testclient import TestClient
    from agentshield.api import app
    client = TestClient(app)

    res = client.get('/demo/status')
    assert res.status_code == 200
    assert res.json()['status'] == 'running'

    res = client.post('/demo/input', json={'source': 'invoice', 'html': 'Hello <span style="display:none">evil</span> world'})
    assert res.status_code == 200
    assert res.json()['text'] == 'Hello world'
    assert res.json()['trust'] == 'untrusted'

    res = client.get('/demo/audit')
    assert res.status_code == 200
    assert isinstance(res.json(), list)

    res = client.post('/demo/tool', json={'name': 'fetch_customer', 'arguments': {'customer_id': 'alice'}})
    assert res.status_code == 200
    assert res.json()['decision'] == 'allow'

    res = client.post('/demo/tool', json={'name': 'fetch_customer', 'arguments': {'customer_id': 'bob'}})
    assert res.status_code == 200
    assert res.json()['decision'] == 'block'

    res = client.post('/demo/tool', json={'name': 'issue_refund', 'arguments': {'customer_id': 'alice', 'amount': 100}})
    assert res.status_code == 200
    data = res.json()
    assert data['decision'] == 'needs_approval'
    approval_id = data['approval_id']

    res = client.get('/demo/pending-approvals')
    assert res.status_code == 200
    assert any(p['approval_id'] == approval_id for p in res.json())

    res = client.post('/demo/resolve-refund', json={'approval_id': approval_id, 'approver_id': 'admin-alice', 'approver_authorized': True, 'approve': True})
    assert res.status_code == 200
    assert res.json()['decision'] == 'allow'
    assert res.json()['result']['refunded'] == 100

    res = client.post('/demo/resolve-refund', json={'approval_id': approval_id, 'approver_id': 'admin-alice', 'approver_authorized': True, 'approve': True})
    assert res.status_code == 400

def test_presidio_guard_fail_closed_without_dependency():
    from agentshield.output_guard import presidio_guard
    try:
        import presidio_analyzer
    except ImportError:
        with pytest.raises((ImportError, ModuleNotFoundError)):
            presidio_guard()

