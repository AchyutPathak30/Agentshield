import hashlib, hmac, json, sqlite3
from datetime import datetime, timezone

class AuditLog:
    def __init__(self, path, key: bytes):
        if len(key) < 32:
            raise ValueError('Audit key must contain at least 32 bytes')
        self.path, self.key = str(path), key
        with sqlite3.connect(self.path) as db:
            db.execute('CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, payload TEXT NOT NULL, prev_hash TEXT NOT NULL, event_hash TEXT NOT NULL)')
    def _hash(self, seq, payload, prev):
        return hmac.new(self.key, f'{seq}\n{prev}\n{payload}'.encode(), hashlib.sha256).hexdigest()
    def append(self, event):
        with sqlite3.connect(self.path, timeout=10) as db:
            db.execute('BEGIN IMMEDIATE')
            rows = db.execute('SELECT seq,payload,prev_hash,event_hash FROM events ORDER BY seq').fetchall()
            self._verify_rows(rows)
            seq = len(rows) + 1
            prev = rows[-1][3] if rows else '0' * 64
            record = {'schema_version': '1.0', 'sequence': seq, 'timestamp': datetime.now(timezone.utc).isoformat(), **event}
            payload = json.dumps(record, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
            digest = self._hash(seq, payload, prev)
            db.execute('INSERT INTO events VALUES (?,?,?,?)', (seq, payload, prev, digest))
            return {**record, 'prev_hash': prev, 'event_hash': digest}
    def _verify_rows(self, rows):
        prev = '0' * 64
        for expected, (seq, payload, previous, digest) in enumerate(rows, 1):
            if seq != expected or previous != prev or not hmac.compare_digest(digest, self._hash(seq, payload, prev)):
                raise ValueError('Audit integrity check failed')
            prev = digest
        return {'count': len(rows), 'head': prev}
    def verify(self, expected_head=None):
        with sqlite3.connect(self.path) as db:
            result = self._verify_rows(db.execute('SELECT seq,payload,prev_hash,event_hash FROM events ORDER BY seq').fetchall())
        if expected_head is not None and not hmac.compare_digest(expected_head, result['head']):
            raise ValueError('Audit checkpoint mismatch')
        return result
    def events(self):
        with sqlite3.connect(self.path) as db:
            rows = db.execute('SELECT payload,prev_hash,event_hash FROM events ORDER BY seq').fetchall()
        return [{**json.loads(p), 'prev_hash': prev, 'event_hash': digest} for p, prev, digest in rows]
