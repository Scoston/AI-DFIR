# SPDX-License-Identifier: Apache-2.0
"""Offline, transactional checkpoint spool for TraceField. All times UTC epoch ms."""
import argparse, base64, gzip, hashlib, io, json, os, sqlite3, time
from pathlib import Path

MIN = 60_000
SLOT = 15 * MIN
OFFSET = 7 * MIN


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def stamp(value):
    return type(value) is int and 0 <= value <= 2**53 - 1


def decode(raw, now):
    require(len(raw) <= 8_000_000, 'oversized snapshot')
    doc = json.loads(raw)
    state = doc['state']
    last = state['last']
    require(stamp(last) and 0 < last <= now, 'bad or future checkpoint')
    with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(doc['archive'], validate=True))) as stream:
        content = stream.read(8_000_001)
    require(len(content) <= 8_000_000, 'oversized archive')
    tables = json.loads(content)
    pulse, status, history = (tables['tf_'+key] for key in ('pulse', 'status', 'history'))
    require(len(pulse) == 1 and pulse[0][0] == 'main' and pulse[0][2] == last, 'pulse mismatch')
    by_id = {row[0]: row for row in status}
    require(len(by_id) == len(status), 'duplicate source')
    feeds = state['feeds'] + state.get('marketFeeds', [])
    require(feeds and len({f['id'] for f in feeds}) == len(feeds), 'empty or duplicate feed')
    for f in feeds:
        r = by_id[f['id']]
        require(len(r) == 9 and r[1:4] == [f['attempt'], f['ok'], f['due']]
                and r[6] == f['total'] and all(stamp(x) for x in r[1:5])
                and r[2] <= r[1] <= last and r[5] == f['reason'], 'feed mismatch')
    beats = []
    ids = set()
    for index, source, t, total, message, alarm in history:
        require(stamp(index) and index not in ids and isinstance(source, str) and stamp(t)
                and 0 < t <= last and stamp(total) and isinstance(message, str)
                and alarm in (0, 1), 'bad history')
        ids.add(index)
        if source == '@heartbeat':
            beats.append(t)
    require(beats and max(beats) == last and len(set(beats)) == len(beats), 'heartbeat mismatch')
    return state, history


def fresh(state, feed, now):
    last, ok, due = state['last'], feed['ok'], feed['due']
    return (state.get('heartbeat') == 'current' and state.get('mirror') != 'delayed'
            and 0 <= now-last <= 60*MIN and feed.get('usable') is True
            and feed['state'] == 'ok' and not feed.get('deferred') and not feed.get('reason')
            and 0 < ok <= last and due >= ok and now <= due+2*MIN)


def choose(candidates, contract, now):
    """Candidates in operator preference order. Require the same evidence contract."""
    for name, declared, state, feed in candidates:
        if declared == contract and fresh(state, feed, now):
            return name
    return None


def connect(path):
    db = sqlite3.connect(path, timeout=10, isolation_level='IMMEDIATE')
    db.executescript("""
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS spool (
          last INTEGER PRIMARY KEY, received INTEGER NOT NULL, sha TEXT UNIQUE NOT NULL,
          raw BLOB NOT NULL, applied INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS observation (
          id INTEGER PRIMARY KEY, source TEXT, stamp INTEGER, total INTEGER, message TEXT, alarm INTEGER);
        CREATE INDEX IF NOT EXISTS obs_time ON observation(source,stamp);
    """)
    return db


def enqueue(db, raw, now):
    state, _ = decode(raw, now)
    last, sha = state['last'], digest(raw)
    with db:
        db.execute('INSERT OR IGNORE INTO spool(last,received,sha,raw) VALUES(?,?,?,?)',
                   (last, now, sha, raw))
        require(db.execute('SELECT sha FROM spool WHERE last=?', (last,)).fetchone() == (sha,),
                'conflicting snapshot at same time')
    return sha


def replay(db):
    while True:
        with db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT last,received,sha,raw FROM spool WHERE applied=0 ORDER BY last LIMIT 1').fetchone()
            if not row:
                return
            last, received, sha, raw = row
            require(sha == digest(raw), 'archive checksum mismatch')
            state, history = decode(raw, received)
            require(state['last'] == last, 'incorrect key')
            for r in history:
                result = db.execute('INSERT OR IGNORE INTO observation VALUES(?,?,?,?,?,?)', r)
                if not result.rowcount:
                    require(db.execute('SELECT * FROM observation WHERE id=?', (r[0],)).fetchone()
                            == tuple(r), 'history conflict; isolate divergent branch')
            db.execute('UPDATE spool SET applied=1 WHERE last=?', (last,))


def report(db, now):
    row = db.execute('SELECT raw,sha,received FROM spool WHERE applied=1 ORDER BY last DESC LIMIT 1').fetchone()
    pending = db.execute('SELECT COUNT(*) FROM spool WHERE applied=0').fetchone()[0]
    if not row:
        return dict(pending=pending, last=None)
    raw, sha, received = row
    require(sha == digest(raw), 'archive checksum mismatch')
    state, _ = decode(raw, received)
    beats = [r[0] for r in db.execute("SELECT DISTINCT stamp FROM observation WHERE source='@heartbeat' ORDER BY stamp")]
    slots = sorted({(t-OFFSET)//SLOT for t in beats})
    end = (now-OFFSET)//SLOT
    closed = max(0, end-slots[0]-1)
    covered = sum(slots[0] < s < end for s in slots)
    gaps = [[(a+1)*SLOT+OFFSET, b*SLOT+OFFSET] for a,b in zip(slots,slots[1:]+[end]) if b>a+1]
    cooldown = state.get('secCooldown') or {}
    return dict(last=state['last'], sha256=sha, pending=pending, evaluatedAt=now,
                heartbeatOverdue=now-state['last']>60*MIN, closed=closed, covered=covered,
                missingRanges=gaps, usable=[f['id'] for f in state['feeds'] if fresh(state,f,now)],
                secCooldownUntil=cooldown.get('until') if cooldown.get('until',0)>now else None)


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('database')
    parser.add_argument('checkpoints', nargs='*')
    parser.add_argument('--queue-only', action='store_true')
    parser.add_argument('--at', type=int, help='as-of time for offline replays')
    args = parser.parse_args()
    now = args.at if args.at is not None else time.time_ns()//1_000_000
    db = connect(args.database)
    for filename in args.checkpoints:
        with Path(filename).open('rb') as stream:
            enqueue(db, stream.read(8_000_001), now)
    if not args.queue_only:
        replay(db)
    print(json.dumps(report(db, now), indent=2))
    db.close()
