#!/usr/bin/env python3
"""Gate G3: migrasi 0001-0014 berurutan ke PostgreSQL + verifikasi RLS FORCE.

Env: PGHOST/PGPORT/PGUSER/PGPASSWORD/PGDATABASE (psql) atau DATABASE_URL
postgresql://user:pass@host:port/db. Gagal keras bila migrasi hilang.
"""
import glob, os, re, subprocess, sys
from urllib.parse import urlparse, unquote

EXPECTED = list(range(1, 15))

def psql_args():
    url = os.getenv("ADMIN_DATABASE_URL") or os.getenv("DATABASE_URL")
    env = dict(os.environ)
    if url:
        u = urlparse(url.replace("postgresql+psycopg://", "postgresql://"))
        env.update(PGHOST=u.hostname or "localhost", PGPORT=str(u.port or 5432),
                   PGUSER=unquote(u.username or ""), PGPASSWORD=unquote(u.password or ""),
                   PGDATABASE=(u.path or "/").lstrip("/"))
    return env

def run(env, *args, capture=False):
    r = subprocess.run(["psql", "-v", "ON_ERROR_STOP=1", "-q", *args],
                       env=env, capture_output=capture, text=True)
    if r.returncode != 0:
        print(r.stdout or "", r.stderr or "", file=sys.stderr)
        raise SystemExit(f"GATE G3 FAIL: psql {' '.join(args[:2])} exit {r.returncode}")
    return r.stdout.strip() if capture else ""

def main():
    files = sorted(glob.glob("alembic/versions/[0-9][0-9][0-9][0-9]_*.sql"))
    nums = [int(re.match(r".*/(\d{4})_", f).group(1)) for f in files]
    if nums != EXPECTED:
        raise SystemExit(f"GATE G3 FAIL: migrasi {nums} != {EXPECTED}")
    env = psql_args()
    for f in files:
        print("apply", f)
        run(env, "-f", f)
    tables = int(run(env, "-tAc",
        "SELECT count(*) FROM pg_tables WHERE schemaname='public'", capture=True))
    rls = int(run(env, "-tAc",
        "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
        "WHERE n.nspname='public' AND c.relkind='r' AND c.relrowsecurity AND c.relforcerowsecurity",
        capture=True))
    print(f"tables={tables} rls_force={rls}")
    if tables < 50 or rls < 30:
        raise SystemExit("GATE G3 FAIL: tabel/RLS di bawah ambang")
    print("GATE G3 PASS: migrasi 0001-0014 + RLS FORCE")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
