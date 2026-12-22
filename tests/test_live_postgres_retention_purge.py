"""Live PG: purge retensi 0015 tenant-scoped, plafon 90, dry-run, idempotent."""
import os
import unittest
import uuid

ADMIN_DATABASE_URL = os.getenv("ADMIN_DATABASE_URL")


@unittest.skipUnless(ADMIN_DATABASE_URL,
                     "Set ADMIN_DATABASE_URL untuk test live purge retensi")
class TestLivePostgresRetentionPurge(unittest.TestCase):
    def test_purge_expired_isolated_dry_run_idempotent(self):
        import psycopg

        t_a, t_b = str(uuid.uuid4()), str(uuid.uuid4())
        url = ADMIN_DATABASE_URL.replace("+psycopg", "")
        with psycopg.connect(url, autocommit=True) as conn:
            conn.execute(
                "INSERT INTO tenants (id, business_name) VALUES (%s,'Purge A'),(%s,'Purge B')",
                (t_a, t_b))
            for tenant, age in ((t_a, 100), (t_a, 1), (t_b, 100)):
                conn.execute(
                    "INSERT INTO uploads (tenant_id, marketplace, report_type,"
                    " file_name, idempotency_hash, created_at)"
                    " VALUES (%s,'shopee_id','orders','x.csv',%s,"
                    " CURRENT_TIMESTAMP - make_interval(days => %s))",
                    (tenant, uuid.uuid4().hex, age))
            conn.execute(
                "INSERT INTO webhook_nonces (tenant_id, nonce, expires_at)"
                " VALUES (%s,'nonce-lama', CURRENT_TIMESTAMP - interval '1 day')",
                (t_a,))

            def purge(tenant, days, dry):
                return conn.execute(
                    "SELECT verity_retention_purge(%s::uuid,%s,%s)",
                    (tenant, days, dry)).fetchone()[0]

            # Plafon >90 ditolak database.
            with self.assertRaises(Exception):
                purge(t_a, 91, True)
            # Dry-run: 1 upload + 1 nonce kedaluwarsa, tidak menghapus.
            dry = purge(t_a, 90, True)
            self.assertEqual(dry["total_expired"], 2)
            self.assertEqual(dry["counts"]["uploads"], 1)
            self.assertEqual(conn.execute(
                "SELECT count(*) FROM uploads WHERE tenant_id=%s", (t_a,)
            ).fetchone()[0], 2)
            # Purge nyata tenant A: kedaluwarsa hilang, segar + tenant B utuh.
            real = purge(t_a, 90, False)
            self.assertEqual(real["total_expired"], 2)
            self.assertEqual(conn.execute(
                "SELECT count(*) FROM uploads WHERE tenant_id=%s", (t_a,)
            ).fetchone()[0], 1)
            self.assertEqual(conn.execute(
                "SELECT count(*) FROM uploads WHERE tenant_id=%s", (t_b,)
            ).fetchone()[0], 1)
            # Idempotent + audit append-only tercatat tanpa tenant mentah.
            self.assertEqual(purge(t_a, 90, False)["total_expired"], 0)
            audit = conn.execute(
                "SELECT tenant_hash, retention_days FROM retention_purge_audit"
                " WHERE tenant_hash = encode(sha256(%s::bytea),'hex')",
                (t_a,)).fetchall()
            self.assertEqual(len(audit), 1)
            self.assertEqual(audit[0][1], 90)
