-- Verity Business Intelligence v0.5 — Idempotent Dev Tenant, API Key & Shopee Fee Rules Seed
-- Fixes Docker ForeignKeyViolation when running with VERITY_DEMO_API_KEY / VERITY_DEMO_TENANT_ID.

INSERT INTO tenants (id, business_name, is_active)
VALUES ('11111111-1111-1111-1111-111111111111'::uuid, 'Toko Demo Verity BI', TRUE)
ON CONFLICT (id) DO NOTHING;

INSERT INTO api_keys (tenant_id, key_hash, revoked)
VALUES ('11111111-1111-1111-1111-111111111111'::uuid, '3a4f2b03da487290cbcf911b83a0b3c11efacc666e707ff2b789d8490b6af404', FALSE)
ON CONFLICT (key_hash) DO NOTHING;

INSERT INTO fee_rules (
    marketplace, seller_tier, category_code, admin_rate_pct, admin_fee_cap_idr,
    service_rate_pct, service_fee_cap_idr, processing_fee_idr, vat_rate_pct,
    is_vat_inclusive, version, source_url, effective_from, effective_to, verified_by
) VALUES
    ('shopee_id', 'star', 'CAT_A', 0.0600, NULL, 0.0400, 10000.00, 1250.00, 0.0000, TRUE,
     'shopee_id_v2026_01a', 'https://seller.shopee.co.id/edu/article/biaya-administrasi',
     '2026-01-01', '2026-01-15', 'verity_ops'),
    ('shopee_id', 'star', 'CAT_A', 0.0700, NULL, 0.0400, 10000.00, 1250.00, 0.0000, TRUE,
     'shopee_id_v2026_01b', 'https://seller.shopee.co.id/edu/article/biaya-administrasi',
     '2026-01-16', '2026-12-31', 'verity_ops'),
    ('shopee_id', 'star', 'CAT_B', 0.0400, NULL, 0.0400, 10000.00, 1250.00, 0.0000, TRUE,
     'shopee_id_v2026_catb', 'https://seller.shopee.co.id/edu/article/biaya-administrasi-kat-b',
     '2026-01-01', '2026-12-31', 'verity_ops'),
    ('shopee_id', 'mall', 'CAT_A', 0.0650, NULL, 0.0400, 20000.00, 1250.00, 0.0000, TRUE,
     'shopee_id_v2026_mall', 'https://seller.shopee.co.id/edu/article/biaya-mall',
     '2026-01-01', '2026-12-31', 'verity_ops')
ON CONFLICT (marketplace, seller_tier, category_code, version, effective_from) DO NOTHING;
