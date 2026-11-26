-- Local development & integration-test seed data for Docker Compose.
-- Raw dev test keys corresponding to SHA-256 digests below:
--   support-bot (reader) : tg_dev_reader_key
--   ops-bot     (writer) : tg_dev_writer_key
--   legacy-bot  (reader) : tg_dev_revoked_key (revoked = TRUE)

INSERT INTO agent_api_keys (agent_id, role, key_sha256, revoked)
VALUES
    ('support-bot', 'reader', '7e0148f16c1910afc1453f40f5cc80ba5dc2bdeb8f15a793e5822593a718041c', FALSE),
    ('ops-bot',     'writer', 'a8d91b60c2792943bee7a9241f2016e32b84995a941a2711ade3264f3dcaa80c', FALSE),
    ('legacy-bot',  'reader', 'bc51bdd00566533a5e7c6a1963eb561df282dc79d4d04ac40c0ecb3807c77467', TRUE)
ON CONFLICT (agent_id) DO NOTHING;

INSERT INTO registered_tools (server, name, upstream_url, http_method, timeout_ms, risk, egress, fail_open, log_args)
VALUES
    ('crm',     'get_customer', 'http://mock-tools:9000/crm/get_customer', 'POST', 3000, 'low',    FALSE, FALSE, TRUE),
    ('crm',     'http_post',    'http://mock-tools:9000/crm/http_post',    'POST', 5000, 'high',   TRUE,  FALSE, FALSE),
    ('db',      'query',        'http://mock-tools:9000/db/query',         'POST', 3000, 'medium', FALSE, FALSE, TRUE),
    ('web',     'fetch',        'http://mock-tools:9000/web/fetch',        'POST', 5000, 'low',    TRUE,  FALSE, TRUE),
    ('billing', 'refund',       'http://mock-tools:9000/billing/refund',   'POST', 5000, 'high',   FALSE, FALSE, TRUE)
ON CONFLICT (server, name) DO NOTHING;

INSERT INTO role_permissions (role, tool)
VALUES
    ('reader', 'db.query'),
    ('reader', 'crm.get_customer'),
    ('reader', 'web.fetch'),
    ('writer', 'db.query'),
    ('writer', 'crm.get_customer'),
    ('writer', 'crm.http_post'),
    ('writer', 'web.fetch'),
    ('writer', 'billing.refund')
ON CONFLICT (role, tool) DO NOTHING;
