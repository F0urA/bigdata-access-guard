INSERT INTO objects (path, category, state) VALUES
    ('/data/marts/sales/report.txt', 'anon', 'verified'),
    ('/data/marts/sales/large.bin', 'anon', 'verified'),
    ('/data/marts/hr/private.txt', 'pdn', 'verified')
ON CONFLICT DO NOTHING;
