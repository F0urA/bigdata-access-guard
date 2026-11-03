-- Эталон модельного предприятия (примеры рисунков 4–7).
-- Категории данных: pdn — персональные данные, anon — обезличенные.

INSERT INTO matrix_versions (version, approved_by, active)
VALUES (1, 'администратор безопасности', true);

INSERT INTO access_matrix (version, group_name, category, action) VALUES
    (1, 'analysts',      'anon', 'read'),
    (1, 'pdn_operators', 'anon', 'read'),
    (1, 'pdn_operators', 'anon', 'place'),
    (1, 'pdn_operators', 'pdn',  'read'),
    (1, 'pdn_operators', 'pdn',  'place');

-- ivanov уволен: в эталоне заблокирован и членства в группах не имеет
INSERT INTO subjects (version, login, state) VALUES
    (1, 'petrov',   'active'),
    (1, 'sidorova', 'active'),
    (1, 'ivanov',   'blocked');

INSERT INTO subject_groups (version, login, group_name) VALUES
    (1, 'petrov',   'analysts'),
    (1, 'sidorova', 'pdn_operators');

INSERT INTO objects (path, category, state) VALUES
    ('/data/marts/sales', 'anon', 'verified');
