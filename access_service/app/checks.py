"""Этапы 1–5 комплексной проверки запроса (таблица 9)."""
import re

import jwt

# операции WebHDFS и действия эталонной матрицы; операция, которой
# нет в словаре, не разрешается ни одной строкой матрицы
OPERATIONS = {
    "OPEN": "read", "GETFILESTATUS": "read",
    "LISTSTATUS": "read", "GETXATTRS": "read",
    "MKDIRS": "place", "CREATE": "place", "SETXATTR": "place",
}
CATEGORY_XATTR = "user.category"


class Denied(Exception):
    """Проверка не пройдена: код ответа, номер этапа, основание."""

    def __init__(self, status, stage, reason):
        super().__init__(reason)
        self.status, self.stage, self.reason = status, stage, reason


def verify_token(token, jwks, issuer, audience, *, with_subject_id=False):
    """Этап 1: подпись и срок действия токена Keycloak."""
    if not token:
        raise Denied(401, 1, "токен доступа не предъявлен")
    try:
        key = jwks.get_signing_key_from_jwt(token).key
        claims = jwt.decode(
            token, key, algorithms=["RS256"], issuer=issuer, audience=audience,
            options={"require": ["exp", "iat", "iss", "aud", "sub",
                                 "preferred_username"]})
    except jwt.PyJWKClientConnectionError:
        raise Denied(503, 1, "ключи области Keycloak недоступны")
    except jwt.PyJWTError:
        raise Denied(401, 1, "токен отклонён")
    login, subject_id = claims["preferred_username"], claims["sub"]
    if (not isinstance(login, str) or not re.fullmatch(r"[a-z][a-z0-9._-]{0,63}", login)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", subject_id)):
        raise Denied(401, 1, "недопустимый идентификатор субъекта")
    return (login, subject_id) if with_subject_id else login


def check_ready(snapshot, subject, obj):
    """Этап 2: безопасный отказ при непригодных данных (С3)."""
    if not snapshot.is_fresh():
        raise Denied(503, 2, "снимок эталона устарел")
    if subject is None or obj is None:
        raise Denied(503, 2, "атрибуты не получены из PIP")


def check_subject(ref, login, subject):
    """Этап 3: запись активна в каталоге и в эталоне (С2)."""
    if not subject["enabled"]:
        raise Denied(403, 3, "запись заблокирована в каталоге")
    if ref.subjects.get(login) != "active":
        raise Denied(403, 3, "запись не активна в эталоне")


def declared_category(op, params):
    """Категория, которую заявляет субъект при размещении данных."""
    if op == "MKDIRS":
        return params.get("category")
    if op == "SETXATTR" and params.get("xattr.name") == CATEGORY_XATTR:
        return params.get("xattr.value")
    return None


def check_object(obj, op, action, declared):
    """Этап 4: категория определена; для чтения объект проверен (С1)."""
    if op == "MKDIRS" and declared is None:
        # иначе каталог создаётся по категории родителя мимо реестра
        raise Denied(403, 4, "каталог создаётся без категории")
    if (declared or obj["category"]) is None:
        raise Denied(403, 4, "категория данных не определена")
    if action == "read" and obj["state"] != "verified":
        raise Denied(403, 4, "объект не проверен policy-guard")


def check_permission(ref, login, subject, obj, action, declared):
    """Этап 5: матрица разрешает действие подтверждённой группе.

    Группа учитывается, только если членство в ней подтверждено и
    каталогом, и эталонным перечнем. Смена категории требует права
    размещения и для прежней, и для новой категории.
    """
    groups = set(subject["groups"]) & ref.groups.get(login, set())
    for category in {obj["category"], declared} - {None}:
        if not any((g, category, action) in ref.matrix
                   for g in groups):
            raise Denied(403, 5, "матрица не разрешает %s для %s"
                         % (action, category))
    return groups
