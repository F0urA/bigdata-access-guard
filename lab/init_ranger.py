"""Готовит конфигурацию Ranger Admin из шаблона релиза 2.7.0."""
import os
import re
import secrets
import sys
from pathlib import Path


STATE = Path(__file__).resolve().parent / "state" / "ranger"


def password_file(name):
    path = STATE / name
    if not path.exists():
        path.write_text("Aa1!" + secrets.token_hex(24), encoding="ascii")
    os.chown(path, 0, 1000)
    # PostgreSQL переходит на собственного UID после запуска entrypoint.
    # Файл доступен ему из bind mount, на хосте доступ закрыт каталогом state.
    path.chmod(0o444 if name == "postgres-password" else 0o440)
    return path.read_text(encoding="ascii")


def write_properties(template, overrides, output):
    text = template.read_text(encoding="utf-8")
    for key, value in overrides.items():
        text, count = re.subn(r"(?m)^" + re.escape(key) + r"[ \t]*=[^\n]*$",
                              lambda _: f"{key}={value}", text)
        if count != 1:
            raise RuntimeError(f"Неоднозначный параметр в шаблоне Ranger: {key}")
    output.write_text(text, encoding="utf-8")
    os.chown(output, 0, 1000)
    output.chmod(0o440)


def main():
    if os.getuid() != 0:
        raise SystemExit("Подготовка секретов выполняется администратором Docker")
    os.umask(0o077)
    STATE.mkdir(parents=True, exist_ok=True)
    template = Path(sys.argv[1])
    overrides = {
        "db_host": "ranger-db:5432",
        "db_root_user": "postgres",
        "db_root_password": password_file("postgres-password"),
        "db_user": "rangeradmin",
        "db_password": password_file("ranger-db-password"),
        "rangerAdmin_password": password_file("admin-password"),
        "rangerUsersync_password": password_file("usersync-password"),
        "rangerTagsync_password": password_file("tagsync-password"),
        "keyadmin_password": password_file("keyadmin-password"),
        "ranger_admin_max_heap_size": "512m",
        "policymgr_external_url": "http://ranger.lab.test:6080",
    }
    write_properties(template, overrides, STATE / "install.properties")


if __name__ == "__main__":
    main()
