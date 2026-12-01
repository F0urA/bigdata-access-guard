"""Готовит отдельную учётную запись LDAP и параметры Ranger UserSync."""
import base64
import hashlib
import os
import secrets
import sys
from pathlib import Path

from init_ranger import STATE, password_file, write_properties


def main():
    os.umask(0o077)
    base = "dc=lab,dc=test"
    users = "ou=people," + base
    bind = "uid=svc-ranger," + users
    bind_password = password_file("ldap-bind-password")
    salt = secrets.token_bytes(16)
    password_hash = base64.b64encode(hashlib.sha1(bind_password.encode() + salt).digest() + salt).decode()
    (STATE.parent / "ldap" / "usersync-entry.ldif").write_text(
        f"dn: {bind}\nobjectClass: inetOrgPerson\nuid: svc-ranger\n"
        f"cn: Ranger UserSync\nsn: UserSync\nuserPassword: {{SSHA}}{password_hash}\n", encoding="ascii")
    write_properties(Path(sys.argv[1]), {
        "POLICY_MGR_URL": "http://ranger.lab.test:6080",
        "rangerUsersync_password": password_file("usersync-password"),
        "SYNC_SOURCE": "ldap",
        "SYNC_INTERVAL": "1",
        "SYNC_LDAP_URL": "ldap://ldap.lab.test:389",
        "SYNC_LDAP_BIND_DN": bind,
        "SYNC_LDAP_BIND_PASSWORD": bind_password,
        "SYNC_LDAP_DELTASYNC": "false",
        "SYNC_LDAP_SEARCH_BASE": base,
        "SYNC_LDAP_USER_SEARCH_BASE": users,
        "SYNC_LDAP_USER_OBJECT_CLASS": "inetOrgPerson",
        "SYNC_LDAP_USER_NAME_ATTRIBUTE": "uid",
        "SYNC_LDAP_USER_SEARCH_FILTER": "(!(uid=svc-ranger))",
        "SYNC_GROUP_SEARCH_ENABLED": "true",
        "SYNC_GROUP_USER_MAP_SYNC_ENABLED": "true",
        "SYNC_GROUP_SEARCH_BASE": "ou=groups," + base,
        "SYNC_GROUP_OBJECT_CLASS": "groupOfNames",
        "SYNC_GROUP_NAME_ATTRIBUTE": "cn",
        "SYNC_GROUP_MEMBER_ATTRIBUTE_NAME": "member",
    }, STATE / "usersync.properties")


if __name__ == "__main__":
    main()
