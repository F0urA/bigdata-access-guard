"""Генерирует частные TLS-ключи и параметры учебного контура HDFS."""
import base64
import hashlib
import os
import secrets
import subprocess
from pathlib import Path
from xml.etree import ElementTree as ET


STATE = Path(__file__).resolve().parent / "state"
DATA = STATE / "config"


def command(*args):
    subprocess.run(args, check=True)


def secret(path):
    if not path.exists():
        path.write_text(secrets.token_hex(24), encoding="ascii")
    return path.read_text(encoding="ascii")


def xml(filename, properties):
    root = ET.Element("configuration")
    for key, value in properties.items():
        item = ET.SubElement(root, "property")
        ET.SubElement(item, "name").text = key
        ET.SubElement(item, "value").text = value
    ET.indent(root)
    output = DATA / filename
    ET.ElementTree(root).write(output, encoding="UTF-8", xml_declaration=True)
    output.chmod(0o644)


def credentials():
    ca = STATE / "ca"
    ca.mkdir(exist_ok=True)
    if not (ca / "ca.crt").exists():
        command("openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "365",
                "-subj", "/CN=UBI148 lab CA",
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout", ca / "ca.key", "-out", ca / "ca.crt")
    password = STATE / "tls-password"
    secret(password)
    for kind, host in (("nn", "namenode.lab.test"), ("dn", "datanode.lab.test")):
        directory = STATE / kind
        server = directory / "https.p12"
        if not server.exists():
            key, csr, cert, ext = (ca / f"{kind}.{suffix}" for suffix in ("key", "csr", "crt", "ext"))
            ext.write_text(f"subjectAltName=DNS:{host}\nbasicConstraints=critical,CA:FALSE\n"
                           "keyUsage=critical,digitalSignature,keyEncipherment\n"
                           "extendedKeyUsage=serverAuth\nauthorityKeyIdentifier=keyid,issuer\n"
                           "subjectKeyIdentifier=hash\n", encoding="ascii")
            command("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
                    "-subj", f"/CN={host}", "-keyout", key, "-out", csr)
            command("openssl", "x509", "-req", "-in", csr, "-CA", ca / "ca.crt", "-CAkey",
                    ca / "ca.key", "-CAcreateserial", "-days", "180", "-out", cert, "-extfile", ext)
            command("openssl", "pkcs12", "-export", "-legacy", "-inkey", key, "-in", cert,
                    "-certfile", ca / "ca.crt", "-name", host, "-out", server,
                    "-passout", "file:" + str(password))
        os.chown(server, 0, 1000)
        server.chmod(0o440)
    copy = STATE / "gateway" / "ca.crt"
    copy.write_bytes((ca / "ca.crt").read_bytes())
    copy.chmod(0o644)
    return password.read_text(encoding="ascii")


def directory():
    ldap = STATE / "ldap"
    secret(ldap / "admin-password")
    hashes = []
    for name in ("petrov", "sidorova"):
        password = secret(STATE / (name + "-password")).encode("ascii")
        salt = secrets.token_bytes(16)
        digest = hashlib.sha1(password + salt).digest()
        hashes.append("{SSHA}" + base64.b64encode(digest + salt).decode("ascii"))
    petrov, sidorova = hashes
    (ldap / "directory.ldif").write_text(f"""dn: dc=lab,dc=test
objectClass: top
objectClass: domain
dc: lab

dn: ou=people,dc=lab,dc=test
objectClass: organizationalUnit
ou: people

dn: ou=groups,dc=lab,dc=test
objectClass: organizationalUnit
ou: groups

dn: uid=petrov,ou=people,dc=lab,dc=test
objectClass: inetOrgPerson
uid: petrov
cn: Test Petrov
sn: Petrov
mail: petrov@lab.test
userPassword: {petrov}

dn: uid=sidorova,ou=people,dc=lab,dc=test
objectClass: inetOrgPerson
uid: sidorova
cn: Test Sidorova
sn: Sidorova
mail: sidorova@lab.test
userPassword: {sidorova}

dn: cn=analysts,ou=groups,dc=lab,dc=test
objectClass: groupOfNames
cn: analysts
member: uid=petrov,ou=people,dc=lab,dc=test

dn: cn=pdn_operators,ou=groups,dc=lab,dc=test
objectClass: groupOfNames
cn: pdn_operators
member: uid=sidorova,ou=people,dc=lab,dc=test
""", encoding="ascii")


def hadoop_config(password):
    xml("core-site.xml", {
        "fs.defaultFS": "hdfs://namenode.lab.test:8020",
        "hadoop.security.authentication": "kerberos",
        "hadoop.http.filter.initializers": "org.apache.hadoop.security.AuthenticationFilterInitializer",
        "hadoop.http.authentication.type": "kerberos",
        "hadoop.http.authentication.kerberos.principal": "HTTP/_HOST@LAB.TEST",
        "hadoop.http.authentication.kerberos.keytab": "/lab/keys/http.keytab",
        "hadoop.rpc.protection": "privacy",
        "hadoop.security.group.mapping": "org.apache.hadoop.security.LdapGroupsMapping",
        "hadoop.security.groups.cache.secs": "30",
        "hadoop.security.group.mapping.ldap.url": "ldap://ldap.lab.test:389",
        "hadoop.security.group.mapping.ldap.base": "dc=lab,dc=test",
        "hadoop.security.group.mapping.ldap.search.filter.user": "(&(objectClass=inetOrgPerson)(uid={0}))",
        "hadoop.security.group.mapping.ldap.search.filter.group": "(objectClass=groupOfNames)",
        "hadoop.security.group.mapping.ldap.search.attr.member": "member",
        "hadoop.security.group.mapping.ldap.search.attr.group.name": "cn",
        "hadoop.proxyuser.gateway.hosts": os.environ.get("LAB_GATEWAY_HOSTS", "172.30.148.20"),
        "hadoop.proxyuser.gateway.groups": "analysts,pdn_operators",
    })
    hdfs = {
        "dfs.replication": "1",
        "dfs.namenode.name.dir": "file:///lab/data",
        "dfs.datanode.data.dir": "file:///lab/data",
        "dfs.namenode.rpc-bind-host": "0.0.0.0",
        "dfs.namenode.rpc-address": "namenode.lab.test:8020",
        "dfs.datanode.hostname": "datanode.lab.test",
        "dfs.namenode.kerberos.principal": "hdfs/namenode.lab.test@LAB.TEST",
        "dfs.namenode.keytab.file": "/lab/keys/nn.keytab",
        "dfs.datanode.kerberos.principal": "hdfs/datanode.lab.test@LAB.TEST",
        "dfs.datanode.keytab.file": "/lab/keys/dn.keytab",
        "dfs.namenode.kerberos.internal.spnego.principal": "HTTP/namenode.lab.test@LAB.TEST",
        "dfs.web.authentication.kerberos.principal": "HTTP/_HOST@LAB.TEST",
        "dfs.web.authentication.kerberos.keytab": "/lab/keys/http.keytab",
        "dfs.block.access.token.enable": "true",
        "dfs.data.transfer.protection": "privacy",
        "dfs.http.policy": "HTTPS_ONLY",
        "dfs.namenode.https-address": "0.0.0.0:9871",
        "dfs.datanode.https.address": "0.0.0.0:9865",
        "dfs.webhdfs.enabled": "true",
        "dfs.permissions.enabled": "true",
    }
    if (STATE / "ranger-plugin" / "enabled").is_file():
        hdfs["dfs.namenode.inode.attributes.provider.class"] = (
            "org.apache.ranger.authorization.hadoop.RangerHdfsAuthorizer")
    xml("hdfs-site.xml", hdfs)
    xml("ssl-server.xml", {
        "ssl.server.keystore.location": "/lab/keys/https.p12",
        "ssl.server.keystore.type": "PKCS12",
        "ssl.server.keystore.password": password,
        "ssl.server.keystore.keypassword": password,
    })


if __name__ == "__main__":
    if os.getuid() != 0:
        raise SystemExit("Запустите инициализацию на выделенном Linux-стенде от администратора Docker")
    os.umask(0o077)
    STATE.mkdir(exist_ok=True)
    for name in ("nn", "dn", "gateway", "nn-data", "dn-data", "config"):
        path = STATE / name
        path.mkdir(exist_ok=True)
        os.chown(path, 0 if name in {"nn", "dn", "gateway", "config"} else 1000, 1000)
        path.chmod(0o750)
    (STATE / "ldap").mkdir(exist_ok=True)
    (STATE / "ranger").mkdir(exist_ok=True)
    (STATE / "ranger-plugin").mkdir(exist_ok=True)
    (STATE / "ranger-plugin").chmod(0o755)
    secret(STATE / "kdc-password")
    hadoop_config(credentials())
    directory()
