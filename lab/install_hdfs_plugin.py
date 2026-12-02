"""Подключает проверенный выпуск плагина HDFS и готовит конфигурацию NameNode."""
import hashlib
import os
import shutil
import sys
import tarfile
from pathlib import Path

from init_hdfs import STATE, credentials, hadoop_config, xml


def main():
    if os.getuid() != 0:
        raise SystemExit("Установщик запускает администратор Docker")
    archive = Path(sys.argv[1]).resolve()
    if archive.name != "ranger-2.7.0-hdfs-plugin.tar.gz":
        raise SystemExit("Ожидается официальный HDFS-плагин Ranger 2.7.0")
    expected = Path(str(archive) + ".sha512").read_text(encoding="ascii").split()[0]
    with archive.open("rb") as source:
        if hashlib.file_digest(source, "sha512").hexdigest() != expected:
            raise SystemExit("SHA-512 архива Ranger не совпадает")
    plugin = STATE / "ranger-plugin"
    plugin.mkdir(exist_ok=True)
    plugin.chmod(0o755)
    unpacked = plugin / "ranger-2.7.0-hdfs-plugin"
    if not (plugin / "lib").exists():
        with tarfile.open(archive, "r:gz") as release:
            release.extractall(path=plugin, filter="data")
        shutil.copytree(unpacked / "lib", plugin / "lib")
    library = plugin / "lib"
    # NameNode uses UID 1000 on the read-only library mount.
    library.chmod(0o755)
    for path in library.rglob("*"):
        if path.is_dir() and not path.is_symlink():
            path.chmod(0o755)
    xml("ranger-hdfs-security.xml", {
        "ranger.plugin.hdfs.service.name": "ubi148-hdfs",
        "ranger.plugin.hdfs.policy.rest.url": "http://ranger.lab.test:6080",
        "ranger.plugin.hdfs.policy.cache.dir": "/lab/data/ranger-cache",
        "ranger.plugin.hdfs.policy.pollIntervalMs": "10000",
    })
    xml("ranger-hdfs-audit.xml", {"xasecure.audit.is.enabled": "true"})
    (plugin / "enabled").touch()
    hadoop_config(credentials())


if __name__ == "__main__":
    main()
