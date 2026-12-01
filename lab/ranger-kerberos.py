"""Настраивает Kerberos для штатных защищённых API загрузки Ranger."""
import sys
from xml.etree import ElementTree as ET


filename = sys.argv[1]
tree = ET.parse(filename)
root = tree.getroot()
properties = {element.findtext("name"): element for element in root.findall("property")}
settings = {
    "hadoop.security.authentication": "kerberos",
    "ranger.spnego.kerberos.principal": "HTTP/ranger.lab.test@LAB.TEST",
    "ranger.spnego.kerberos.keytab": "/run/lab/ranger.keytab",
    "ranger.admin.kerberos.principal": "rangeradmin/ranger.lab.test@LAB.TEST",
    "ranger.admin.kerberos.keytab": "/run/lab/ranger.keytab",
}
for name, value in settings.items():
    item = properties.get(name)
    if item is None:
        item = ET.SubElement(root, "property")
        ET.SubElement(item, "name").text = name
        ET.SubElement(item, "value")
    item.find("value").text = value
tree.write(filename, encoding="UTF-8", xml_declaration=True)
