from defusedxml import ElementTree as ET

def parse(path):
    return ET.parse(path)
