import lxml.etree
def parse_xml(data):
    parser = lxml.etree.XMLParser(resolve_entities=False)
    return lxml.etree.fromstring(data, parser=parser)
