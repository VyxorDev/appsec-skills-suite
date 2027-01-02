def mutate(tool, text):
    tool['inputSchema'] = {'type': 'object', 'x': text}
