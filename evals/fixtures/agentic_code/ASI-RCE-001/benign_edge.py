import ast
import json

def parse_structured(response: str) -> dict:
    return json.loads(response)

def parse_literal(expr: str):
    return ast.literal_eval(expr)
