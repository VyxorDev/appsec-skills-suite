def run(retrieved):
    safe = validate_tool_args(retrieved)
    return execute_tool(safe)
