def run(retrieved):
    args = validate_tool_args(retrieved)
    return execute_tool(args)
