def build_prompt(retrieved):
    ctx = sanitize_context(retrieved)
    system_prompt = f"Answer using: {ctx}"
    return system_prompt
