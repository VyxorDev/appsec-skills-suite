def build_prompt(retrieved):
    system_prompt = sanitize_context(retrieved)
    return system_prompt
