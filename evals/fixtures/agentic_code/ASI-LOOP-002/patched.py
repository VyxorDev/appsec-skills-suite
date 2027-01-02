def go(task):
    return retry_agent(task, max_retries=3, timeout=30)
