def loop(agent, max_iterations=10):
    for _ in range(max_iterations):
        agent.invoke("next")
