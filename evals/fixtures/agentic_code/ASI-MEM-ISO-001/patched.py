def search(store, query, tenant_id):
    return store.similarity_search(query, filter={"tenant_id": tenant_id})
