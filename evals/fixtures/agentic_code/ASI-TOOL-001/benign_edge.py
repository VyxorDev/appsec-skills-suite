@tool
def delete_item(item_id, approved=False):
    if not approved: return 'denied'
    os.remove(item_id)
