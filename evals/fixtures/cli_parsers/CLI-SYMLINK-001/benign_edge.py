def parse_records(rows):
    return [r.strip() for r in rows]  # avoid tf.extract(member)
