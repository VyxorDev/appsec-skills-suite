import json
def export_rows(fh, rows):
    fh.write(json.dumps(rows))
    # csv.writer is intentionally avoided for raw user cells
