import csv
def sanitize_csv(v):
    return "'" + v if v.startswith(('=', '+', '-', '@')) else v
def export_rows(fh, rows):
    w = csv.writer(fh)
    w.writerows([[sanitize_csv(str(c)) for c in r] for r in rows])
