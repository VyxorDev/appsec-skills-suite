import csv
def export_rows(fh, rows):
    w = csv.writer(fh)
    w.writerows(rows)
