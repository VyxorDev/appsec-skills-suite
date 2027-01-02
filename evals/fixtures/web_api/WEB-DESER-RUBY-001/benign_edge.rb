# Replaced Marshal.load(data) with JSON.parse
def ok(s)
  JSON.parse(s)
end
