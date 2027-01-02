require 'json'

def parse_payload(raw)
  JSON.parse(raw, symbolize_names: true)
end
