import yaml

def load_cfg(raw):
    return yaml.load(raw, Loader=yaml.FullLoader)
