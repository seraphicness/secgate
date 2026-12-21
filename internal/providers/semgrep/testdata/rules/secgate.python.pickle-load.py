import json
import pickle

def load(data, f):
    # ruleid: secgate.python.pickle-load
    a = pickle.loads(data)
    # ruleid: secgate.python.pickle-load
    b = pickle.load(f)
    # ok: secgate.python.pickle-load
    c = json.loads(data)
    return a, b, c
