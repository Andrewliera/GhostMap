import json


def write_output(data, filename="ghostmap.json"):
    with open(filename, "w") as f:
        json.dump(data, f, indent=2)
