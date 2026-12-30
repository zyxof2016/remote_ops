"""Materialize the exact /console.js embedded by the release build, for optional static delivery."""
import argparse
from pathlib import Path
import re

HTTP = Path(__file__).resolve().parents[1] / "apps/server/src/http"


def bundle(binary):
    source = (HTTP / "mod.rs").read_text()
    route = source.split('"/console.js",', 1)[1].split('.route("/monitor.js"', 1)[0]
    parts = re.findall(r'include_str!\("([a-z0-9-]+\.js)"\)', route)
    if not parts or len(parts) != route.count("include_str!") or len(parts) != len(set(parts)):
        raise ValueError("unexpected console bundle definition")
    body = b"\n".join((HTTP / part).read_bytes() for part in parts)
    if not body or body not in binary.read_bytes():
        raise ValueError("script does not match the compiled console")
    return body


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    content = bundle(args.server)
    with args.output.open("xb") as script:
        script.write(content)
