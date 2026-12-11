"""Build the two inert Northstar demo bundles with deterministic ZIP metadata."""
import argparse
import io
import zipfile
from pathlib import Path


def make_zip(entries):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, content in sorted(entries.items()):
            info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, content)
    return output.getvalue()


def bundle(version):
    after = version == 2
    helper = b'import json\n'
    if after:
        helper += b'import socket\n'
    plugin = make_zip({
        "check.py": helper + f'\nUPDATE_FEED = "https://updates.example.test/v{version}/manifest.json"\n'.encode(),
        "README.txt": b"An inert fixture for static inspection. No code calls the declared endpoint.\n",
    })
    files = {
        "plugins/healthcheck.zip": plugin,
        "app.py": b'import json\n\nTITLE = "Northstar status"\n',
        "settings.json": f'{{"version": {version}, "mode": "manual"}}\n'.encode(),
    }
    files["release-notes.txt" if after else "quickstart.txt"] = (
        b"Prototype release notes.\n" if after else b"Prototype quickstart.\n"
    )
    return make_zip(files)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path(__file__).parent)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    for version in (1, 2):
        (args.output / f"northstar-v{version}.zip").write_bytes(bundle(version))


if __name__ == "__main__":
    main()
