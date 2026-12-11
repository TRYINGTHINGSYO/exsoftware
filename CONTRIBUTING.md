# Contributing

Start with the [roadmap](docs/ROADMAP.md). Use a focused commit and explain how to verify the behavior. For parser changes, include small benign fixtures or generators, document output limits, and run the existing security and full test suites. Keep parser imports in workers. Preserve evidence IDs and report compatibility where possible.

```sh
python -m pip install -e ".[dev]"
python -m pytest -ra
```

Report sensitive concerns via [the security policy](SECURITY.md). Do not attach sensitive exports, credentials or third-party binaries without appropriate rights.

When validating a committed revision from Windows with Ubuntu under WSL, run:

```powershell
python packaging/validate_wsl.py --distribution Ubuntu-24.04 --revision HEAD
```

The runner needs Git on Windows and Python with venv support inside the distro. It creates a fresh environment and installs the development extras. Invoke it after committing the changes you want tested. Pass additional pytest arguments after `--`.

Submit work that you created or that you have permission to contribute. Identify third-party material, its source and license, and any required notices in the pull request. Review AI-assisted code or assets for correctness and provenance before submitting them.

Unless you state otherwise when submitting or a separate written agreement applies, contributions you intentionally submit for inclusion are licensed under [Apache-2.0](LICENSE), as described in section 5. Contributors retain any copyright they hold. See [source rights and credits](docs/SOURCE_RIGHTS.md).
