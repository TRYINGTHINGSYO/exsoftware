# Contributing to ExSoftware

Start with the [roadmap and first contributions](docs/ROADMAP.md). Search the [issue tracker](https://github.com/TRYINGTHINGSYO/exsoftware/issues) before opening an issue. For larger changes, describe the problem, intended outcome, and verification approach in an issue before starting.

## Set up and verify

Base new contributions on `preview`. Follow the [source setup](README.md#run-from-source) to create a virtual environment. Activate it or use its Python executable, then install the development extras and run the suite.

```sh
python -m pip install -e ".[dev]"
python -m pytest -ra
```

When validating a committed revision from Windows with Ubuntu under WSL, run:

```powershell
python packaging/validate_wsl.py --distribution Ubuntu-24.04 --revision HEAD
```

The WSL runner needs Git on Windows and Python with virtual environment support in the distribution. It creates a fresh environment and installs the development extras. Pass additional pytest arguments after `--`.

Keep each pull request focused. Describe the behavior, the checks you ran, and any platform limitations. For parser changes, use small benign fixtures or generators, document coverage limits, and run the full suite. Keep parser imports inside workers and preserve report and evidence compatibility. [Architecture and trust boundaries](docs/PIPELINE.md)

## Share material responsibly

Use the [private security route](SECURITY.md) for potential vulnerabilities. Remove sensitive paths, tokens, reports, and sample data from public issues and pull requests. Include only fixtures you are entitled to redistribute.

Identify third-party material, its source and license, and required notices. Review AI-assisted contributions for correctness and provenance. Unless a separate agreement applies or you state otherwise when submitting, contributions intentionally submitted for inclusion are licensed under [Apache-2.0](LICENSE), as described in section 5. Contributors retain any copyright they hold. [Source rights and credits](docs/SOURCE_RIGHTS.md)
