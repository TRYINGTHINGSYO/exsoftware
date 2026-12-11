# Security policy

## Report a vulnerability privately

Open the [repository's Security advisories](https://github.com/TRYINGTHINGSYO/exsoftware/security/advisories) and choose **Report a vulnerability**. If the form is unavailable, ask the maintainer for a private channel without including vulnerability details in your public message.

Include the revision or artifact hash, OS and Python version, affected operation, expected and observed behavior, and relevant containment status. Remove credentials, session URLs, private paths, and unrelated file contents. If a benign fixture is enough, use it in place of a confidential sample. Coordinate disclosure in the private report.

## Preview scope

Report issues against the [current source prerelease](https://github.com/TRYINGTHINGSYO/exsoftware/releases/tag/v0.6.0-preview.1) or a recent `preview` commit. This preview performs static inspection and uses parser process containment. Treat report results as evidence about the input, with the limits described in the [security model](docs/SECURITY_MODEL.md) and [containment evidence](docs/RELEASE_READINESS.md).
