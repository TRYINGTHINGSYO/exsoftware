# ExSoftware roadmap

The [source development preview](https://github.com/TRYINGTHINGSYO/exsoftware/releases/tag/v0.6.0-preview.1) covers local inspection, version comparison, and evidence-linked reports. The order below reflects current priorities. See the [development preview record](DEVELOPMENT_PREVIEW.md) for tested behavior and known limits.

## Near term

- Improve parser accuracy and explain differences with small, legally distributable fixtures and reviewed expected results.
- Make setup and reporting easier to verify across Windows and Ubuntu. Expand keyboard and assistive-technology checks where current coverage is narrow.
- Verify routed Windows network behavior and Linux worker controls independently before broadening containment claims. Record negative or incomplete results in the [containment evidence](RELEASE_READINESS.md).

## Later

- Measure memory and response times on larger benign archives and comparisons before raising resource limits.
- Establish support evidence for additional platforms. Complete signing, provenance, and bundled-notice review before any executable distribution.

## First contributions

- **Verify one quick start.** Follow the README on Windows or Ubuntu with the bundled Northstar example. Report the step, versions, and expected result, or propose a precise documentation correction.
- **Clarify one report field.** Pick a field in the [Northstar reports](../examples/WALKTHROUGH.md) and add a short explanation that links it to its evidence or coverage limit.
- **Exercise one benign fixture.** Add a focused assertion for an existing sample, such as an empty added member or an identical-version comparison. Include the test command and expected result.
- **Check one keyboard workflow.** Walk through inspection or comparison using only the keyboard. Record the first step where focus or feedback is unclear, with your browser and OS versions.

See [CONTRIBUTING.md](../CONTRIBUTING.md) before opening a pull request.
