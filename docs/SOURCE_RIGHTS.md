# Source rights and third-party notices

## Project source and assets

The snapshot contains project Python and browser source, documentation, tests, screenshots, and the Northstar examples. The source tree does not bundle the imported package dependencies. The [contributors file](../CONTRIBUTORS.md) records maintainer, co-author, and tool-assistance credit.

The redesign uses repository-local HTML, CSS, JavaScript, and line icons with system font fallbacks. The seven screenshots show the application analyzing the generated Northstar inputs. Keep applicable attribution with these assets. The demo uses [a deterministic generator](../examples/make_demo.py), invented text, and reserved example domains. The source test suite constructs synthetic inputs and can inspect operating-system binaries already installed on a host. The source snapshot includes no Windows binaries, Python wheels, fonts, or portable runtime. The project license applies to the material for which the project can grant rights.

## Dependency inventory

The [Python manifest](../pyproject.toml) declares external runtime and development dependencies. Installation resolves packages from the package index. The [Windows wheel lock](../packaging/windows.lock) identifies the separate portable build inputs. Wheel declarations below come from the verified 0.6.0 QA ZIP metadata and accompanying license files. Classifier-only declarations are labeled as such. The package version and authoritative notice must be checked if a dependency is updated or redistributed.

| Declared terms | Locked distributions |
| --- | --- |
| MIT | annotated-doc, annotated-types, anyio, fastapi, h11 (classifier), pefile, pydantic, pydantic-core, typing-inspection |
| MIT-0 | cffi |
| MIT-CMU | Pillow, plus its bundled third-party components |
| BSD-3-Clause | click, idna, pypdf, starlette, uvicorn |
| BSD-2-Clause with retained PIL terms | olefile. [Upstream combined notices](https://raw.githubusercontent.com/decalage2/olefile/v0.47/LICENSE.txt). |
| Apache-2.0 | opentelemetry-api, python-multipart |
| Apache-2.0 OR BSD-3-Clause | cryptography, plus its bundled third-party components |
| PSF-2.0 | typing-extensions |
| BSD-3-Clause | pycparser |
| Public domain declaration with bundled MIT code | pyelftools. Its top-level notice identifies Construct. [Upstream Construct license](https://raw.githubusercontent.com/eliben/pyelftools/v0.33/elftools/construct/LICENSE). |

Development tools are separately installed. The checked pytest release declares MIT, httpx and httpx2 declare BSD-3-Clause, and the optional browser QA library Playwright declares Apache-2.0. Review their package license files if redistributing a development environment. Official GitHub Actions are referenced by commit and fetched at workflow runtime.

## Redistribution scope

- **Source tree.** Retain applicable notices for any third-party material the owner identifies in the tree. A dependency declaration or lock record alone does not ship the dependency.
- **Portable executable.** Separate approval is required. Preserve the CPython license and the LICENSE or equivalent files present for all 23 wheel distributions. Comparing the original and redesigned QA ZIPs found changes to only five UI files. The redesign bundle retains CPython’s license, notice files for all 23 wheel distributions, and 42 unchanged DLL and PYD files. Inventory the native components and check embedded libraries, additional notices, source offers or other conditions, and current advisories before binary distribution. The earlier QA ZIP omitted the standalone Construct license. The updated builder includes the [notice from the pinned pyelftools 0.33 source](https://raw.githubusercontent.com/eliben/pyelftools/52ce435186022bd6b32012a998931fe86c985ec8/elftools/construct/LICENSE) alongside the project license and notice. The installed dependency files retain their own terms. Top-level wheel labels do not cover all nested native components.
- **Project source license.** See [Apache-2.0](../LICENSE) and the [project copyright notice](../NOTICE). Third-party packages retain their upstream terms. The previously verified QA ZIPs predate these notices. The source preview contains no executable bundle.
