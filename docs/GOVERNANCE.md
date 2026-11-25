<!-- SPDX-License-Identifier: Apache-2.0 -->
# Governance and the name

## Who decides

qauth is maintained by the Qubdi team. The maintainers review and merge changes, decide what goes into a release, and handle security reports. Decisions are made in the open, in issues and pull requests, and we aim for agreement; where there is none, the maintainers decide and give their reason. To become a maintainer, contribute steadily and ask an existing one.

## Security problems

Report them privately as described in [SECURITY.md](../SECURITY.md). Do not open a public issue.

## The name

The code is Apache 2.0, which gives no right to use the project's name or logo (section 6). Practically:

- You may say that your product is *based on* or *compatible with* qauth.
- A fork, or a modified version you distribute, should use a different name and logo, and must not suggest that it is the official project or endorsed by it.
- The project and the repository are called QAuth. What is released is the container image `qauth-server` and the TypeScript client `@qubdi/qauth-client`; the Python code inside the image (`qubdi-auth`) is not published. Other packages on public registries called `qauth` are unrelated projects.
