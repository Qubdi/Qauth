<!-- SPDX-License-Identifier: Apache-2.0 -->
# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private vulnerability reporting (the repository's Security tab, "Report a vulnerability"). Include the version, what you did, what you expected and what happened.

You can expect an acknowledgement within a few working days. Fixes ship as patch releases of the affected release (the `qauth-server` image or `@qubdi/qauth-client`) and are listed in [CHANGELOG.md](CHANGELOG.md).

## Supported versions

qauth is pre-release (0.1.0, not yet published). Once released, only the latest minor version of the server image and of the client receives security fixes.

## Scope

The design, its assumptions and the known limits are in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md). It has not had an external security review.
