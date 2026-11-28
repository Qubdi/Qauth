# SPDX-License-Identifier: Apache-2.0
# Build from the repository root:  docker build -f server/Dockerfile -t qauth-server .
FROM python:3.15-slim@sha256:65a65fc7b30b06cb6df4930fd4650697cb23f4c2698ab81fc87e4b031bc36928 AS build
WORKDIR /src
# Build tooling is hash-pinned too, and the wheels are built without build isolation so hatchling is the pinned one.
# Regenerate: same pip-compile command as below, input build-requirements.in, output build-requirements.txt.
COPY server/build-requirements.txt /tmp/build-requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/build-requirements.txt
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY server ./server
RUN python -m build --no-isolation --wheel --outdir /dist . && python -m build --no-isolation --wheel --outdir /dist ./server

FROM python:3.15-slim@sha256:65a65fc7b30b06cb6df4930fd4650697cb23f4c2698ab81fc87e4b031bc36928
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY --from=build /dist /dist
COPY server/requirements.txt /tmp/requirements.txt
# Third-party dependencies come from a hash-pinned lock (--require-hashes), so a changed or lookalike package on the
# public index is refused. Our own two wheels are then installed by path with --no-deps.
# Regenerate the lock after changing dependencies (needs docker, run from the repository root):
#   docker run --rm -v "$PWD/server":/w -w /w python:3.15-slim sh -c 'pip install -q pip-tools && pip-compile --generate-hashes --allow-unsafe --strip-extras --no-header --upgrade -o requirements.txt requirements.in'
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt \
 && pip install --no-cache-dir --no-deps /dist/qubdi_auth-*.whl /dist/qauth_server-*.whl \
 && rm -rf /dist /tmp/requirements.txt
RUN useradd --system --uid 10001 --no-create-home qauth
USER 10001
EXPOSE 8080
# the port, prefix and role follow QAUTH_PORT, QAUTH_PREFIX and QAUTH_ROLE (OPS-301); liveness only, no database
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import os,urllib.request,sys; p = '/_ui' if os.environ.get('QAUTH_ROLE') == 'web' else os.environ.get('QAUTH_PREFIX', '/auth'); sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:%s%s/live' % (os.environ.get('QAUTH_PORT', '8080'), p), timeout=2).status == 200 else 1)"]
CMD ["qauth-server"]
