# SPDX-License-Identifier: Apache-2.0
# Build from the repository root:  docker build -f server/Dockerfile -t qauth-server .
FROM python:3.15-slim AS build
WORKDIR /src
RUN pip install --no-cache-dir build
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY server ./server
RUN python -m build --wheel --outdir /dist . && python -m build --wheel --outdir /dist ./server

FROM python:3.15-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY --from=build /dist /dist
# Install our own wheel first, by path, with its extras. The server wheel then finds its dependency
# already satisfied locally, so a lookalike package on the public index can never be picked up.
RUN pip install --no-cache-dir "$(ls /dist/qubdi_qauth-*.whl)[fastapi,postgres,redis]" \
 && pip install --no-cache-dir /dist/qauth_server-*.whl \
 && rm -rf /dist
RUN useradd --system --uid 10001 --no-create-home qauth
USER 10001
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/auth/health', timeout=2).status == 200 else 1)"
CMD ["qauth-server"]
