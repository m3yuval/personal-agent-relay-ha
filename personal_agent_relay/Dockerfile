FROM docker.io/library/python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS deps
COPY requirements.lock.txt /build/requirements.lock.txt
RUN python -m venv /opt/venv \
    && /opt/venv/bin/python -m pip --isolated --disable-pip-version-check install \
       --index-url https://pypi.org/simple --no-cache-dir --require-hashes \
       --only-binary=:all: -r /build/requirements.lock.txt \
    && /opt/venv/bin/python -m pip check

FROM docker.io/library/python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
LABEL io.hass.type="addon"
WORKDIR /opt/relay
COPY --from=deps /opt/venv /opt/venv
COPY bootstrap.py launcher.py http_probe.py /opt/relay/
COPY source/ /opt/relay/source/
RUN test -f /opt/relay/source/relay_service/application.py && test -f /opt/relay/http_probe.py
ENTRYPOINT ["/opt/venv/bin/python", "-I", "-B", "-u", "/opt/relay/bootstrap.py"]

