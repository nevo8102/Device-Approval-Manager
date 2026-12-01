ARG BUILD_FROM=ghcr.io/home-assistant/amd64-base-python:3.12-alpine3.20
FROM ${BUILD_FROM}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /opt/device_approval_gateway

RUN apk add --no-cache \
    ca-certificates \
    libffi \
    openssl

COPY requirements.txt /opt/device_approval_gateway/requirements.txt
RUN pip install --no-cache-dir -r /opt/device_approval_gateway/requirements.txt

COPY gateway /opt/device_approval_gateway/gateway
COPY run.sh /run.sh
RUN chmod a+x /run.sh

CMD [ "/run.sh" ]
