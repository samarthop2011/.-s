FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends tor ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY idrach ./idrach

ENV IH_ROOT=/app IH_DATA=/app/data IH_TOR=1 \
    IH_TOR_SOCKS=127.0.0.1:9050 IH_TOR_CONTROL=127.0.0.1:9051 \
    IH_DASHBOARD=0.0.0.0:8787

EXPOSE 8787
CMD ["sh","-c","tor --SocksPort 127.0.0.1:9050 --ControlPort 127.0.0.1:9051 --CookieAuthentication 0 --DataDirectory /tmp/tor & sleep 8; exec python -m idrach run"]
