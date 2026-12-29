FROM python:3.14-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 CLAIRFLUX_DB=/data/policies.sqlite
WORKDIR /srv/clairflux
COPY requirements.txt .
RUN pip install --no-cache-dir --disable-pip-version-check -r requirements.txt && pip check \
    && mkdir /data && chown 10001:10001 /data
COPY *.py demo.json LICENSE ./
COPY connectors ./connectors
COPY static ./static
COPY examples ./examples
USER 10001:10001
EXPOSE 8765
HEALTHCHECK --interval=20s --timeout=5s --start-period=10s --retries=3 CMD ["python","-c","import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/healthz',timeout=3)"]
ENTRYPOINT ["python","app.py"]
CMD ["--bind","0.0.0.0"]
