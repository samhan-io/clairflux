FROM python:3.14-slim AS ad
ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/lab
RUN apt-get update && apt-get install -y --no-install-recommends samba-ad-dc samba-ad-provision samba-dsdb-modules openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /lab
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py ./
COPY connectors ./connectors
COPY static ./static
COPY examples ./examples
COPY lab/*.py ./lab/
