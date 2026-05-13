FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap-dev tcpdump && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/

ENV PS_API_PORT=8000
EXPOSE 8000
# NET_RAW capability is required for live capture; the docker-compose grants it.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
