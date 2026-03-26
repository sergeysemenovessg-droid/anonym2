FROM python:3.12-slim

WORKDIR /app

# System deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Create data directory
RUN mkdir -p /app/anonym2/data

EXPOSE 8000

ENV ANONYM2_HOST=0.0.0.0
ENV ANONYM2_PORT=8000
ENV ANONYM2_OPEN_BROWSER=false

CMD ["python", "-m", "anonym2"]
