FROM python:3.11-slim-bookworm

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /data/cowrie-logs /data/tty /data/quarantine

EXPOSE 8444

CMD ["python3", "app.py"]
