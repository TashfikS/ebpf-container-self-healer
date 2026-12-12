FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping && rm -rf /var/lib/apt/lists/*
COPY app.py index.html /app/
LABEL selfhealer.watch="true"
CMD ["python3", "-u", "/app/app.py"]
