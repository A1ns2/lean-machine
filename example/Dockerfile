FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends libmagic1 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN pip install --no-cache-dir python-magic==0.4.27
COPY app.py .
EXPOSE 9000
CMD ["python3", "app.py"]
