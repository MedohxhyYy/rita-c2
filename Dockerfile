# language: Dockerfile, file: Dockerfile (flat repo root for GitHub web upload), target: Render Free Web Service
# Render يوفّر HTTPS تلقائياً على *.onrender.com، فالسيرفر يشتغل HTTP داخلي على $PORT
FROM python:3.11-slim
WORKDIR /srv
COPY rita_server.py ./
COPY RHM-RITA-v3.apk RHM-RITA-v3-clean.apk version.json ./downloads/
ENV RITA_PORT=10000 RITA_NO_TLS=1
EXPOSE 10000
CMD ["python3", "rita_server.py"]
