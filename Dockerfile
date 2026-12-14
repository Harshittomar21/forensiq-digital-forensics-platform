FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY forensics_app.py forensiq_backup.py README.md ./
COPY forensics_web ./forensics_web

RUN mkdir -p /app/forensiq_data /app/output/pdf
EXPOSE 8088

CMD ["python3", "forensics_app.py"]
