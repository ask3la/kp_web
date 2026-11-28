FROM python:3.11-slim
WORKDIR /opt/costor
ENV PYTHONUNBUFFERED=1
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
RUN groupadd -g 11111 labs
RUN useradd --no-log-init -u 11111 -g labs labs
RUN mkdir -p /data/main /data/agent /opt/costor/stored_files /opt/costor/tmp_transfers
RUN touch /data/main/.volume /data/agent/.volume
RUN chown -R labs:labs /data
RUN chown -R labs:labs /opt/costor
COPY app ./app
COPY frontend ./frontend
COPY agent ./agent
USER labs
EXPOSE 8000 5000
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port 8000"]
