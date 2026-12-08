FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && mkdir /data && chown 10001:10001 /data
COPY app.py direct_messages.py virtual_identity.py .
COPY static ./static
USER 10001:10001
EXPOSE 8080
CMD ["python", "app.py"]
