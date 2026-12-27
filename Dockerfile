FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY app.py VERSION /app/
COPY fcb /app/fcb
COPY static /app/static
ENV DATA_DIR=/data
EXPOSE 8000
CMD ["gunicorn", "-b", "0.0.0.0:8000", "-w", "4", "--threads", "8", "--timeout", "300", "app:app"]
