FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd -u 10001 -m -d /home/app app && mkdir -p /app/files /app/secret /app/keys /app/uploads /app/run
COPY app.py internal.py /app/
RUN chown -R app:app /app
USER app
WORKDIR /app
EXPOSE 8097
CMD ["sh", "-c", "chmod 0644 /app/app.py /app/internal.py; exec python /app/app.py"]
