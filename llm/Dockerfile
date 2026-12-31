FROM python:3.12-slim
WORKDIR /app
RUN useradd -r -m -s /usr/sbin/nologin wardknox
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=wardknox:wardknox app ./app
RUN mkdir -p /data/llm && chown -R wardknox:wardknox /app /data
USER wardknox
EXPOSE 8090
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8090"]
