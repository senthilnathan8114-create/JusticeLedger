FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 JL_DATA_DIR=/data JL_HOST=0.0.0.0
WORKDIR /srv
COPY requirements.lock .
RUN pip install --no-cache-dir -r requirements.lock
COPY . .
RUN useradd -r -u 10001 jl && mkdir /data && chown jl /data && chmod 700 /data
USER jl
VOLUME /data
EXPOSE 5000
HEALTHCHECK CMD python -c "import urllib.request as u;u.urlopen('http://127.0.0.1:5000/api/health')"
CMD ["python", "serve.py"]
