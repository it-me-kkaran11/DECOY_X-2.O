FROM python:3.12-slim
RUN useradd -m -u 10002 monitor
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app app
COPY run.py .
RUN mkdir -p data && chown monitor data
USER monitor
CMD ["python", "-c", "from app import create_app, socketio; a=create_app(); socketio.run(a, host='0.0.0.0', port=5000, allow_unsafe_werkzeug=True)"]
