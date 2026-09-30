FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app
RUN groupadd --gid 10001 app && useradd --uid 10001 --gid app --no-create-home app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=app:app . .
RUN mkdir -p /app/data && chown app:app /app/data && chmod 700 /app/data
USER app
EXPOSE 8000
# Local research server only. A public deployment needs a production WSGI server.
CMD ["python", "manage.py", "runserver", "0.0.0.0:8000", "--noreload"]
