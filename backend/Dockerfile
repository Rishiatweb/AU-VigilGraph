FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Dependencies first, for layer caching.
COPY pyproject.toml ./
RUN python -c "import tomllib; d = tomllib.load(open('pyproject.toml', 'rb'))['project']; \
print('\\n'.join(d['dependencies'] + d['optional-dependencies']['dev']))" > /tmp/requirements.txt
RUN pip install -r /tmp/requirements.txt

COPY app ./app
COPY scripts ./scripts
COPY tests ./tests

RUN useradd --create-home --uid 10001 vigil
USER vigil

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
