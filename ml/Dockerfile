# Environnement d'entraînement hors ligne (Python 3.11, versions figées — ENF-10)
FROM python:3.11.9-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends libgomp1 \
 && rm -rf /var/lib/apt/lists/*

# WITH_TORCH=0 : image sans PyTorch (190 Mo) ; l'autoencodeur est alors entraîné avec
# scikit-learn et exporté en ONNX à la main (même architecture 30-16-8-16-30).
ARG WITH_TORCH=1
RUN --mount=type=cache,target=/root/.cache/pip if [ "$WITH_TORCH" = "1" ]; then \
      pip install --default-timeout=300 --retries 30 torch==2.3.1 --index-url https://download.pytorch.org/whl/cpu; fi
COPY ml/requirements.txt /tmp/requirements.txt
RUN --mount=type=cache,target=/root/.cache/pip pip install --default-timeout=300 --retries 30 -r /tmp/requirements.txt

COPY common /opt/cyberstream/common
RUN pip install --no-cache-dir /opt/cyberstream/common

WORKDIR /workspace
ENV PYTHONUNBUFFERED=1 MPLBACKEND=Agg
CMD ["python", "--version"]
