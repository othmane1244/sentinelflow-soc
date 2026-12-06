# cicflowmeter 0.1.9 (PyPI) exige Python >= 3.11 ; les versions >= 0.3 exigent 3.12.
FROM python:3.11.9-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends libpcap0.8 tcpdump \
 && rm -rf /var/lib/apt/lists/*
# scapy épinglé : à partir de 2.5.1, les sessions appellent process() au lieu de
# on_packet_received() et cicflowmeter 0.1.9 ne reçoit plus aucun paquet (sans erreur).
RUN pip install --no-cache-dir cicflowmeter==0.1.9 scapy==2.5.0

COPY flow_shipper.py /app/flow_shipper.py
ENV PYTHONUNBUFFERED=1
CMD ["python", "/app/flow_shipper.py"]
