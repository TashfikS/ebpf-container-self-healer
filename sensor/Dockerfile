FROM python:3.15-alpine
RUN apk add --no-cache bpftrace
COPY probes.bt sensor.py /sensor/
ENTRYPOINT ["python3", "-u", "/sensor/sensor.py"]
