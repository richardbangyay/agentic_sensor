FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml ./
COPY aegis_sensor ./aegis_sensor
RUN pip install --no-cache-dir . && useradd -r -u 10001 aegis && mkdir /data && chown aegis /data
# The installer that the "Add a device" page hands out (onboarding.py).
COPY deploy/windows-endpoint ./deploy/windows-endpoint
COPY deploy/wazuh/active-response ./deploy/wazuh/active-response
USER aegis
ENV AEGIS_SENSOR_DB=/data/sensor.db
EXPOSE 8090
CMD ["aegis-sensor", "--host", "0.0.0.0", "--port", "8090"]
