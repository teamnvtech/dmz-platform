# One small image for all seven lab firewalls: the Python image the lab already
# uses plus the iptables and nftables userland (a few MB).
FROM python:3.13-alpine
RUN apk add --no-cache iptables nftables
COPY device.py /device.py
ENTRYPOINT ["python", "/device.py"]
