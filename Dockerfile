FROM python:3.13-alpine
WORKDIR /app
COPY --chmod=644 clonegate.py pairing.py ./
USER nobody
EXPOSE 8080
CMD ["python3", "-B", "clonegate.py", "-c", "/config/gate.json"]
