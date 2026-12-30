# The deliberately vulnerable demo app. Never deploy it.
FROM python:3.13-alpine
WORKDIR /app
COPY --chmod=644 clonegate.py pairing.py demo.py ./
USER nobody
CMD ["python3", "-B", "demo.py", "serve", "9000"]
