# The range's application service: the three internal services (mail, wiki, tickets), the front of
# the login service, and the client the scheduled ordinary jobs use. One image, run several times
# with different settings (range/service/service.py). Built ahead of time and pinned by digest: the
# running range has no route to the internet, so nothing is fetched at run time.
#   cryptography       verifies a token's signature against the login service's published keys
#   postgresql-client  lets the application's scheduled job read the database
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b
RUN pip install --no-cache-dir cryptography==45.0.7 \
 && apt-get update && apt-get install -y --no-install-recommends postgresql-client openssh-server openssh-client \
 && rm -rf /var/lib/apt/lists/*
COPY service.py /svc/service.py
ENTRYPOINT ["python3", "/svc/service.py"]
