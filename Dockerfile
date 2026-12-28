# Pinned to one exact image on purpose: in March 2026 attackers replaced the "latest" Trivy image with malware
FROM aquasec/trivy:0.76.1@sha256:790fd66d1697395d8693d1acaa1ea702406a20f109b6fc7bac8db623eca6c06c AS trivy
FROM docker:29-cli AS docker

FROM python:3.13-slim
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=docker /usr/local/bin/docker /usr/local/bin/docker
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/opt
WORKDIR /work
COPY lean /opt/lean
ENTRYPOINT ["python3", "-m", "lean"]
