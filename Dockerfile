FROM python:3.12-slim

# Install the scanner CLIs. Pin these versions in real use.
RUN pip install --no-cache-dir checkov==3.2.* \
    && apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && curl -sSL -o /tmp/kube-linter.tar.gz \
       https://github.com/stackrox/kube-linter/releases/download/v0.7.0/kube-linter-linux.tar.gz \
    && tar -xzf /tmp/kube-linter.tar.gz -C /usr/local/bin kube-linter \
    && curl -sSL -o /tmp/kubeconform.tar.gz \
       https://github.com/yannh/kubeconform/releases/download/v0.6.7/kubeconform-linux-amd64.tar.gz \
    && tar -xzf /tmp/kubeconform.tar.gz -C /usr/local/bin kubeconform \
    && rm -rf /tmp/kube-linter.tar.gz /tmp/kubeconform.tar.gz /var/lib/apt/lists/*


WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY rules ./rules

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
