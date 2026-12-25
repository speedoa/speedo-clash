FROM python:3.12-alpine
WORKDIR /app
COPY server.py .
ENV PORT=18090 DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 18090
HEALTHCHECK --interval=30s --timeout=3s \
  CMD wget -qO- http://127.0.0.1:${PORT}/health || exit 1
CMD ["python3", "server.py"]
