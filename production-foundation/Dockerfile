FROM python:3.12-slim
WORKDIR /app
COPY app.py run.py /app/
COPY public /app/public
RUN mkdir -p /app/data && chmod 755 /app/data
ENV MAWA_DB=/app/data/mawa.db MAWA_HOST=0.0.0.0 MAWA_PORT=8080 MAWA_HTTPS=1
EXPOSE 8080
USER nobody
CMD ["python","run.py"]
