FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir flask==3.0.3
COPY app.py .
RUN printf 'secret-flag-in-a-file\nAKIAIOSFODNN7EXAMPLE\n' > /etc/passwd.bak && \
    printf 'e2e readme\n' > readme.txt
EXPOSE 8000
CMD ["python", "app.py"]
