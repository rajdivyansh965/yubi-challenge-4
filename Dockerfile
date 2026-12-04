FROM python:3.12.16-slim
WORKDIR /srv
ENV PYTHONUNBUFFERED=1 VOXGUARD_DB=sqlite:////data/voxguard.db
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app app
COPY run.py pytest.ini ./
COPY scripts scripts
COPY tests tests
RUN mkdir -p /data
EXPOSE 8000
CMD ["python", "run.py"]
