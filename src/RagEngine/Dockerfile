FROM python:3.11-slim
WORKDIR /app
COPY src/RagEngine/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY src/RagEngine/app ./app
COPY eval/datasets/persian_corpus ./corpus
EXPOSE 5200
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "5200"]
