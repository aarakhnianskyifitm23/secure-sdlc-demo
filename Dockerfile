FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src ./src
ENV FLASK_APP=src/app.py
EXPOSE 5000
# SECRET_KEY передається під час запуску (docker run -e / secrets), а не зберігається в образі
CMD ["sh", "-c", "python src/db.py && flask run --host=0.0.0.0 --port=5000"]
