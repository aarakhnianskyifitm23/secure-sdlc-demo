.PHONY: init db run test bandit semgrep audit zap up down

init:
	python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt bandit semgrep pip-audit

db:
	python src/db.py

run: db
	python src/app.py

test:
	python -m unittest discover -s tests -v

bandit:
	mkdir -p reports/sast && bandit -r src -f json -o reports/sast/bandit.json; bandit -r src

semgrep:
	mkdir -p reports/sast && semgrep scan --metrics=off --config p/python --config p/flask --config p/owasp-top-ten --config .semgrep.yml src

audit:
	pip-audit -r requirements.txt

zap:
	mkdir -p reports/zap && chmod 777 reports/zap && docker run --rm --network host -v "$$PWD/reports/zap:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://127.0.0.1:5000 -a -r zap.html -J zap.json -I

up:
	docker compose up -d --build

down:
	docker compose down
