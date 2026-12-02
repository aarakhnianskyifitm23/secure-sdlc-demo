# Початковий стан проєкту

## Модель розробки
**DevSecOps**: невеликий застосунок, короткі ітерації, перевірки безпеки автоматизовано в конвеєрі CI/CD.
Роботу розбито на Issues, виправлення виконуються в окремих гілках і Pull Request.

## Репозиторій
```
.github/workflows/  sast.yml, dast.yml, tests.yml
docs/               baseline.md, requirements-security.md, threat-model.md,
                    sast-process.md, dast-process.md, audit-report.md, risk-register.csv
scripts/            summarize.py
src/                app.py, db.py, templates/
tests/              test_security.py
.semgrep.yml, Dockerfile, docker-compose.yml, requirements.txt, Makefile, SECURITY.md
```

## Застосунок
Flask + SQLite: сторінки `/` (головна), `/search` (пошук постів), `/echo` (відлуння параметра),
`/login` (вхід) і `/profile` (профіль, лише для автентифікованих).

## Початкові вади (до виправлень)
1. SQL у `/search` збирається f-рядком, і сам запит виводиться на сторінку.
2. `/echo` повертає параметр `msg` як HTML без екранування (reflected XSS).
3. Паролі зберігаються і порівнюються відкритим текстом.
4. Секрет сесії має значення за замовчуванням у коді.
5. `debug=True` і `host="0.0.0.0"`.
6. Cookie сесії без `Secure`, `HttpOnly`, `SameSite`; немає заголовків безпеки.
7. Немає обмеження спроб входу та аудиту входів.

Список ризиків з оцінкою: [`risk-register.csv`](risk-register.csv).
