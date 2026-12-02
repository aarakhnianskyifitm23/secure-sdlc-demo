# secure-sdlc-demo-fitm23

Навчальний Flask-застосунок для практичної роботи № 1-2 «Інтеграція безпеки в SDLC»
(дисципліна «Прикладні аспекти програмування в системах інформаційної та кібербезпеки»).

Модель розробки: **DevSecOps**. Перевірки безпеки (SAST, DAST, тести) запускаються автоматично в GitHub Actions.
Початкова версія застосунку **навмисно вразлива**; виправлення виконуються через Issues і Pull Requests.

## Швидкий старт

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export SECRET_KEY="$(python -c 'import secrets;print(secrets.token_hex(32))')"
python src/db.py          # ініціалізація SQLite
python src/app.py         # http://127.0.0.1:5000
```

## Структура

| Шлях | Призначення |
|---|---|
| `src/` | код застосунку (`app.py`, `db.py`, шаблони) |
| `docs/` | вимоги безпеки, модель загроз, реєстр ризиків, процеси SAST і DAST, підсумковий аудит |
| `.github/workflows/` | `sast.yml` (Bandit, Semgrep, pip-audit, security gate), `dast.yml` (OWASP ZAP baseline), `tests.yml` |
| `.semgrep.yml` | власні правила Semgrep |
| `scripts/summarize.py` | зведення звітів сканерів у Job Summary і security gate |
| `tests/` | регресійні тести безпеки |
| `reports/` | звіти сканерів до та після виправлень |

## Конвеєр

* **SAST** запускається при кожному push і pull request: Bandit, Semgrep (набори `p/python`, `p/flask`, `p/owasp-top-ten` і `.semgrep.yml`), pip-audit. Збірка падає, якщо є Bandit HIGH або Semgrep ERROR.
* **DAST** запускається при push у `main` і вручну (Actions → Run workflow): застосунок стартує на `127.0.0.1:5000`, ZAP baseline створює HTML- і JSON-звіт.
* Звіти доступні як артефакти запуску (`sast-reports`, `zap-report`).

Процедури тріажу й виправлення описано в `docs/sast-process.md` та `docs/dast-process.md`.
