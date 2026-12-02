# DAST: процес динамічного тестування

## Конвеєр
Файл `.github/workflows/dast.yml` (запуск вручну або при push у `main`):
1. застосунок стартує на `http://127.0.0.1:5000` (Flask, власна БД у тимчасовому каталозі);
2. ZAP baseline (`ghcr.io/zaproxy/zaproxy:stable`, `zap-baseline.py -a`) пасивно сканує сторінки, знайдені павуком;
3. HTML і JSON-звіти (`reports/zap/zap.html`, `zap.json`) зберігаються як артефакт `zap-report`;
4. `scripts/summarize.py dast` формує таблицю знахідок у Job Summary.

## Локальний запуск
```bash
python src/db.py && python src/app.py &
make zap          # потрібен Docker; звіт у reports/zap/
```

## Обмеження
Baseline-скан **пасивний**: він не експлуатує SQL-ін'єкцію чи XSS, а виявляє непрямі ознаки
(заголовки, розкриття коду, атрибути з даними користувача). Повний (active) скан слід запускати лише проти власного тестового стенду.

## Тріаж
Знахідки ZAP оцінюються за рівнем (High, Medium, Low, Informational), заводяться як Issues за тим самим порядком, що й SAST.
Результати і рівні критичності наведено у звіті про виконання роботи.
