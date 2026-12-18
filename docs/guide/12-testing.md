# 12 · Тестирование

*← [Содержание](index.md)*

Автотесты API находятся в `tests/` (pytest + httpx TestClient).

```bash
.venv/bin/python -m pytest tests/          # весь набор
.venv/bin/python -m pytest tests/test_auth.py -v   # один файл
```

Для запуска нужна локальная PostgreSQL (задаётся через `config/settings.json`
или переменные окружения `DB_*`). Структура таблиц создаётся автоматически
(`Database.create_all`); между тестами таблицы очищаются. Тесты, требующие
внешние хранилища (FTP/S3 и т.п.), подменяют `StorageManager` фиктивным,
поэтому не требуют реальной связи.

---

**← Назад:** [11 · Лицензия](11-license.md)
**Далее:** [13 · История версий](13-changelog.md)