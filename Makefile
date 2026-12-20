# Варианты автотестирования проекта dsc-vfs-solvent.
#
# Запуск:
#   make test            # полный mock-набор (без реальных серверов)
#   make test-drivers    # mock-тесты всех драйверов + инфраструктуры хранилища
#   make test-live       # live (без mock): реальные серверы FTP/FTPS/SFTP/WebDAV/IMAP
#   make test-all        # всё вместе: mock + live (требует живых серверов)
#   make lint            # ruff
#
# Live-тесты требуют tests/credentials.json (gitignored) с рабочими
# параметрами; иначе — пропускаются.

PYTHON   := .venv/bin/python
PYTEST   := $(PYTHON) -m pytest
RUFF     := .venv/bin/ruff

.PHONY: test test-drivers test-live test-all lint

test:
	$(PYTEST) -q

test-drivers:
	$(PYTEST) -q tests/test_storage_drivers.py tests/test_storage_infra.py tests/test_storage_retry.py tests/test_storage_worker.py

test-live:
	$(PYTEST) -q -m e2e

# Полный набор: и mock, и live (с реальными серверами). Отключаем дефолтный
# фильтр "not e2e", чтобы live-тесты тоже выполнились.
test-all:
	$(PYTEST) -q -o addopts=""

lint:
	$(RUFF) check src tests