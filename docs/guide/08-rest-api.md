# 08 · REST API сервер

*← [Содержание](index.md)*

* Веб-интерфейс: <https://127.0.0.1:8000/>
* Руководство пользователя: <https://127.0.0.1:8000/guide>
* Документация API (Swagger): <https://127.0.0.1:8000/docs>

## Основные эндпоинты

| Метод | Путь | Описание |
| --- | --- | --- |
| POST | `/api/auth/register` | Регистрация по e-mail (отправляет код подтверждения) |
| POST | `/api/auth/verify` | Подтвердить e-mail кодом из письма, получить токен |
| POST | `/api/auth/login` | Первый шаг входа (2FA): проверить пароль, отправить код на e-mail, вернуть `challenge_id` (токен не выдаётся) |
| POST | `/api/auth/login-2fa` | Второй шаг входа (2FA): ввести код из письма с `challenge_id`, получить токен |
| POST | `/api/auth/logout` | Выход, отзыв токена |
| POST | `/api/auth/change-password` | Сменить пароль (нужен текущий) |
| POST | `/api/auth/forgot-password` | Восстановление пароля (случайный на e-mail); опц. заголовок `X-VFS-Key` — переобёртка паролей аккаунтов новым ключом |
| POST | `/api/auth/delete-account` | Удалить аккаунт со всеми файлами |
| GET | `/api/auth/me` | Текущий пользователь |
| GET | `/api/auth/public-key` | Открытый RSA-ключ сервера |
| POST | `/api/auth/key` | Передать зашифрованный ключ (X-VFS-Key) |
| GET | `/api/admin/users?q=` | Список пользователей с поиском по имени (админ) |
| POST | `/api/admin/users/{id}/ban` | Забанить пользователя (админ) |
| POST | `/api/admin/users/{id}/unban` | Разбанить пользователя (админ) |
| GET | `/api/admin/settings` | Runtime-настройки, сгруппированные по разделам (админ) |
| PUT | `/api/admin/settings` | Частичная правка runtime-настроек (сохраняет в settings.json, нужен перезапуск) |
| GET | `/api/accounts` | Список аккаунтов (своих) |
| POST | `/api/accounts` | Добавить аккаунт (при включённой настройке проверяется подключение к хранилищу) |
| PATCH | `/api/accounts/{id}` | Обновить аккаунт (при изменении параметров соединения и включённой настройке проверяется подключение) |
| DELETE | `/api/accounts/{id}` | Удалить аккаунт (части файлов переносятся в другие аккаунты; если других нет — файлы уничтожаются) |
| POST | `/api/files?replication=low\|medium\|high[&folder=...]` | Принять файл (multipart) — **фоново**, сразу возвращает task_id; опционально в папку |
| GET | `/api/files/tasks/{task_id}` | Статус фоновой задачи загрузки |
| GET | `/api/files?folder=...` | Список файлов (своих), опционально в папке |
| GET | `/api/files/folders` | Список папок (своих) |
| GET | `/api/files/folders/tree` | Дерево папок (своих) с путями, родителями и временем создания |
| POST | `/api/files/folders` | Создать папку (в корне или внутри `parent_id`) |
| PATCH | `/api/files/folders/{id}` | Переименовать папку (обновляет пути вложенных файлов) |
| POST | `/api/files/folders/{id}/move` | Переместить папку в другого родителя (`parent_id`; `null` — корень) |
| DELETE | `/api/files/folders/{id}` | Удалить папку с поддеревом; файлы переносятся в корень |
| GET | `/api/files/path/resolve?path=...` | Единый резолвер «путь → объект» (папка/файл) |
| POST | `/api/files/{id}/move` | Переместить файл в другую папку (`folder_id`; `null` — корень) |
| GET | `/api/files/{id}` | Информация о файле |
| GET | `/api/files/{id}/nodes` | Части файла |
| GET | `/api/files/{id}/download` | Скачать файл (потоково) |
| POST | `/api/files/{id}/replicate?level=low\|medium\|high` | Привести уровень репликации файла к целевому (добавить недостающие или удалить лишние копии) |
| POST | `/api/files/bulk-delete` | Пакетно удалить файлы (JSON `{file_ids:[...]}`) |
| POST | `/api/files/bulk-replicate` | Пакетно привести уровень репликации файлов к целевому (JSON `{file_ids:[...], level:...}`) |
| DELETE | `/api/files/{id}` | Удалить файл |
| POST | `/api/files/{id}/share` | Создать публичную ссылку на скачивание файла (бессрочную) |
| GET | `/api/shares` | Список своих публичных ссылок |
| DELETE | `/api/shares/{link_id}` | Отозвать публичную ссылку |
| GET | `/api/shares/{link_id}/downloads` | Журнал скачиваний по ссылке (IP, User-Agent, Referer, время) |
| GET | `/api/share/{token}` | Скачать файл по публичной ссылке (**без авторизации**) |
| GET | `/health` | Liveness-проверка (без авторизации) |
| GET | `/health/ready` | Readiness-проверка: доступность БД (без авторизации) |

Все защищённые эндпоинты требуют заголовок:

```
Authorization: Bearer <token>
```

WebDAV-шлюз (монтирование как виртуального диска) описан в [Истории версий](13-changelog.md)
и реализуется на `/dav/...` (Basic-авторизация).

---

**← Назад:** [07 · Схема БД и миграции](07-database.md)
**Далее:** [09 · Веб-интерфейс и документация API](09-web.md)