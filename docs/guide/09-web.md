# 09 · Веб-интерфейс и документация API

*← [Содержание](index.md)*

Веб-интерфейс собирается из исходников в `src/dsc_vfs_solvent/web/src/`
в готовые минифицированные файлы `src/dsc_vfs_solvent/web/dist/` с помощью
**Gulp**: TypeScript (строгий режим) → JS → Terser, CSS → PostCSS
(autoprefixer + cssnano), sourcemaps. **Bootstrap 5** копируется локально
из `node_modules/bootstrap/dist/css/bootstrap.min.css` (без CDN) и
подключается отдельным `<link>` перед кастомными стилями.

## Сборка

```bash
npm install        # установить dev-зависимости (gulp, typescript, bootstrap и плагины)
npm run typecheck  # проверка типов TypeScript без сборки
npm run build      # собрать styles.css, bootstrap.min.css и app.min.js (+ sourcemaps)
npm run watch      # автоматическая пересборка при изменении исходников
npm run clean      # удалить каталог dist
```

После сборки `index.html` подключает `/static/dist/styles.css`
и `/static/dist/app.min.js`, страница `/admin/settings` —
`/static/dist/admin_settings.min.js`. Каталог `dist` в git не хранится
(генерируется сборкой); при установке пакета собранные файлы включаются
в wheel.

## Документация API и Postman

* **OpenAPI-спецификация**: `docs/openapi.yaml` — описание всех эндпоинтов,
  схем и схемы авторизации (Bearer). Можно импортировать в Swagger Editor,
  Insomnia, Stoplight и т.п.
* **Коллекция Postman**: `docs/postman_collection.json` — готовые запросы
  для авторизации, аккаунтов и файлов. Переменные коллекции:
  `baseUrl`, `token` (заполняется автоматически), `username`, `password`,
  `accountId`, `fileId`.

---

**← Назад:** [08 · REST API сервер](08-rest-api.md)
**Далее:** [10 · Конфигурация](10-config.md)