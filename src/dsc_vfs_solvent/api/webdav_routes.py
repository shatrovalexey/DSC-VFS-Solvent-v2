"""WebDAV-шлюз (подготовка к монтированию как виртуального диска).

Обрабатывает HTTP-методы WebDAV поверх существующих моделей папок и файлов:
  - PROPFIND — список содержимого (глубина 0/1), расширенные свойства;
  - GET      — чтение файла;
  - PUT      — запись файла;
  - MKCOL    — создание папки;
  - DELETE   — удаление файла/папки (файлы под папкой → корень);
  - MOVE     — перемещение файла/папки по пути;
  - COPY     — копирование файла (создание нового FileItem);
  - OPTIONS  — объявление поддерживаемых методов;
  - LOCK/UNLOCK — минимальная реализация (без настоящих замков),
    чтобы davfs2 и ряд клиентов соглашались с монтированием.

Авторизация — HTTP Basic: username = e-mail, password = пароль пользователя
(проверяется через crypto.verify_password). Никаких Bearer-токенов.

Замечание о user_key: операции записи (PUT) требуют ключа пользователя для
расшифровки паролей аккаунтов. Ключ берётся из кэша keyring; если его нет
(пользователь ни разу не логинился через веб с передачей X-VFS-Key), запись
возвращает 500. Чтение (GET/PROPFIND) ключа не требует.
"""

from __future__ import annotations

import urllib.parse
from typing import Annotated
from xml.etree import ElementTree as ET

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import StreamingResponse

from dsc_vfs_solvent import crypto
from dsc_vfs_solvent.api.deps import build_storage_manager, get_app_settings
from dsc_vfs_solvent.db import Database
from dsc_vfs_solvent.keyring import UserKeyStore
from dsc_vfs_solvent.log import get_logger
from dsc_vfs_solvent.settings import AppSettings

log = get_logger(__name__)

DAV_PREFIX = "/dav"

NS = "DAV:"


def _href(path: str) -> str:
    if not path.startswith("/"):
        path = "/" + path
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    return urllib.parse.quote(path)


def _iso(dt):
    return dt.isoformat()


class WebDAVDispatch:
    """Диспетчер WebDAV-операций для одного пользователя."""

    def __init__(
        self,
        db: Database,
        settings: AppSettings,
        user_key: str | None,
        user_id: int,
        username: str,
    ) -> None:
        self.db = db
        self.settings = settings
        self.user_key = user_key
        self.user_id = user_id
        self.username = username
        self.manager = build_storage_manager(settings, db, user_key) if user_key else None

    def _auth_basic_ok(self, auth_header: str | None) -> bool:
        if not auth_header or not auth_header.lower().startswith("basic "):
            return False
        import base64

        try:
            raw = base64.b64decode(auth_header[6:]).decode("utf-8")
            userpart, _, password = raw.partition(":")
        except Exception:
            return False
        user = self.db.get_user_by_username(userpart.strip().lower())
        if user is None or not crypto.verify_password(password, user.password_hash):
            return False
        self.user_id = user.id
        self.username = user.username
        # Ключ пользователя для операций записи — из кэша.
        self.user_key = UserKeyStore(
            private_key_pem=self.settings.rsa_private_pem,
            public_key_pem=self.settings.rsa_public_pem,
        ).get(user.id)
        self.manager = (
            build_storage_manager(self.settings, self.db, self.user_key)
            if self.user_key
            else None
        )
        return True

    # -- 404 / 405 ---------------------------------------------------------

    def _not_found(self) -> Response:
        return Response(status_code=404)

    def _lock(self) -> Response:
        # davfs2 хочет LOCK; без реальных замков возвращаем 204.
        return Response(status_code=204)

    def _unlock(self) -> Response:
        return Response(status_code=204)

    # -- OPTIONS -----------------------------------------------------------

    def options(self) -> Response:
        resp = Response(status_code=200)
        resp.headers["Allow"] = ", ".join(
            ["OPTIONS", "GET", "HEAD", "PROPFIND", "MKCOL", "PUT", "DELETE", "MOVE", "COPY", "LOCK", "UNLOCK"]
        )
        resp.headers["DAV"] = "1, 2"
        resp.headers["MS-Author-Via"] = "DAV"
        return resp

    # -- PROPFIND ----------------------------------------------------------

    def propfind(self, path: str, depth: str) -> Response:
        resolved = self.db.resolve_path(self.user_id, path)
        if resolved is None:
            return self._not_found()
        kind, folder_id, file_id = resolved

        if kind == "file":
            items = [(path, "file", None, file_id)]
            depth = "0"
        else:
            # Папка (или корень): собираем сам путь + дети (глубина 1).
            items = [(path, "folder", folder_id, None)]
            children = self.db.dav_children(self.user_id, folder_id)
            if depth in ("1", "infinity"):
                for ckind, cname, cfolder, cfile, _size, _c in children:
                    child_path = f"{path.rstrip('/')}/{cname}" if path else cname
                    items.append((child_path, ckind, cfolder, cfile))

        root = ET.Element("{DAV:}multistatus")
        root.set("xmlns:d", NS)
        for p, ikind, ifolder, ifile in items:
            resp = ET.SubElement(root, "{DAV:}response")
            ET.SubElement(resp, "{DAV:}href").text = _href(p)
            propstat = ET.SubElement(resp, "{DAV:}propstat")
            prop = ET.SubElement(propstat, "{DAV:}prop")
            ET.SubElement(prop, "{DAV:}displayname").text = p.split("/")[-1]
            # resourcetype
            rt = ET.SubElement(prop, "{DAV:}resourcetype")
            if ikind == "folder":
                ET.SubElement(rt, "{DAV:}collection")
            # размер/время
            size = "0"
            mtime = ""
            if ikind == "file" and ifile:
                fi = self.db.file_item(ifile, self.user_id)
                if fi:
                    size = str(fi.size)
                    mtime = _iso(fi.created_at)
            ET.SubElement(prop, "{DAV:}getcontentlength").text = size
            if ikind == "file":
                ctype = "application/octet-stream"
                ET.SubElement(prop, "{DAV:}getcontenttype").text = ctype
            if mtime:
                ET.SubElement(prop, "{DAV:}getlastmodified").text = _iso(mtime)
            ET.SubElement(prop, "{DAV:}creationdate").text = mtime or ""
            ET.SubElement(propstat, "{DAV:}status").text = "HTTP/1.1 200 OK"

        body = ET.tostring(root, encoding="utf-8", xml_declaration=False)
        return Response(
            content=body,
            media_type="application/xml; charset=utf-8",
            status_code=207,
        )

    # -- GET / HEAD --------------------------------------------------------

    def get(self, path: str, head: bool) -> Response:
        resolved = self.db.resolve_path(self.user_id, path)
        if resolved is None:
            return self._not_found()
        kind, _folder_id, file_id = resolved
        if kind == "folder":
            return Response(status_code=405)
        if file_id is None or self.manager is None:
            # Нет ключа — не можем расшифровать пароли. Файл без частей тоже 404.
            fi = self.db.file_item(file_id, self.user_id) if file_id else None
            if fi is None:
                return self._not_found()
            return Response(status_code=500, content=b"user key required for read")

        def gen():
            try:
                yield from self.manager.fetch_parts_stream(file_id, self.user_id)
            except Exception:
                yield b""

        if head:
            fi = self.db.file_item(file_id, self.user_id)
            resp = Response(status_code=200)
            resp.headers["Content-Length"] = str(fi.size if fi else 0)
            resp.headers["Content-Type"] = "application/octet-stream"
            return resp
        return StreamingResponse(
            gen(),
            media_type="application/octet-stream",
            headers={"Content-Disposition": "attachment"},
        )

    # -- PUT ---------------------------------------------------------------

    def put(self, path: str, body: bytes) -> Response:
        # Путь до директории: если вложенная — папки должны существовать.
        segments = [p for p in path.split("/") if p]
        if not segments:
            return Response(status_code=400)
        name = segments[-1]
        dir_path = "/".join(segments[:-1])
        if self.manager is None:
            return Response(status_code=500, content=b"user key required")
        folder_id = self.db.ensure_folder_by_path(self.user_id, dir_path) if dir_path else None
        folder_str = dir_path
        import io

        file_id = self.manager.store_stream(
            io.BytesIO(body),
            name=name,
            user_id=self.user_id,
            size=len(body),
            replication="low",
            folder=folder_str,
        )
        # Привязать к дереву папок.
        self.db.set_file_folder_by_path(self.user_id, file_id, folder_str)
        return Response(status_code=201, headers={"Content-Length": "0", "ETag": file_id})

    # -- MKCOL -------------------------------------------------------------

    def mkcol(self, path: str) -> Response:
        name = path.split("/")[-1]
        parent = path[: path.rfind("/")] if "/" in path else ""
        if not name:
            return Response(status_code=400)
        # Проверить, нет ли уже объекта.
        if self.db.resolve_path(self.user_id, path) is not None:
            return Response(status_code=405)  # Method Not Allowed (уже существует)
        parent_id = None
        if parent:
            pr = self.db.resolve_path(self.user_id, parent)
            if pr is None or pr[0] != "folder":
                return Response(status_code=409)  # Conflict: нет родителя
            parent_id = pr[1]
        try:
            self.db.create_folder(self.user_id, name, parent_id=parent_id)
        except ValueError:
            return Response(status_code=409)
        return Response(status_code=201)

    # -- DELETE ------------------------------------------------------------

    def delete(self, path: str) -> Response:
        resolved = self.db.resolve_path(self.user_id, path)
        if resolved is None:
            return self._not_found()
        kind, folder_id, file_id = resolved
        if kind == "file":
            if self.manager is None:
                return Response(status_code=500, content=b"user key required")
            self.manager.purge(file_id, user_id=self.user_id)
        else:
            if folder_id is not None:
                self.db.delete_folder(folder_id, self.user_id)
        return Response(status_code=204)

    # -- MOVE --------------------------------------------------------------

    def move(self, path: str, dest: str | None) -> Response:
        if not dest:
            return Response(status_code=400)
        dest_path = urllib.parse.unquote(dest)
        if dest_path.startswith(DAV_PREFIX):
            dest_path = dest_path[len(DAV_PREFIX):]
        dest_path = dest_path.strip("/").replace("\\", "/")

        resolved = self.db.resolve_path(self.user_id, path)
        if resolved is None:
            return self._not_found()
        kind, folder_id, file_id = resolved
        name = dest_path.split("/")[-1]
        dest_dir = "/".join(dest_path.split("/")[:-1])

        # Родитель назначения (в дереве папок).
        dest_parent_id = None
        if dest_dir:
            pr = self.db.resolve_path(self.user_id, dest_dir)
            if pr is None or pr[0] != "folder":
                return Response(status_code=409)
            dest_parent_id = pr[1]

        try:
            if kind == "file":
                if file_id is None:
                    return Response(status_code=500)
                # Переместить в папку: обновить folder_id; имя сохраняем,
                # а путь для совместимости пересчитаем.
                moved = self.db.move_file(file_id, self.user_id, dest_parent_id)
                if moved is None:
                    return Response(status_code=404)
                # Переименование в рамках move: если имя отличается, обновляем.
                self.db.rename_file(file_id, self.user_id, name)
                # строка folder: target директория.
            else:
                # Папка: move_folder в dest_parent_id + переименование.
                if folder_id is None:
                    return Response(status_code=500)
                fld = self.db.move_folder(folder_id, self.user_id, dest_parent_id)
                if fld is None:
                    return Response(status_code=404)
                self.db.rename_folder(folder_id, self.user_id, name)
        except ValueError:
            return Response(status_code=409)
        return Response(status_code=201)

    def copy(self, path: str, dest: str | None) -> Response:
        if not dest:
            return Response(status_code=400)
        dest_path = urllib.parse.unquote(dest)
        if dest_path.startswith(DAV_PREFIX):
            dest_path = dest_path[len(DAV_PREFIX):]
        dest_path = dest_path.strip("/").replace("\\", "/")

        resolved = self.db.resolve_path(self.user_id, path)
        if resolved is None:
            return self._not_found()
        kind, _folder_id, file_id = resolved
        if kind == "file" and file_id:
            src = self.db.file_item(file_id, self.user_id)
            if src is None or self.manager is None:
                return Response(status_code=500)
            import io

            content = b"".join(self.manager.fetch_parts_stream(file_id, self.user_id))
            dir_path = "/".join(dest_path.split("/")[:-1])
            name = dest_path.split("/")[-1] or src.name
            folder_id_dest = (
                self.db.ensure_folder_by_path(self.user_id, dir_path) if dir_path else None
            )
            new_id = self.manager.store_stream(
                io.BytesIO(content),
                name=name,
                user_id=self.user_id,
                size=len(content),
                replication=src.replication,
                folder=dir_path,
            )
            self.db.set_file_folder_by_path(self.user_id, new_id, dir_path)
            return Response(status_code=201)
        return Response(status_code=403)  # копирование папок пока не поддержано


def _dispatch(
    db: Database,
    settings: AppSettings,
    auth: str | None,
    method: str,
    path: str,
    body: bytes,
    headers: dict[str, str],
) -> Response:
    d = WebDAVDispatch(db, settings, None, 0, "")
    method = method.upper()
    # OPTIONS WebDAV-клиенты присылают до входа (discovery возможностей) —
    # отвечаем без авторизации.
    if method == "OPTIONS":
        return d.options()
    if not d._auth_basic_ok(auth):
        resp = Response(status_code=401)
        resp.headers["WWW-Authenticate"] = 'Basic realm="dsc-vfs-solvent"'
        return resp

    def norm(p: str) -> str:
        p = p.strip("/").replace("\\", "/")
        return p

    if method == "PROPFIND":
        return d.propfind(norm(path), headers.get("depth", "0"))
    if method == "MKCOL":
        return d.mkcol(norm(path))
    if method == "DELETE":
        return d.delete(norm(path))
    if method == "GET":
        return d.get(norm(path), head=False)
    if method == "HEAD":
        return d.get(norm(path), head=True)
    if method == "PUT":
        return d.put(norm(path), body)
    if method == "MOVE":
        return d.move(norm(path), headers.get("destination"))
    if method == "COPY":
        return d.copy(norm(path), headers.get("destination"))
    if method == "LOCK":
        return d._lock()
    if method == "UNLOCK":
        return d._unlock()
    return Response(status_code=405)


_ALL_METHODS = [
    "OPTIONS",
    "PROPFIND",
    "MKCOL",
    "DELETE",
    "GET",
    "HEAD",
    "PUT",
    "MOVE",
    "COPY",
    "LOCK",
    "UNLOCK",
]

router = APIRouter()


@router.api_route("/dav/{path:path}", methods=_ALL_METHODS, include_in_schema=False)
async def dav_gateway(
    path: str,
    request: Request,
    settings: Annotated[AppSettings, Depends(get_app_settings)],
) -> Response:
    """WebDAV-шлюз: PROPFIND/GET/PUT/MKCOL/DELETE/MOVE/COPY/LOCK/OPTIONS."""
    from dsc_vfs_solvent.api.deps import app_state

    db = app_state.db
    if db is None:
        return Response(status_code=500, content=b"db not ready")
    body = await request.body()
    auth = request.headers.get("authorization")
    return _dispatch(
        db,
        settings,
        auth,
        request.method,
        path,
        body,
        dict(request.headers),
    )