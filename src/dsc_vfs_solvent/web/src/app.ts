/* ==========================================================================
   dsc-vfs-solvent — клиентская логика веб-интерфейса (Vue 3 + TypeScript).

   Vue импортируется из локального пакета «vue» и собирается в единый
   бандл (esbuild). CDN не используется, типы Vue берутся из node_modules.
   ========================================================================== */

import { createApp, defineComponent } from "vue";

const API = "/api";

// -- Типы данных API ------------------------------------------------------

interface AuthUser {
  id: number;
  username: string;
  is_admin: boolean;
  banned: boolean;
  banned_at: string | null;
  banned_until: string | null;
  email_confirmed: boolean;
  must_change_password: boolean;
}

interface AuthResponse {
  token: string;
  user: AuthUser;
}

interface FileItem {
  id: string;
  name: string;
  size: number;
  replication: string;
  folder: string;
  folder_id: string | null;
  created_at: string;
}

interface FolderItem {
  id: string;
  parent_id: string | null;
  name: string;
  path: string;
  created_at: string;
}

interface ShareLink {
  id: number;
  file_id: string;
  token: string;
  name: string;
  url: string;
  disabled: boolean;
  created_at: string;
}

interface ShareDownload {
  id: number;
  ip: string;
  user_agent: string;
  referer: string;
  downloaded_at: string;
}

interface AccountItem {
  id: number;
  driver: string;
  host: string;
  login: string;
  enabled: boolean;
  available: boolean | null;
  last_checked_at: string | null;
  last_error: string | null;
  nodes_count: number;
}

interface AdminUser {
  id: number;
  username: string;
  is_admin: boolean;
  banned: boolean;
  banned_at: string | null;
  banned_until: string | null;
}

// -- Схема полей формы аккаунта по типу драйвера --------------------------

interface AccountFieldDef {
  key: string;
  label: string;
  type: "text" | "password" | "number" | "url" | "email";
  placeholder: string;
  required: boolean;
  min?: number;
  max?: number;
  step?: number;
  defaultValue?: string | number;
  help?: string;
}

interface AccountDriverSpec {
  label: string;
  fields: AccountFieldDef[];
  /** Драйвер «на страх и риск»: выделяется в UI предупреждением о рисках. */
  risky?: boolean;
  /** Текст предупреждения о рисках (показывается в форме для risky-драйверов). */
  warning?: string;
}

// Поля формы для каждого драйвера. Поле port — number с диапазоном 1..65535
// и значением по умолчанию — стандартным портом протокола.
const ACCOUNT_DRIVERS: Record<string, AccountDriverSpec> = {
  ftp: {
    label: "FTP",
    fields: [
      { key: "host", label: "Хост", type: "text", placeholder: "ftp.example.com", required: true },
      { key: "port", label: "Порт", type: "number", placeholder: "21", required: true, min: 1, max: 65535, defaultValue: 21 },
      { key: "login", label: "Логин", type: "text", placeholder: "user", required: true },
      { key: "password", label: "Пароль", type: "password", placeholder: "••••••", required: true },
      { key: "path", label: "Каталог", type: "text", placeholder: "_vfs (по умолчанию)", required: false },
    ],
  },
  ftps: {
    label: "FTPS",
    fields: [
      { key: "host", label: "Хост", type: "text", placeholder: "ftp.example.com", required: true },
      { key: "port", label: "Порт", type: "number", placeholder: "21", required: true, min: 1, max: 65535, defaultValue: 21 },
      { key: "login", label: "Логин", type: "text", placeholder: "user", required: true },
      { key: "password", label: "Пароль", type: "password", placeholder: "••••••", required: true },
      { key: "path", label: "Каталог", type: "text", placeholder: "_vfs (по умолчанию)", required: false },
    ],
  },
  sftp: {
    label: "SFTP",
    fields: [
      { key: "host", label: "Хост", type: "text", placeholder: "sftp.example.com", required: true },
      { key: "port", label: "Порт", type: "number", placeholder: "22", required: true, min: 1, max: 65535, defaultValue: 22 },
      { key: "login", label: "Логин", type: "text", placeholder: "user", required: true },
      { key: "password", label: "Пароль", type: "password", placeholder: "••••••", required: true },
      { key: "path", label: "Каталог", type: "text", placeholder: "_vfs (по умолчанию)", required: false },
    ],
  },
  imap: {
    label: "IMAP",
    fields: [
      { key: "host", label: "Почтовый сервер", type: "text", placeholder: "imap.example.com", required: true },
      { key: "port", label: "Порт", type: "number", placeholder: "993", required: true, min: 1, max: 65535, defaultValue: 993 },
      { key: "login", label: "E-mail", type: "email", placeholder: "user@example.com", required: true },
      { key: "password", label: "Пароль", type: "password", placeholder: "••••••", required: true },
      { key: "path", label: "Папка ящика", type: "text", placeholder: "_vfs (по умолчанию)", required: false, defaultValue: "_vfs" },
    ],
  },
  webdav: {
    label: "WebDAV",
    fields: [
      { key: "host", label: "Сервер", type: "url", placeholder: "https://dav.example.com", required: true },
      { key: "port", label: "Порт", type: "number", placeholder: "443", required: true, min: 1, max: 65535, defaultValue: 443 },
      { key: "login", label: "Логин", type: "text", placeholder: "user", required: true },
      { key: "password", label: "Пароль", type: "password", placeholder: "••••••", required: true },
      { key: "path", label: "Каталог WebDAV", type: "text", placeholder: "_vfs (по умолчанию)", required: false },
    ],
  },
  s3: {
    label: "S3",
    fields: [
      { key: "host", label: "Endpoint", type: "text", placeholder: "s3.eu-central-1.amazonaws.com", required: true },
      { key: "port", label: "Порт", type: "number", placeholder: "443", required: true, min: 1, max: 65535, defaultValue: 443 },
      { key: "login", label: "Access Key", type: "text", placeholder: "AKIA…", required: true },
      { key: "password", label: "Secret Key", type: "password", placeholder: "••••••••••", required: true },
      { key: "path", label: "Бакет", type: "text", placeholder: "bucket-name", required: true, help: "Имя S3-бакета (без слэшей)." },
    ],
  },
  smb: {
    label: "SMB",
    fields: [
      { key: "host", label: "Сервер", type: "text", placeholder: "\\\\server или server", required: true },
      { key: "port", label: "Порт", type: "number", placeholder: "445", required: true, min: 1, max: 65535, defaultValue: 445 },
      { key: "login", label: "Пользователь", type: "text", placeholder: "user", required: true },
      { key: "password", label: "Пароль", type: "password", placeholder: "••••••", required: true },
      { key: "path", label: "Общий ресурс (share)", type: "text", placeholder: "shared", required: true, help: "Имя SMB-шары, например shared или C$. Внутри неё создаётся папка _vfs для частей." },
    ],
  },
  vk: {
    label: "VK (rk)",
    risky: true,
    fields: [
      { key: "login", label: "Access Token", type: "password", placeholder: "vk1.a…", required: true, help: "User access_token VK с правом docs." },
      { key: "path", label: "ID группы (необязат.)", type: "text", placeholder: "напр. -123456", required: false, help: "group_id сообщества (со знаком «-»), если грузим в документы сообщества." },
    ],
    warning:
      "Экспериментально, «на страх и риск». VK — не хранилище данных: массовая загрузка кусков " +
      "нарушает правила VK и может привести к блокировке аккаунта/приложения; нужны rights docs, " +
      "токен от «приложения», байтовая сохранность не гарантируется, есть антиспам-лимиты и " +
      "риск потери/недоступности документов.",
  },
};

// -- Хранилище ключа пользователя ----------------------------------------
// Ключ пользователя генерируется на клиенте и хранится ТОЛЬКО в localStorage.
// На сервер передаётся зашифрованным открытым RSA-ключом (RSA-OAEP).
function generateUserKey(): string {
  const arr = new Uint8Array(32);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
}

function pemToArrayBuffer(pem: string): ArrayBuffer {
  const b64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

async function importPublicKey(pem: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "spki",
    pemToArrayBuffer(pem),
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"],
  );
}

async function encryptUserKey(key: string, publicKeyPem: string): Promise<string> {
  const pub = await importPublicKey(publicKeyPem);
  const enc = new TextEncoder().encode(key);
  const cipher = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, pub, enc);
  const bytes = new Uint8Array(cipher);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

// -- Приложение Vue ------------------------------------------------------

createApp(
  defineComponent({
    data() {
      return {
        // Авторизация
        token: localStorage.getItem("token") || "",
        currentUser: null as AuthUser | null,
        userKey: localStorage.getItem("userKey") || "",

        // Приватное состояние (ключи с "_" Vue не делает реактивными)
        _serverPublicKeyCache: null as string | null,
        _toastTimer: undefined as ReturnType<typeof setTimeout> | undefined,

        // Формы
        loginUsername: "",
        loginPassword: "",
        regUsername: "",
        regPassword: "",
        verifyCode: "",
        needVerify: false,
        // 2FA вход (два шага: пароль → код из письма)
        need2fa: false,
        loginChallengeId: "",
        login2faCode: "",
        // Смена пароля
        newPass: "",
        newPassConfirm: "",
        showChangePassword: false,
        oldPassword: "",
        // Удаление аккаунта
        showDeleteAccount: false,
        deletePassword: "",
        accDriver: "ftp",
        // Справочник драйверов и их полей (для шаблона).
        accDrivers: ACCOUNT_DRIVERS as Record<string, AccountDriverSpec>,
        // Значения полей формы аккаунта (ключ — из ACCOUNT_DRIVERS).
        accFields: {} as Record<string, string | number>,
        // Уровень репликации для новых файлов
        fileReplication: "low",
        // Папка загрузки и текущий фильтр по папке.
        uploadFolder: "",
        currentFolder: "",
        folders: [] as string[],
        folderTree: [] as FolderItem[],
        newFolderName: "",
        selectedIds: [] as string[],
        // Публичная ссылка, показываемая в модале (null — закрыт).
        share: null as ShareLink | null,
        // Журнал скачиваний по открытой ссылке.
        shareDownloads: [] as ShareDownload[],
        adminSearch: "",
        // WebDAV-монтирование (сертификат).
        showWebDavCtrl: false,
        webDavUrl: "",
        clientCerts: [] as any[],

        // Данные
        files: [] as FileItem[],
        accounts: [] as AccountItem[],
        adminUsers: [] as AdminUser[],

        // Состояние
        loading: false,
        uploading: false,
        dragActive: false,
        toastMessage: "",
        toastError: false,
        // Прогресс фоновой загрузки (GET /files/tasks/{id})
        uploadStatus: "",
        uploadError: "",
        // SSE-поток статуса фоновой загрузки (вместо опроса).
        _eventSource: null as EventSource | null,
      };
    },

    computed: {
      isAuthed(): boolean {
        return Boolean(this.token && this.currentUser);
      },
      isAdmin(): boolean {
        return Boolean(this.currentUser && this.currentUser.is_admin);
      },
      accDriverSpec(): AccountDriverSpec | undefined {
        return ACCOUNT_DRIVERS[this.accDriver];
      },
      accDriverFields(): AccountFieldDef[] {
        return this.accDriverSpec ? this.accDriverSpec.fields : [];
      },
      accDriverLabel(): string {
        return this.accDriverSpec ? this.accDriverSpec.label : this.accDriver;
      },
      accDriverRisky(): boolean {
        return Boolean(this.accDriverSpec && this.accDriverSpec.risky);
      },
      accDriverWarning(): string {
        return (this.accDriverSpec && this.accDriverSpec.warning) || "";
      },
    },

    methods: {
      // -- Утилиты -------------------------------------------------------
      formatSize(bytes: number): string {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1048576) return (bytes / 1024).toFixed(1) + " KB";
        return (bytes / 1048576).toFixed(2) + " MB";
      },

      formatDate(value: string | undefined | null): string {
        if (!value) return "";
        const d = new Date(value);
        if (Number.isNaN(d.getTime())) return value;
        return d.toLocaleDateString("ru-RU");
      },

      replLabel(value: string): string {
        if (value === "high") return "критичный";
        if (value === "medium") return "важный";
        return "обычный";
      },

      replBadgeClass(value: string): string {
        if (value === "high") return "badge--high";
        if (value === "medium") return "badge--warn";
        return "badge--off";
      },

      formatBanDate(value: string | null): string {
        if (!value) return "";
        const d = new Date(value);
        if (Number.isNaN(d.getTime())) return value;
        return d.toLocaleString("ru-RU", {
          day: "2-digit",
          month: "2-digit",
          year: "numeric",
          hour: "2-digit",
          minute: "2-digit",
        });
      },

      // -- HTTP ----------------------------------------------------------
      async api(path: string, options: RequestInit = {}): Promise<any> {
        const headers: Record<string, string> = {
          "Content-Type": "application/json",
          ...(options.headers as Record<string, string> | undefined),
        };
        if (this.token) headers["Authorization"] = "Bearer " + this.token;
        if (
          this.userKey &&
          path !== "/auth/login" &&
          path !== "/auth/register"
        ) {
          const publicKeyPem = await this.getServerPublicKey();
          headers["X-VFS-Key"] = await encryptUserKey(this.userKey, publicKeyPem);
        }
        const res = await fetch(API + path, { ...options, headers });
        if (!res.ok) {
          let detail = res.statusText;
          try {
            detail = (await res.json()).detail || detail;
          } catch (e) {
            /* ignore */
          }
          throw new Error(detail);
        }
        if (res.status === 204) return null;
        const ct = res.headers.get("content-type") || "";
        return ct.includes("application/json") ? res.json() : res;
      },

      async getServerPublicKey(): Promise<string> {
        if (this._serverPublicKeyCache) return this._serverPublicKeyCache;
        const data = await fetch(API + "/auth/public-key").then((r) => r.json());
        this._serverPublicKeyCache = data.public_key;
        return this._serverPublicKeyCache;
      },

      toast(msg: string, isError = false): void {
        this.toastMessage = msg;
        this.toastError = isError;
        clearTimeout(this._toastTimer);
        this._toastTimer = setTimeout(() => {
          this.toastMessage = "";
        }, 3500);
      },

      // -- Авторизация ---------------------------------------------------
      handleAuthResponse(data: AuthResponse): void {
        this.token = data.token;
        this.currentUser = data.user;
        localStorage.setItem("token", this.token);
        localStorage.setItem("user", JSON.stringify(this.currentUser));
        if (!localStorage.getItem("userKey")) {
          localStorage.setItem("userKey", generateUserKey());
        }
        this.userKey = localStorage.getItem("userKey") || "";
        this.loadAll();
        if (this.isAdmin) this.adminLoadUsers();
        if (this.currentUser && this.currentUser.must_change_password) {
          this.showChangePassword = true;
          this.oldPassword = "";
          this.newPass = "";
          this.newPassConfirm = "";
          this.toast("Требуется сменить пароль", true);
        }
      },

      async login(): Promise<void> {
        const username = this.loginUsername.trim();
        const password = this.loginPassword;
        if (!username || !password) {
          this.toast("Введите e-mail и пароль", true);
          return;
        }
        try {
          const data = await this.api("/auth/login", {
            method: "POST",
            body: JSON.stringify({ username, password }),
          });
          if (data.two_factor_required) {
            // Шаг 1 пройден: ждём ввод кода из письма.
            this.loginChallengeId = data.challenge_id;
            this.loginPassword = "";
            this.need2fa = true;
            this.toast("Код входа отправлен на e-mail");
            this.verifyCode = "";
            return;
          }
          this.handleAuthResponse(data);
          this.toast("Добро пожаловать!");
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async submit2fa(): Promise<void> {
        const username = this.loginUsername.trim();
        const code = this.login2faCode.trim();
        if (!this.loginChallengeId || !code) {
          this.toast("Введите код из письма", true);
          return;
        }
        try {
          const data = await this.api("/auth/login-2fa", {
            method: "POST",
            body: JSON.stringify({
              username,
              code,
              challenge_id: this.loginChallengeId,
            }),
          });
          this.handleAuthResponse(data);
          this.need2fa = false;
          this.login2faCode = "";
          this.toast("Добро пожаловать!");
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async register(): Promise<void> {
        const username = this.regUsername.trim();
        const password = this.regPassword;
        if (!username || !password) {
          this.toast("Введите e-mail и пароль", true);
          return;
        }
        try {
          await this.api("/auth/register", {
            method: "POST",
            body: JSON.stringify({ username, password }),
          });
          this.loginUsername = username;
          this.needVerify = true;
          this.toast("Код подтверждения отправлен на e-mail");
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async verifyEmail(): Promise<void> {
        if (!this.verifyCode.trim()) {
          this.toast("Введите код из письма", true);
          return;
        }
        try {
          const data = await this.api("/auth/verify", {
            method: "POST",
            body: JSON.stringify({
              username: this.loginUsername.trim(),
              code: this.verifyCode.trim(),
            }),
          });
          this.handleAuthResponse(data);
          this.needVerify = false;
          this.verifyCode = "";
          this.toast("E-mail подтверждён");
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async forgotPassword(): Promise<void> {
        const username = this.loginUsername.trim();
        if (!username) {
          this.toast("Введите e-mail", true);
          return;
        }
        try {
          await this.api("/auth/forgot-password", {
            method: "POST",
            body: JSON.stringify({ username }),
          });
          this.toast("Новый пароль отправлен на e-mail. Смените его при входе");
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async changePassword(): Promise<void> {
        if (this.newPass !== this.newPassConfirm) {
          this.toast("Пароли не совпадают", true);
          return;
        }
        try {
          await this.api("/auth/change-password", {
            method: "POST",
            body: JSON.stringify({
              old_password: this.oldPassword,
              new_password: this.newPass,
            }),
          });
          this.showChangePassword = false;
          this.oldPassword = "";
          this.newPass = "";
          this.newPassConfirm = "";
          if (this.currentUser) this.currentUser.must_change_password = false;
          this.toast("Пароль изменён");
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async deleteAccount(): Promise<void> {
        if (!confirm("Удалить аккаунт? Все файлы будут уничтожены безвозвратно!")) {
          return;
        }
        try {
          await this.api("/auth/delete-account", {
            method: "POST",
            body: JSON.stringify({ password: this.deletePassword }),
          });
          this.toast("Аккаунт удалён");
          this.logout();
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async logout(): Promise<void> {
        try {
          await this.api("/auth/logout", { method: "POST", body: "{}" });
        } catch (e) {
          /* ignore */
        }
        this.token = "";
        this.currentUser = null;
        this.userKey = "";
        this.files = [];
        this.accounts = [];
        this.adminUsers = [];
        localStorage.removeItem("token");
        localStorage.removeItem("user");
        localStorage.removeItem("userKey");
        this.toast("Выход выполнен");
      },

      // -- Файлы ---------------------------------------------------------
      async loadFiles(): Promise<void> {
        this.loading = true;
        try {
          const q = this.currentFolder
            ? "?folder=" + encodeURIComponent(this.currentFolder)
            : "";
          this.files = await this.api("/files" + q);
        } catch (e) {
          this.toast((e as Error).message, true);
        } finally {
          this.loading = false;
        }
      },

      async loadFolders(): Promise<void> {
        try {
          this.folderTree = await this.api("/files/folders/tree");
          this.folders = this.folderTree.map((f: FolderItem) => f.path).sort();
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      folderTargetId(): string | null {
        const cur = this.folderTree.find((f: FolderItem) => f.path === this.currentFolder);
        return cur ? cur.id : null;
      },

      async createFolder(): Promise<void> {
        const name = this.newFolderName.trim();
        if (!name) {
          this.toast("Укажите имя папки", true);
          return;
        }
        try {
          const parent_id = this.folderTargetId();
          await this.api("/files/folders", {
            method: "POST",
            body: JSON.stringify({ name, parent_id }),
          });
          this.newFolderName = "";
          await this.loadFolders();
          this.toast("Папка создана");
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async renameFolder(folder: FolderItem): Promise<void> {
        const name = window.prompt("Новое имя папки:", folder.name);
        if (!name || name.trim() === folder.name) return;
        try {
          await this.api(`/files/folders/${folder.id}`, {
            method: "PATCH",
            body: JSON.stringify({ name: name.trim() }),
          });
          await Promise.all([this.loadFolders(), this.loadFiles()]);
          this.toast("Папка переименована");
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async deleteFolder(folder: FolderItem): Promise<void> {
        if (!window.confirm(`Удалить папку «${folder.path}»? Файлы в ней переместятся в корень.`)) {
          return;
        }
        try {
          await this.api(`/files/folders/${folder.id}`, { method: "DELETE" });
          if (this.currentFolder === folder.path) this.currentFolder = "";
          await Promise.all([this.loadFolders(), this.loadFiles()]);
          this.toast("Папка удалена");
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      goFolder(folder: string): void {
        this.currentFolder = folder || "";
        this.loadFiles();
      },

      async loadAll(): Promise<void> {
        try {
          await Promise.all([this.loadFiles(), this.loadFolders(), this.loadAccounts()]);
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      onFileInputChange(): void {
        const input = this.$refs.fileInput as HTMLInputElement | undefined;
        if (!input || !input.files || !input.files.length) return;
        this.uploadFile(input.files[0]);
        input.value = "";
      },

      async uploadForm(): Promise<void> {
        const input = this.$refs.fileInputForm as HTMLInputElement | undefined;
        if (!input || !input.files || !input.files.length) {
          this.toast("Выберите файл", true);
          return;
        }
        await this.uploadFile(input.files[0]);
        input.value = "";
      },

      onDragOver(): void {
        this.dragActive = true;
      },

      onDragLeave(): void {
        this.dragActive = false;
      },

      onDrop(event: DragEvent): void {
        this.dragActive = false;
        const files = event.dataTransfer?.files;
        if (!files || !files.length) {
          this.toast("Не удалось получить файл", true);
          return;
        }
        this.uploadFile(files[0]);
      },

      async uploadFile(file: File): Promise<void> {
        if (this.uploading) {
          this.toast("Дождитесь окончания текущей загрузки", true);
          return;
        }
        const fd = new FormData();
        fd.append("file", file);
        this.uploading = true;
        this.uploadStatus = "Приём файла…";
        this.uploadError = "";
        try {
          const params = new URLSearchParams({
            replication: this.fileReplication,
          });
          if (this.uploadFolder) params.set("folder", this.uploadFolder);
          const accepted = await this.api(
            "/files?" + params.toString(),
            { method: "POST", headers: {}, body: fd },
          );
          const refresh = async () => {
            await Promise.all([this.loadFiles(), this.loadFolders()]);
          };
          if (accepted && typeof accepted.task_id === "number") {
            this.uploadStatus = "Обработка…";
            await this.streamUploadStatus(accepted.task_id);
          } else {
            this.uploadStatus = "";
            this.toast("Файл загружен");
            await refresh();
          }
        } catch (e) {
          this.uploadStatus = "";
          this.uploadError = (e as Error).message;
          this.toast((e as Error).message, true);
        } finally {
          this.uploading = false;
        }
      },

      // Стрим статуса фоновой загрузки через Server-Sent Events (SSE) —
      // обновления приходят в реальном времени, без периодического опроса.
      streamUploadStatus(taskId: number): Promise<void> {
        const close = () => {
          if (this._eventSource) {
            this._eventSource.close();
            this._eventSource = null;
          }
        };
        return new Promise<void>((resolve) => {
          const es = new EventSource(
            `${API}/files/tasks/${taskId}/stream`,
          );
          this._eventSource = es;
          const finish = (status: string, error?: string) => {
            close();
            this.uploadStatus = "";
            if (status === "failed") {
              this.uploadError = error || "Ошибка загрузки";
              this.toast(this.uploadError, true);
            } else {
              this.uploadError = "";
              this.toast("Файл загружен");
            }
            Promise.all([this.loadFiles(), this.loadFolders()]);
            resolve();
          };
          es.onmessage = (ev: MessageEvent) => {
            let data: any;
            try {
              data = JSON.parse(ev.data);
            } catch (e) {
              return;
            }
            const { status, processed_chunks: chunks } = data || {};
            this.uploadStatus =
              status === "pending"
                ? "Ожидание…"
                : status === "running"
                  ? `Обработка… частей обработано: ${chunks || 0}`
                  : status === "done"
                    ? "Готово"
                    : "Ошибка";
            if (status === "done" || status === "failed") {
              finish(status, data.error);
            }
          };
          es.onerror = () => {
            // Событие недоступно — закрываем стрим и разрешаем завершение
            // (обновление статуса недоступно, но загрузка идёт в фоне).
            close();
            this.uploadStatus = "";
            this.toast("Поток статуса прерван", true);
            resolve();
          };
        });
      },

      async download(id: string): Promise<void> {
        try {
          const res = await fetch(`${API}/files/${id}/download`, {
            headers: { Authorization: "Bearer " + this.token },
          });
          if (!res.ok) throw new Error((await res.json()).detail || "Ошибка");
          const blob = await res.blob();
          const a = document.createElement("a");
          a.href = URL.createObjectURL(blob);
          a.download = "file-" + id;
          a.click();
          URL.revokeObjectURL(a.href);
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async removeFile(id: string): Promise<void> {
        try {
          await this.api("/files/" + id, { method: "DELETE" });
          this.toast("Файл удалён");
          await this.loadFiles();
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async replicateFile(id: string): Promise<void> {
        const sel = window.prompt("Уровень репликации (low/medium/high):", "high");
        if (sel === null) return;
        const level = sel.trim().toLowerCase();
        if (!["low", "medium", "high"].includes(level)) {
          this.toast("Некорректный уровень репликации", true);
          return;
        }
        try {
          const res = await this.api(
            `/files/${id}/replicate?level=${encodeURIComponent(level)}`,
            { method: "POST" },
          );
          this.toast(res.message || "Уровень репликации обновлён");
          await this.loadFiles();
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      // -- Публичные ссылки -------------------------------------------------
      async shareFile(id: string): Promise<void> {
        try {
          const link = await this.api("/files/" + id + "/share", { method: "POST" });
          this.share = link as ShareLink;
          this.shareDownloads = [];
          this.toast("Ссылка создана");
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async copyShare(url: string): Promise<void> {
        try {
          await navigator.clipboard.writeText(url);
          this.toast("Ссылка скопирована");
        } catch (e) {
          // Clipboard API недоступен — выделяем через select/execCommand.
          this.toast("Не удалось скопировать автоматически", true);
        }
      },

      async revokeShare(): Promise<void> {
        if (!this.share) return;
        if (!window.confirm("Отозвать ссылку? Она перестанет действовать навсегда.")) return;
        try {
          await this.api("/shares/" + this.share.id, { method: "DELETE" });
          this.share.disabled = true;
          this.toast("Ссылка отозвана");
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async loadShareDownloads(): Promise<void> {
        if (!this.share) return;
        try {
          this.shareDownloads = await this.api(
            `/shares/${this.share.id}/downloads`,
            { method: "GET" },
          );
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      // -- WebDAV-монтирование -------------------------------------------
      async openWebDavCtrl(): Promise<void> {
        this.showWebDavCtrl = true;
        try {
          const st = await this.api("/webdav/certificate/status", { method: "GET" });
          this.webDavUrl = st.dav_url || "";
        } catch (e) {
          this.toast((e as Error).message, true);
        }
        await this.loadClientCerts();
      },

      async loadClientCerts(): Promise<void> {
        try {
          this.clientCerts = await this.api("/webdav/client-certs", { method: "GET" });
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async issueClientCert(): Promise<void> {
        try {
          const res = await this.api("/webdav/client-cert", {
            method: "POST",
            body: JSON.stringify({ label: this.currentUser ? this.currentUser.username : "" }),
          });
          this.toast(res.message || "Сертификат выпущен");
          await this.loadClientCerts();
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async downloadClientCert(id: number): Promise<void> {
        try {
          const res = await fetch(`${API}/webdav/client-cert/${id}/download`, {
            headers: { Authorization: "Bearer " + this.token },
          });
          if (!res.ok) throw new Error((await res.json()).detail || "Ошибка");
          const blob = await res.blob();
          const a = document.createElement("a");
          a.href = URL.createObjectURL(blob);
          a.download = "dsc-vfs-client.p12";
          a.click();
          URL.revokeObjectURL(a.href);
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async revokeClientCert(id: number): Promise<void> {
        if (!window.confirm("Отозвать сертификат? Он перестанет пускать в WebDAV.")) return;
        try {
          const res = await this.api(`/webdav/client-cert/${id}`, { method: "DELETE" });
          this.toast(res.message || "Сертификат отозван");
          await this.loadClientCerts();
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async copyText(text: string): Promise<void> {
        try {
          await navigator.clipboard.writeText(text);
          this.toast("Скопировано");
        } catch (e) {
          this.toast("Не удалось скопировать автоматически", true);
        }
      },

      // -- Пакетные операции ----------------------------------------------
      toggleSelect(id: string): void {
        const idx = this.selectedIds.indexOf(id);
        if (idx >= 0) this.selectedIds.splice(idx, 1);
        else this.selectedIds.push(id);
      },

      toggleSelectAll(): void {
        if (this.selectedIds.length === this.files.length) {
          this.selectedIds = [];
        } else {
          this.selectedIds = this.files.map((f: FileItem) => f.id);
        }
      },

      async bulkDelete(): Promise<void> {
        if (!this.selectedIds.length) return;
        if (!window.confirm(`Удалить ${this.selectedIds.length} файл(ов)?`)) return;
        try {
          const res = await this.api("/files/bulk-delete", {
            method: "POST",
            body: JSON.stringify({ file_ids: this.selectedIds }),
          });
          this.selectedIds = [];
          this.toast(`Удалено: ${res.ok}, ошибок: ${res.failed}`);
          await this.loadFiles();
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async bulkReplicate(): Promise<void> {
        if (!this.selectedIds.length) return;
        const sel = window.prompt(
          "Уровень репликации для выбранных файлов (low/medium/high):",
          "medium",
        );
        if (sel === null) return;
        const level = sel.trim().toLowerCase();
        if (!["low", "medium", "high"].includes(level)) {
          this.toast("Некорректный уровень репликации", true);
          return;
        }
        try {
          const res = await this.api("/files/bulk-replicate", {
            method: "POST",
            body: JSON.stringify({ file_ids: this.selectedIds, level }),
          });
          this.selectedIds = [];
          this.toast(`Обработано: ${res.ok}, ошибок: ${res.failed}`);
          await this.loadFiles();
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      // -- Аккаунты ------------------------------------------------------
      async loadAccounts(): Promise<void> {
        try {
          this.accounts = await this.api("/accounts");
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      accInitFields(): void {
        const next: Record<string, string | number> = {};
        for (const f of this.accDriverFields) {
          next[f.key] = f.defaultValue ?? (f.type === "number" ? 0 : "");
        }
        this.accFields = next;
      },

      accountDriverChanged(): void {
        this.accInitFields();
      },

      async addAccount(): Promise<void> {
        const driver = this.accDriver;
        const defs = ACCOUNT_DRIVERS[driver]?.fields || [];
        // Обязательные поля: не пустые (для number — ненулевое число).
        for (const f of defs) {
          const value = this.accFields[f.key];
          const empty =
            f.required &&
            (value === undefined || value === "" ||
              (f.type === "number" && (value as number) <= 0));
          if (empty) {
            this.toast(`Укажите поле «${f.label}»`, true);
            return;
          }
        }
        const payload = {
          driver,
          host: String(this.accFields.host || ""),
          port: parseInt(String(this.accFields.port || "0"), 10),
          login: String(this.accFields.login || ""),
          password: String(this.accFields.password || ""),
          path: String(this.accFields.path || ""),
        };
        try {
          await this.api("/accounts", { method: "POST", body: JSON.stringify(payload) });
          this.toast("Аккаунт добавлен");
          this.accInitFields();
          await this.loadAccounts();
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async removeAccount(id: number): Promise<void> {
        const acc = this.accounts.find((a: AccountItem) => a.id === id);
        const nodesCount = acc ? acc.nodes_count || 0 : 0;
        const otherEnabled = this.accounts.some(
          (a: AccountItem) => a.id !== id && a.enabled,
        );

        if (nodesCount > 0 && !otherEnabled) {
          if (
            !confirm(
              `Удалить последний доступный аккаунт?\n\n` +
                `В нём хранится ${nodesCount} частей файлов, перенести их некуда.\n` +
                "ВСЕ сохранённые файлы будут безвозвратно уничтожены!\n\n" +
                "Продолжить удаление?",
            )
          ) {
            return;
          }
        } else if (nodesCount > 0) {
          if (
            !confirm(
              `В этом аккаунте хранится ${nodesCount} частей файлов.\n\n` +
                "При удалении части будут перенесены в другие доступные аккаунты.\n" +
                "Продолжить удаление?",
            )
          ) {
            return;
          }
        } else {
          if (!confirm("Удалить аккаунт?")) return;
        }

        try {
          const res = await this.api("/accounts/" + id, { method: "DELETE" });
          this.toast(res.message || "Аккаунт удалён");
          await this.loadAccounts();
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async checkAccount(id: number): Promise<void> {
        try {
          const acc = await this.api(
            "/accounts/" + id + "/check",
            { method: "POST" },
          );
          if (acc.available === false) {
            this.toast("Аккаунт недоступен: " + (acc.last_error || ""), true);
          } else if (acc.available === true) {
            this.toast("Аккаунт доступен");
          } else {
            this.toast("Проверка завершена");
          }
          await this.loadAccounts();
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      // -- Администрирование --------------------------------------------
      async adminLoadUsers(): Promise<void> {
        if (!this.isAdmin) return;
        const q = this.adminSearch.trim();
        try {
          this.adminUsers = await this.api(
            "/admin/users" + (q ? "?q=" + encodeURIComponent(q) : ""),
          );
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      adminClearSearch(): void {
        this.adminSearch = "";
        this.adminLoadUsers();
      },

      async adminBan(id: number): Promise<void> {
        if (!confirm("Забанить пользователя?")) return;
        try {
          const res = await this.api(`/admin/users/${id}/ban`, {
            method: "POST",
            body: "{}",
          });
          this.toast(res.message || "Пользователь забанен");
          await this.adminLoadUsers();
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },

      async adminUnban(id: number): Promise<void> {
        try {
          const res = await this.api(`/admin/users/${id}/unban`, {
            method: "POST",
            body: "{}",
          });
          this.toast(res.message || "Пользователь разбанен");
          await this.adminLoadUsers();
        } catch (e) {
          this.toast((e as Error).message, true);
        }
      },
    },

    async mounted(): Promise<void> {
      this.accInitFields();
      const storedUser = localStorage.getItem("user");
      if (this.token && storedUser) {
        try {
          this.currentUser = JSON.parse(storedUser);
          await this.api("/auth/me");
          await Promise.all([this.loadAll(), this.loadFolders()]);
          if (this.isAdmin) await this.adminLoadUsers();
        } catch (e) {
          this.token = "";
          this.currentUser = null;
          localStorage.clear();
        }
      }
    },
  }),
).mount("#app");