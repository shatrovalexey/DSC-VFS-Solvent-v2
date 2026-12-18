/* ==========================================================================
   dsc-vfs-solvent — администрирование настроек (Vue 3 + TypeScript).

   Отдельная страница /admin/settings. Показывает runtime-настройки,
   сгруппированные по смысловым разделам, и сохраняет их через PUT
   /api/admin/settings. Изменения применяются после перезапуска сервера.
   ========================================================================== */

import { createApp, defineComponent } from "vue";

const API = "/api";

// -- Типы ----------------------------------------------------------------

interface SettingsField {
  key: string;
  label: string;
  hint: string;
  value: number | string;
}

interface SettingsSection {
  key: string;
  title: string;
  fields: SettingsField[];
}

interface SettingsResponse {
  sections: SettingsSection[];
}

// -- Приложение Vue ------------------------------------------------------

createApp(
  defineComponent({
    data() {
      return {
        token: localStorage.getItem("token") || "",
        sections: [] as SettingsSection[],
        formValues: {} as Record<string, string | boolean>,
        loading: false,
        saving: false,
        savedMessage: "",
        savedError: false,
        _toastTimer: undefined as ReturnType<typeof setTimeout> | undefined,
      };
    },

    computed: {
      isAdmin(): boolean {
        const raw = localStorage.getItem("user");
        if (!raw) return false;
        try {
          return Boolean(JSON.parse(raw).is_admin);
        } catch {
          return false;
        }
      },
    },

    methods: {
      // -- HTTP ----------------------------------------------------------
      async api(path: string, options: RequestInit = {}): Promise<any> {
        const headers: Record<string, string> = {
          "Content-Type": "application/json",
          ...(options.headers as Record<string, string> | undefined),
        };
        if (this.token) headers["Authorization"] = "Bearer " + this.token;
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
        return res.status === 204 ? null : res.json();
      },

      message(msg: string, isError = false): void {
        this.savedMessage = msg;
        this.savedError = isError;
        clearTimeout(this._toastTimer);
        this._toastTimer = setTimeout(() => {
          this.savedMessage = "";
        }, 4000);
      },

      fieldType(key: string): string {
        if (key === "smtp_password" || key === "smtp_user") return "password";
        if (key === "verify_account_on_save") return "checkbox";
        return "number";
      },

      onCheckbox(key: string, event: Event): void {
        this.formValues[key] = Boolean(
          (event.target as HTMLInputElement).checked,
        );
      },

      // -- Загрузка ------------------------------------------------------
      async load(): Promise<void> {
        this.loading = true;
        try {
          const data: SettingsResponse = await this.api("/admin/settings");
          this.sections = data.sections;
          const values: Record<string, string | boolean> = {};
          for (const s of data.sections) {
            for (const f of s.fields) {
              values[`${s.key}.${f.key}`] =
                this.fieldType(f.key) === "checkbox"
                  ? Boolean(f.value)
                  : String(f.value);
            }
          }
          this.formValues = values;
        } catch (e) {
          this.message((e as Error).message, true);
        } finally {
          this.loading = false;
        }
      },

      // -- Сохранение ----------------------------------------------------
      async saveSection(si: number): Promise<void> {
        const section = this.sections[si];
        if (!section) return;
        const payload: Record<string, string | number | boolean> = {};
        for (const field of section.fields) {
          if (this.fieldType(field.key) === "checkbox") {
            payload[field.key] = Boolean(
              this.formValues[`${section.key}.${field.key}`],
            );
            continue;
          }
          const raw = (this.formValues[`${section.key}.${field.key}`] || "").trim();
          // Пустой «smtp_password» означает «не менять» — не отправляем его.
          if (field.key === "smtp_password" && raw === "") continue;
          if (field.key === "smtp_host" || field.key === "smtp_from") {
            payload[field.key] = raw;
            continue;
          }
          payload[field.key] = Number(raw);
        }
        this.saving = true;
        try {
          const res = await this.api("/admin/settings", {
            method: "PUT",
            body: JSON.stringify(payload),
          });
          this.message(res.message || "Настройки сохранены");
          await this.load();
        } catch (e) {
          this.message((e as Error).message, true);
        } finally {
          this.saving = false;
        }
      },
    },

    async mounted(): Promise<void> {
      if (!this.token) return;
      await this.load();
    },
  }),
).mount("#app");