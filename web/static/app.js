(() => {
  "use strict";

  const KEEP_SECRET = "__KEYNEST_KEEP_SECRET__";
  const SESSION_WARN_MS = 25 * 60 * 1000;
  const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
  const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[ch]));
  const enc = (value) => encodeURIComponent(String(value ?? ""));

  const state = {
    resources: [],
    keys: [],
    keysView: { q: "", filter: "all", selected: "" },
    keyCreateRows: [],
    summaries: new Map(),
    route: { mode: "empty", project: "", environment: "", service: "" },
    hash: "",
    tab: "doc",
    fmt: readPref("keynest.fmt") === "env" ? "env" : "yaml",
    cur: null,
    folded: new Set(),
    matrix: {
      key: "", data: null, error: "", loading: false,
      vals: new Map(), saved: new Map(),
      q: "", filterDiff: false, filterDrift: false,
      other: null, drift: new Set()
    },
    history: [],
    editor: null,
    collapsedProjects: new Set(),
    collapsedEnvs: new Set(),
    pendingHash: null,
    bypassHash: false,
    fieldEdit: null,
    dialogScope: null,
    diffVersion: null,
    loggedIn: false,
    cdnStatusTimer: null,
    busy: false,
    lastActivity: Date.now(),
    sessionWarned: false,
    loginLockTimer: null,
    confirmHandler: null,
    preview: { raw: "", masked: "", visible: false, reveal: true, history: false },
    paletteItems: [],
    paletteIndex: 0
  };

  function readPref(key) {
    try {
      return localStorage.getItem(key) || "";
    } catch (_) {
      return "";
    }
  }

  function writePref(key, value) {
    try {
      localStorage.setItem(key, value);
    } catch (_) {
      // 隐私模式下写不进去，不影响使用
    }
  }

  const THEME_KEY = "keynest.theme";

  function applyTheme(value, persist = true) {
    const mode = value === "light" || value === "dark" ? value : "system";
    if (mode === "system") delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = mode;
    $$("[data-theme-select]").forEach((select) => { select.value = mode; });
    if (persist) {
      if (mode === "system") {
        try { localStorage.removeItem(THEME_KEY); } catch (_) {}
      } else {
        writePref(THEME_KEY, mode);
      }
    }
  }

  function initTheme() {
    applyTheme(readPref(THEME_KEY) || "system", false);
    $$("[data-theme-select]").forEach((select) => {
      select.addEventListener("change", (event) => applyTheme(event.target.value));
    });
  }

  class ApiError extends Error {
    constructor(message, status, retryAfter) {
      super(message);
      this.name = "ApiError";
      this.status = status;
      this.retryAfter = retryAfter;
    }
  }

  const isSensitive = (field) => Boolean(field && (field.sensitive || field.type === "secret"));
  const addressKey = (project, environment, service) => project + "|" + environment + "|" + service;

  function getPath(object, path) {
    let current = object;
    for (const part of String(path).split(".")) {
      if (!current || typeof current !== "object" || !(part in current)) return undefined;
      current = current[part];
    }
    return current;
  }

  function setPath(object, path, value) {
    const parts = String(path).split(".");
    let current = object;
    for (const part of parts.slice(0, -1)) {
      if (!current[part] || typeof current[part] !== "object") current[part] = {};
      current = current[part];
    }
    current[parts[parts.length - 1]] = value;
  }

  function readCookie(name) {
    for (const entry of document.cookie.split(";")) {
      const [key, ...rest] = entry.trim().split("=");
      if (key === name) return decodeURIComponent(rest.join("="));
    }
    return "";
  }

  function formatDate(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    const pad = (number) => String(number).padStart(2, "0");
    return date.getFullYear() + "-" + pad(date.getMonth() + 1) + "-" + pad(date.getDate()) +
      " " + pad(date.getHours()) + ":" + pad(date.getMinutes());
  }

  function toast(message, kind) {
    const node = $("#toast");
    node.textContent = message;
    node.classList.toggle("error", kind === "error");
    node.classList.add("show");
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => node.classList.remove("show"), 2800);
  }

  function toastError(error) {
    const message = error instanceof Error ? error.message : String(error);
    toast(message || "操作失败", "error");
  }

  function markActivity() {
    state.lastActivity = Date.now();
    state.sessionWarned = false;
  }

  async function api(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = { Accept: "application/json" };
    let body;
    if (options.body !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(options.body);
    }
    if (!SAFE_METHODS.has(method)) {
      const token = readCookie("keynest_csrf");
      if (token) headers["X-CSRF-Token"] = token;
    }
    let response;
    try {
      response = await fetch(path, {
        method,
        headers,
        body,
        credentials: "same-origin",
        cache: "no-store"
      });
    } catch (error) {
      throw new ApiError("无法连接服务，请检查网络后重试。", 0);
    }
    if (response.status === 401 && !options.skipAuth) {
      handleUnauthorized();
      throw new ApiError("登录已过期，请重新登录。", 401);
    }
    if (!response.ok) {
      const text = await response.text();
      let message = text;
      try {
        const data = JSON.parse(text);
        if (data && typeof data.error === "string") message = data.error;
      } catch (_) {
        // keep the raw response text
      }
      throw new ApiError(message || ("请求失败（" + response.status + "）"), response.status,
        response.headers.get("Retry-After"));
    }
    markActivity();
    if (response.status === 204) return null;
    if (options.rawText) return response.text();
    const type = response.headers.get("Content-Type") || "";
    if (type.includes("application/json")) return response.json();
    return response.text();
  }

  function handleUnauthorized() {
    if (!$("#login-screen").hidden) return;
    showLogin("登录已过期，请重新登录。");
  }

  function closeAllDialogs() {
    $$("dialog[open]").forEach((dialog) => dialog.close());
  }

  function showLogin(message) {
    state.loggedIn = false;
    clearInterval(state.cdnStatusTimer);
    state.cdnStatusTimer = null;
    state.pendingHash = null;
    state.bypassHash = false;
    clearInterval(state.loginLockTimer);
    closeAllDialogs();
    $("#app").hidden = true;
    $("#login-screen").hidden = false;
    $("#login-error").textContent = message || "";
    $("#login-password").value = "";
    $("#login-submit").disabled = false;
    $("#login-submit").textContent = "登录";
    $("#tree").innerHTML = "";
    state.resources = [];
    state.keys = [];
    state.summaries.clear();
    state.editor = null;
    state.history = [];
    document.title = "枢钥 Keynest · 登录";
    $("#login-password").focus();
  }

  function showApp() {
    $("#login-screen").hidden = true;
    $("#app").hidden = false;
    document.title = "枢钥 Keynest";
  }

  function dialogById(id) {
    return document.getElementById(id);
  }

  function openDialog(id) {
    const dialog = dialogById(id);
    if (dialog && !dialog.open) dialog.showModal();
    return dialog;
  }

  function closeDialog(dialog) {
    if (dialog && dialog.open) dialog.close();
  }

  function lockLoginForm(seconds) {
    const button = $("#login-submit");
    const error = $("#login-error");
    const total = Math.max(1, Number(seconds) || 60);
    let remainder = total;
    clearInterval(state.loginLockTimer);
    button.disabled = true;
    error.textContent = "尝试次数过多，请在 " +
      (total >= 60 ? Math.ceil(total / 60) + " 分钟后" : total + " 秒后") + "重试。";
    const tick = () => {
      button.textContent = total >= 60
        ? "请稍候 " + Math.floor(remainder / 60) + ":" + String(remainder % 60).padStart(2, "0")
        : "请稍候 " + remainder + "s";
      remainder -= 1;
      if (remainder < 0) {
        clearInterval(state.loginLockTimer);
        button.disabled = false;
        button.textContent = "登录";
        error.textContent = "";
      }
    };
    tick();
    state.loginLockTimer = setInterval(tick, 1000);
  }

  async function login(event) {
    event.preventDefault();
    const button = $("#login-submit");
    const error = $("#login-error");
    error.textContent = "";
    button.disabled = true;
    button.textContent = "登录中";
    try {
      await api("/api/v1/admin/login", {
        method: "POST",
        body: { password: $("#login-password").value },
        skipAuth: true
      });
      state.loggedIn = true;
      markActivity();
      $("#login-password").value = "";
      showApp();
      await bootstrap();
      toast("已登录");
    } catch (failure) {
      if (failure.status === 429) {
        lockLoginForm(failure.retryAfter);
        return;
      }
      if (failure.status === 401) error.textContent = "密码不正确，请重试。";
      else if (failure.status === 403) error.textContent = "请求来源不被允许，请通过正常入口访问。";
      else error.textContent = failure.message || "登录失败。";
    } finally {
      if (!state.loginLockTimer || !$("#login-submit").disabled) {
        button.disabled = false;
        button.textContent = "登录";
      }
    }
  }

  async function logout() {
    try {
      await fetch("/api/v1/admin/logout", {
        method: "POST",
        credentials: "same-origin",
        headers: { "X-CSRF-Token": readCookie("keynest_csrf") }
      });
    } catch (_) {
      // local sign-out still proceeds
    }
    showLogin("已退出登录。");
  }

  function safeDecode(value) {
    try {
      return decodeURIComponent(value);
    } catch (_) {
      return value;
    }
  }

  function parseHash(hash) {
    const parts = String(hash || "").replace(/^#\/?/, "").split("/").filter(Boolean).map(safeDecode);
    if (parts[0] === "keys") return { mode: "keys", project: "", environment: "", service: "" };
    if (parts[0] === "p" && parts[2] === "e") {
      if (parts[4] === "s" && parts[5]) {
        return { mode: "service", project: parts[1] || "", environment: parts[3] || "", service: parts[5] };
      }
      return { mode: "env", project: parts[1] || "", environment: parts[3] || "", service: "" };
    }
    return { mode: "empty", project: "", environment: "", service: "" };
  }

  function hashFor(route) {
    if (route.mode === "keys") return "#/keys";
    if (route.mode === "service") {
      return "#/p/" + enc(route.project) + "/e/" + enc(route.environment) + "/s/" + enc(route.service);
    }
    if (route.mode === "env") return "#/p/" + enc(route.project) + "/e/" + enc(route.environment);
    return "#/";
  }

  function findProject(id) {
    return state.resources.find((project) => project.id === id) || null;
  }

  function findEnvironment(projectId, environmentName) {
    const project = findProject(projectId);
    return project ? (project.environments || []).find((env) => env.name === environmentName) || null : null;
  }

  function findService(projectId, environmentName, serviceName) {
    const environment = findEnvironment(projectId, environmentName);
    return environment ? (environment.services || []).find((service) => service.name === serviceName) || null : null;
  }

  function serviceList() {
    const rows = [];
    for (const project of state.resources) {
      for (const environment of project.environments || []) {
        for (const service of environment.services || []) rows.push({ project, environment, service });
      }
    }
    return rows;
  }

  function findSummary(project, environment, service) {
    return state.summaries.get(addressKey(project, environment, service)) || null;
  }

  async function loadResources() {
    const payload = await api("/api/v1/admin/resources");
    state.resources = Array.isArray(payload && payload.projects) ? payload.projects : [];
    renderTree();
  }

  async function loadKeys() {
    const payload = await api("/api/v1/admin/keys");
    state.keys = Array.isArray(payload) ? payload : [];
  }

  async function loadSummaries() {
    const payload = await api("/api/v1/admin/configs");
    const map = new Map();
    for (const item of Array.isArray(payload) ? payload : []) {
      if (item && item.address) {
        map.set(addressKey(item.address.project, item.address.environment, item.address.service), item);
      }
    }
    state.summaries = map;
  }

  function renderCDNStatus(status) {
    const node = $("#cdn-status");
    const labels = {
      disabled: status.configured ? "CDN 自动关闭" : "CDN 未启用",
      verifying: "CDN 校验中",
      unavailable: "CDN 暂不可用",
      enabled: "CDN 已启用"
    };
    node.className = "cdn-status " + esc(status.state || "unavailable");
    node.textContent = labels[status.state] || "CDN 状态未知";
    const details = [];
    if (status.message) details.push(status.message);
    if (status.pending) details.push("待刷新任务：" + status.pending);
    if (status.lastError) details.push("最近错误：" + status.lastError);
    node.title = details.join("；");
    node.setAttribute("aria-label", [node.textContent, ...details].filter(Boolean).join("；"));
  }

  async function loadCDNStatus() {
    try {
      renderCDNStatus(await api("/api/v1/admin/cdn/status"));
    } catch (failure) {
      renderCDNStatus({ state: "unavailable", message: failure.message || "CDN 状态查询失败" });
      throw failure;
    }
  }

  async function bootstrap() {
    try {
      await Promise.all([loadResources(), loadKeys(), loadSummaries()]);
      try {
        await loadCDNStatus();
      } catch (failure) {
        if (failure.status !== 401) toastError(failure);
      }
      await handleRoute(location.hash || state.hash || "#/");
      clearInterval(state.cdnStatusTimer);
      state.cdnStatusTimer = setInterval(() => {
        if (state.loggedIn && document.visibilityState !== "hidden") {
          loadCDNStatus().catch(() => {});
        }
      }, 15000);
    } catch (failure) {
      if (failure.status !== 401) toastError(failure);
    }
  }

  function draftUrl(route, suffix) {
    return "/api/v1/admin/configs/" + enc(route.project) + "/" + enc(route.environment) + "/" +
      enc(route.service) + (suffix || "");
  }

  function displayValue(field, value) {
    if (value === undefined || value === null) return "";
    if (field.type === "boolean") return value === true || value === "true" ? "true" : "false";
    if (field.type === "json") {
      if (typeof value === "string") return value;
      try {
        return JSON.stringify(value, null, 2);
      } catch (_) {
        return String(value);
      }
    }
    return String(value);
  }

  function editorFromDraft(data, route) {
    const schema = data && Array.isArray(data.schema) ? data.schema : [];
    const values = {};
    const savedValues = {};
    const secrets = new Set(Array.isArray(data && data.secretSet) ? data.secretSet : []);
    const secretMode = new Map();
    const secretInput = new Map();
    const sourceValues = (data && data.values) || {};
    for (const field of schema) {
      const raw = getPath(sourceValues, field.path);
      const display = raw === KEEP_SECRET ? "" : displayValue(field, raw);
      values[field.path] = display;
      savedValues[field.path] = display;
      if (isSensitive(field)) {
        secretMode.set(field.path, "keep");
        secretInput.set(field.path, "");
      }
    }
    const summary = findSummary(route.project, route.environment, route.service);
    return {
      schema,
      savedSchema: JSON.stringify(schema),
      values,
      savedValues,
      baselineSecrets: secrets,
      secretMode,
      secretInput,
      version: data ? Number(data.version) || 0 : Number(summary && summary.version) || 0,
      updatedAt: (data && data.updatedAt) || (summary && summary.updatedAt) || "",
      exists: Boolean(data)
    };
  }

  async function loadDraftFor(route) {
    try {
      const data = await api(draftUrl(route));
      return editorFromDraft(data, route);
    } catch (failure) {
      if (failure.status === 404) return editorFromDraft(null, route);
      throw failure;
    }
  }

  function effectiveSecretSet(path) {
    if (!state.editor) return false;
    const mode = state.editor.secretMode.get(path) || "keep";
    if (mode === "clear") return false;
    if (state.editor.baselineSecrets.has(path)) return true;
    return mode === "replace" && String(state.editor.secretInput.get(path) || "").trim() !== "";
  }

  function fieldDirty(field) {
    if (!state.editor) return false;
    if (isSensitive(field)) {
      const path = field.path;
      const mode = state.editor.secretMode.get(path) || "keep";
      const base = state.editor.baselineSecrets.has(path);
      if (mode === "clear") return base;
      if (mode === "replace") return String(state.editor.secretInput.get(path) || "").trim() !== "";
      return false;
    }
    return String(state.editor.values[field.path] ?? "") !== String(state.editor.savedValues[field.path] ?? "");
  }

  function schemaDirty() {
    if (!state.editor) return false;
    return JSON.stringify(state.editor.schema) !== state.editor.savedSchema;
  }

  function dirtyCount() {
    if (!state.editor) return 0;
    let count = state.editor.schema.filter(fieldDirty).length;
    if (schemaDirty()) count += 1;
    return count + matrixDirtyCount();
  }

  function isDirty() {
    if (!state.editor) return false;
    if (schemaDirty() || state.editor.schema.some(fieldDirty)) return true;
    return matrixDirtyCount() > 0;
  }

  function fieldPatternIssue(field) {
    const segments = String(field.path || "").split(".");
    if (!field.path || segments.some((segment) => !/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(segment))) {
      return "字段路径只能包含字母、数字、点、下划线和连字符，且每段以字母或数字开头。";
    }
    if (field.environment && !/^[A-Za-z_][A-Za-z0-9_]*$/.test(field.environment)) {
      return "环境变量名只能包含字母、数字和下划线，且不能以数字开头。";
    }
    const yamlPath = field.yaml || field.path;
    if (String(yamlPath).split(".").some((segment) => !/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(segment))) {
      return "YAML 路径格式不正确。";
    }
    if (field.type === "enum" && (!Array.isArray(field.options) || field.options.length === 0)) {
      return "enum 字段至少需要一个可选值。";
    }
    if (isSensitive(field) && field.default !== undefined && field.default !== null) {
      return "敏感字段不能设置默认值。";
    }
    if (!String(field.label || "").trim()) return "字段需要显示名称。";
    return "";
  }

  // 后端 render.go:224-238 的规则：一个字段的 YAML 路径不能同时是另一个字段的父节点，
  // 否则 YAML 无法表达（标量键不能同时是映射）。返回所有「作为父节点」的字段 path。
  function yamlCollisionPaths(schema) {
    const result = new Set();
    const list = schema.filter((f) => f && f.path).map((f) => ({ path: f.path, y: f.yaml || f.path }));
    for (const item of list) {
      const prefix = item.y + ".";
      if (list.some((other) => other !== item && other.y.startsWith(prefix))) result.add(item.path);
    }
    return result;
  }

  function collectSchemaIssues() {
    const issues = new Map();
    if (!state.editor) return issues;
    const paths = new Map();
    const envs = new Map();
    const yamls = new Map();
    for (const field of state.editor.schema) {
      const pattern = fieldPatternIssue(field);
      if (pattern) issues.set(field.path, pattern);
      const yamlPath = field.yaml || field.path;
      if (paths.has(field.path)) issues.set(field.path, "字段路径与其他字段重复。");
      paths.set(field.path, true);
      if (field.environment) {
        if (envs.has(field.environment)) issues.set(field.path, "环境变量名与其他字段重复。");
        envs.set(field.environment, true);
      }
      if (yamls.has(yamlPath)) issues.set(field.path, "YAML 路径与其他字段重复。");
      yamls.set(yamlPath, true);
    }
    for (const path of yamlCollisionPaths(state.editor.schema)) {
      if (!issues.has(path)) issues.set(path, "此字段的 YAML 路径同时是其他字段的父节点，不能既有值又有子字段。");
    }
    return issues;
  }

  function validateField(field, issues) {
    if (!state.editor) return "";
    const schemaIssue = (issues || collectSchemaIssues()).get(field.path);
    if (schemaIssue) return schemaIssue;
    if (isSensitive(field)) {
      return field.required && !effectiveSecretSet(field.path) ? "尚未设置密钥值。" : "";
    }
    const raw = state.editor.values[field.path];
    const text = String(raw ?? "");
    if (field.required && text.trim() === "") return "此字段为必填项。";
    if (text.trim() === "") return "";
    if (field.type === "integer") {
      if (!/^[+-]?\d+$/.test(text.trim()) || !Number.isSafeInteger(Number(text))) {
        return "请输入整数。";
      }
    }
    if (field.type === "number" && !Number.isFinite(Number(text))) {
      return "请输入数字。";
    }
    if (field.type === "json") {
      try {
        JSON.parse(text);
      } catch (_) {
        return "JSON 格式不正确，请检查逗号与引号。";
      }
    }
    if (field.type === "enum" && Array.isArray(field.options) && field.options.length &&
      !field.options.includes(text)) {
      return "请选择列表中的值。";
    }
    return "";
  }

  function collectErrors() {
    if (!state.editor) return [];
    const issues = collectSchemaIssues();
    const result = [];
    state.editor.schema.forEach((field, index) => {
      const message = validateField(field, issues);
      if (message) result.push({ field, index, message });
    });
    return result;
  }

  function focusField(index) {
    const field = state.editor && state.editor.schema[index];
    if (field) jumpToField(field.path);
  }

  function currentServiceEntry() {
    if (state.route.mode !== "service") return null;
    const project = findProject(state.route.project);
    const environment = findEnvironment(state.route.project, state.route.environment);
    const service = findService(state.route.project, state.route.environment, state.route.service);
    if (!project || !environment || !service) return null;
    return { project, environment, service };
  }

  function renderChips() {
    if (!state.editor || state.route.mode !== "service") return;
    const entry = currentServiceEntry();
    const version = state.editor.version;
    const dirty = isDirty();
    const chips = [
      '<span class="chip chip-mono">' + (version ? "v" + version : "未发布") + "</span>",
      dirty
        ? '<span class="chip chip-warn"><span class="dot warn"></span>草稿有改动</span>'
        : (state.editor.exists
          ? '<span class="chip chip-success"><svg class="icon sm"><use href="#i-check"/></svg>已保存</span>'
          : '<span class="chip">未创建草稿</span>')
    ];
    if (entry) {
      chips.push(entry.service.keyId
        ? '<span class="chip chip-success"><svg class="icon sm"><use href="#i-key"/></svg>凭证已就绪</span>'
        : '<span class="chip chip-warn"><svg class="icon sm"><use href="#i-warn"/></svg>缺少凭证</span>');
    }
    $("#svc-chips").innerHTML = chips.join("");
  }

  function renderSaveLine() {
    if (!state.editor || state.route.mode !== "service") return;
    const errors = collectErrors();
    const changed = dirtyCount();
    const savedAt = state.editor.updatedAt ? formatDate(state.editor.updatedAt) : "尚未保存";
    const text = isDirty()
      ? changed + " 处改动 · 上次保存 " + savedAt
      : (state.editor.exists ? "所有改动已保存 · " + savedAt : "草稿尚未创建");
    $("#save-line").innerHTML = '<span class="dot ' + (isDirty() ? "warn" : "ok") + '"></span>' + esc(text);
    $("#msb-state").innerHTML = '<span class="dot ' + (isDirty() || errors.length ? "warn" : "ok") + '"></span>' +
      "<span>" + (isDirty() ? changed + " 处改动" : "已保存") +
      (errors.length ? ' · <span class="danger-text">' + errors.length + " 项待修正</span>"
        : ' · <span class="ok-text">校验通过</span>') +
      "</span>";
  }

  /* ============================================================
     配置文件视图
     一份数据两个投影：这里是「文件」，矩阵是「对照」。
     行号、层级、键名都由 schema 推导，值一律取 state.editor，
     这样未保存的改动能立刻显示，不用等后端回包。
     ============================================================ */

  const yamlPathOf = (field) => field.yaml || field.path;

  function buildDocRows() {
    const root = { kids: new Map(), order: [] };
    for (const field of state.editor.schema) {
      const segments = yamlPathOf(field).split(".");
      let node = root;
      for (let i = 0; i < segments.length; i++) {
        const segment = segments[i];
        if (!node.kids.has(segment)) {
          node.kids.set(segment, { kids: new Map(), order: [] });
          node.order.push(segment);
        }
        node = node.kids.get(segment);
        if (i === segments.length - 1) node.field = field;
      }
    }
    const rows = [];
    (function walk(node, depth, prefix) {
      for (const segment of node.order) {
        const kid = node.kids.get(segment);
        const yamlPath = prefix ? prefix + "." + segment : segment;
        const branch = kid.order.length > 0;
        rows.push({
          kind: branch ? "branch" : "field",
          depth,
          name: segment,
          yamlPath,
          field: branch ? null : kid.field,
          kids: kid.order.length
        });
        if (branch) walk(kid, depth + 1, yamlPath);
      }
    })(root, 0, "");
    return rows;
  }

  function docLayout() {
    const lnOf = new Map();
    if (!state.editor) return { rows: [], lnOf };
    if (state.fmt === "env") {
      const rows = state.editor.schema
        .filter((field) => field.environment)
        .map((field, index) => ({
          kind: "field",
          depth: 0,
          name: field.environment,
          yamlPath: yamlPathOf(field),
          field,
          n: index + 1
        }));
      for (const row of rows) lnOf.set(row.field.path, row.n);
      return { rows, lnOf };
    }
    const rows = buildDocRows();
    rows.forEach((row, index) => {
      row.n = index + 1;
      if (row.field) lnOf.set(row.field.path, row.n);
    });
    return { rows, lnOf };
  }

  function rowVisible(row) {
    const segments = row.yamlPath.split(".");
    for (let i = 1; i < segments.length; i++) {
      if (state.folded.has(segments.slice(0, i).join("."))) return false;
    }
    return true;
  }

  function guides(depth) {
    let html = "";
    for (let i = 0; i < depth; i++) html += '<i class="g' + (i === 0 ? " off" : "") + '"></i>';
    return html;
  }

  function valueControl(field) {
    const path = esc(field.path);
    if (isSensitive(field)) {
      const set = effectiveSecretSet(field.path);
      return '<input class="v-in" type="password" data-field="' + path + '" value="" placeholder="' +
        (set ? "已设置，输入以替换" : "未设置") + '" autocomplete="new-password" spellcheck="false" aria-label="' +
        path + '">';
    }
    const value = state.editor.values[field.path] ?? "";
    if (field.type === "enum") {
      const options = (field.options || []).map((option) => '<option value="' + esc(option) + '"' +
        (String(value) === option ? " selected" : "") + ">" + esc(option) + "</option>").join("");
      return '<select class="v-in" data-field="' + path + '" aria-label="' + path + '">' +
        '<option value="">（未设置）</option>' + options + "</select>";
    }
    if (field.type === "boolean") {
      return '<select class="v-in" data-field="' + path + '" aria-label="' + path + '">' +
        '<option value="true"' + (String(value) === "true" ? " selected" : "") + ">true</option>" +
        '<option value="false"' + (String(value) !== "true" ? " selected" : "") + ">false</option></select>";
    }
    const inputMode = field.type === "integer" || field.type === "number" ? ' inputmode="decimal"' : "";
    return '<input class="v-in" type="text" data-field="' + path + '" value="' + esc(value) + '"' + inputMode +
      ' spellcheck="false" aria-label="' + path + '">';
  }

  function docFlag(field) {
    if (isSensitive(field)) {
      return '<svg class="icon sm" style="color:var(--muted)"><use href="#i-lock"/></svg>';
    }
    return fieldDirty(field) ? '<span class="dot-flag"></span>' : "";
  }

  function docRow(row, message) {
    const field = row.field;
    const cls = "ln" + (state.fmt === "env" ? " env" : "") + (message ? " bad" : "") +
      (state.cur === field.path ? " cur" : "");
    if (state.fmt === "env") {
      return '<div class="' + cls + '" data-path="' + esc(field.path) + '">' +
        '<span class="no"><span class="n">' + row.n + "</span></span>" +
        '<span class="k"><span class="t" title="' + esc(field.environment) + '">' + esc(field.environment) + "</span></span>" +
        '<span class="eq">=</span>' +
        '<span class="v">' + valueControl(field) + "</span>" +
        '<span class="flag">' + docFlag(field) + "</span></div>";
    }
    return '<div class="' + cls + '" data-path="' + esc(field.path) + '">' +
      '<span class="no"><span class="n">' + row.n + "</span></span>" +
      '<span class="k">' + guides(row.depth) +
      '<span class="t" title="' + esc(row.yamlPath) + '">' + esc(row.name) + '</span><span class="colon">:</span></span>' +
      '<span class="v">' + valueControl(field) + "</span>" +
      '<span class="flag">' + docFlag(field) + "</span></div>";
  }

  function branchRow(row) {
    const open = !state.folded.has(row.yamlPath);
    return '<div class="ln parent" data-branch="' + esc(row.yamlPath) + '">' +
      '<span class="no"><span class="n">' + row.n + "</span>" +
      '<button class="fold" type="button" data-fold="' + esc(row.yamlPath) + '" aria-expanded="' + open +
      '" aria-label="' + (open ? "折叠 " : "展开 ") + esc(row.name) + '"><svg><use href="#i-fold"/></svg></button></span>' +
      '<span class="k">' + guides(row.depth) + '<span class="t">' + esc(row.name) + '</span><span class="colon">:</span></span>' +
      '<span class="v"><span class="cnt">' + row.kids + " 项</span>" +
      '<button class="add-child" type="button" data-add-child="' + esc(row.yamlPath) +
      '" aria-label="在此分组下添加字段" title="在此分组下添加字段">' +
      '<svg class="icon sm"><use href="#i-plus"/></svg></button></span>' +
      '<span class="flag"></span></div>';
  }

  function renderDoc() {
    renderDocEditor();
    renderDocSide();
  }

  function renderDocEditor() {
    if (!state.editor) return;
    const host = $("#ed");
    const schema = state.editor.schema;
    $("#tab-doc-count").textContent = String(schema.length);
    if (!schema.length) {
      host.innerHTML = '<div class="doc-empty"><h3>这个服务还没有配置字段</h3>' +
        "<p>先定义字段结构，或从 .env、YAML、JSON 导入。导入结果会先保存为草稿。</p>" +
        '<div class="empty-actions"><button class="btn btn-primary btn-sm" type="button" data-doc-action="add-field">添加字段</button>' +
        '<button class="btn btn-secondary btn-sm" type="button" data-doc-action="import">导入配置</button></div></div>';
      return;
    }
    const messageOf = new Map(collectErrors().map((item) => [item.field.path, item.message]));
    const { rows } = docLayout();
    const visible = rows.filter(rowVisible);
    if (!visible.length) {
      host.innerHTML = '<div class="doc-empty"><h3>没有可显示的字段</h3>' +
        "<p>当前格式下没有字段。切到 YAML 看全部字段，或先给字段填写环境变量名。</p></div>";
      return;
    }
    host.innerHTML = visible
      .map((row) => (row.kind === "branch" ? branchRow(row) : docRow(row, messageOf.get(row.field.path))))
      .join("");
  }

  function renderDocSide() {
    if (!state.editor) return;
    const { lnOf } = docLayout();
    const errors = collectErrors();
    const schema = state.editor.schema;
    const errorPaths = new Set(errors.map((item) => item.field.path));

    const stat = $("#doc-stat");
    stat.className = "docstat" + (errors.length ? " bad" : "");
    stat.innerHTML = errors.length
      ? '<svg class="icon sm"><use href="#i-warn"/></svg>' + errors.length + " 个字段待修正"
      : '<span class="dot ok"></span>校验通过';

    $("#issues").innerHTML = errors.length
      ? errors.map((item) => '<button class="issue" type="button" data-jump="' + esc(item.field.path) + '">' +
          '<svg class="icon sm"><use href="#i-warn"/></svg><span>' + esc(item.message) +
          '<span class="mono">' +
          esc(state.fmt === "env" ? (item.field.environment || "未映射到 .env") : yamlPathOf(item.field)) +
          " · " + (lnOf.has(item.field.path) ? "第 " + lnOf.get(item.field.path) + " 行" : "未出现在当前格式") +
          "</span></span></button>").join("")
      : '<p class="hint side-hint">没有发现问题。发布前会再校验一次路径、类型与映射重复。</p>';
    $("#issue-n").textContent = errors.length ? errors.length + " 项" : "0 项";

    const groups = [];
    const byHead = new Map();
    for (const field of schema) {
      const head = field.path.split(".")[0] || "字段";
      if (!byHead.has(head)) {
        byHead.set(head, []);
        groups.push(head);
      }
      byHead.get(head).push(field);
    }
    $("#index").innerHTML = groups.map((head) =>
      '<div class="ix-group">' + esc(head) + "</div>" +
      byHead.get(head).map((field) => {
        const label = state.fmt === "env"
          ? (field.environment || "—")
          : (yamlPathOf(field).split(".").slice(1).join(".") || yamlPathOf(field));
        const mark = errorPaths.has(field.path) ? " e" : fieldDirty(field) ? " m" : "";
        return '<button class="ix" type="button" data-jump="' + esc(field.path) + '">' +
          '<span class="d' + mark + '"></span><span class="ix-t" title="' + esc(yamlPathOf(field)) + '">' +
          esc(label) + "</span>" +
          '<span class="lnno">' + (lnOf.has(field.path) ? lnOf.get(field.path) : "—") + "</span></button>";
      }).join("")
    ).join("");
    $("#ix-n").textContent = schema.length + " 个";

    renderCur(lnOf);
  }

  function renderCur(lnOf) {
    const box = $("#cur");
    const field = state.cur ? state.editor.schema.find((item) => item.path === state.cur) : null;
    if (!field) {
      $("#cur-no").textContent = "";
      box.innerHTML = '<div class="cur-empty">点选任意一行，这里显示它的说明、类型与映射。</div>';
      return;
    }
    $("#cur-no").textContent = lnOf.has(field.path) ? "第 " + lnOf.get(field.path) + " 行" : "未显示";
    const current = isSensitive(field)
      ? (effectiveSecretSet(field.path) ? "已设置" : "未设置")
      : (state.editor.values[field.path] || "（空）");
    const mode = state.editor.secretMode.get(field.path) || "keep";
    box.innerHTML = '<div class="cur-card">' +
      '<div class="t">' + esc(field.label) + "</div>" +
      '<div class="p">' + esc(yamlPathOf(field)) + "</div>" +
      "<dl>" +
        "<dt>类型</dt><dd>" + esc(field.type) + "</dd>" +
        "<dt>环境变量</dt><dd>" + esc(field.environment || "—") + "</dd>" +
        "<dt>必填</dt><dd>" + (field.required ? "是" : "否") + "</dd>" +
        "<dt>当前值</dt><dd>" + esc(current) + "</dd>" +
      "</dl>" +
      (field.description ? '<p class="desc">' + esc(field.description) + "</p>" : "") +
      '<div class="cur-actions">' +
        '<button class="link" type="button" data-edit-field="' + esc(field.path) + '">编辑字段</button>' +
        '<button class="link danger-text" type="button" data-delete-field="' + esc(field.path) + '">删除</button>' +
        (isSensitive(field) && state.editor.baselineSecrets.has(field.path)
          ? (mode === "clear"
            ? '<button class="link" type="button" data-undo-secret="' + esc(field.path) + '">撤销清除</button>'
            : '<button class="link danger-text" type="button" data-clear-secret="' + esc(field.path) + '">清除密钥</button>')
          : "") +
      "</div></div>";
  }

  function jumpToField(path) {
    if (!state.editor) return;
    const field = state.editor.schema.find((item) => item.path === path);
    if (!field) return;
    if (state.fmt === "env" && !field.environment) {
      state.fmt = "yaml";
      syncFmtButtons();
    }
    state.cur = path;
    const segments = yamlPathOf(field).split(".");
    for (let i = 1; i < segments.length; i++) state.folded.delete(segments.slice(0, i).join("."));
    renderDoc();
    const row = $('#ed .ln[data-path="' + path + '"]');
    if (row) {
      row.scrollIntoView({ block: "center", behavior: "smooth" });
      row.classList.add("hit");
      setTimeout(() => row.classList.remove("hit"), 1400);
      const input = row.querySelector(".v-in");
      if (input && !isSensitive(field)) input.focus({ preventScroll: true });
    }
    $("#side").classList.remove("open");
    $("#open-side").setAttribute("aria-expanded", "false");
  }

  function syncFmtButtons() {
    $$("#panel-doc .fmt button").forEach((button) => {
      button.setAttribute("aria-selected", String(button.dataset.fmt === state.fmt));
    });
    const foldAll = $("#fold-all");
    if (foldAll) {
      foldAll.hidden = state.fmt === "env";
      foldAll.textContent = "全部折叠";
    }
  }

  function setFmt(fmt) {
    state.fmt = fmt === "env" ? "env" : "yaml";
    syncFmtButtons();
    writePref("keynest.fmt", state.fmt);
    renderDoc();
  }

  function toggleFoldAll() {
    const branches = buildDocRows().filter((row) => row.kind === "branch");
    const allFolded = branches.length > 0 && branches.every((row) => state.folded.has(row.yamlPath));
    state.folded.clear();
    if (!allFolded) branches.forEach((row) => state.folded.add(row.yamlPath));
    $("#fold-all").textContent = allFolded ? "全部折叠" : "全部展开";
    renderDocEditor();
  }

  function updateDocRow(field) {
    const row = $('#ed .ln[data-path="' + field.path + '"]');
    if (!row) return;
    const message = validateField(field);
    row.classList.toggle("bad", Boolean(message));
    const flag = row.querySelector(".flag");
    if (flag && !isSensitive(field)) flag.innerHTML = docFlag(field);
  }

  // 分支行的右键菜单（动态浮层，点击或滚动后关闭）。
  function closeContextMenu() {
    const menu = $("#ctx-menu");
    if (menu) menu.remove();
  }

  function showContextMenu(event, branchPath) {
    closeContextMenu();
    const menu = document.createElement("div");
    menu.id = "ctx-menu";
    menu.className = "ctx-menu";
    menu.setAttribute("role", "menu");
    menu.innerHTML =
      '<button type="button" role="menuitem" data-ctx="add-child">' +
      '<svg class="icon sm"><use href="#i-plus"/></svg>在此分组下添加字段</button>' +
      '<button type="button" role="menuitem" data-ctx="fold">' +
      '<svg class="icon sm"><use href="#i-fold"/></svg>折叠 / 展开此分组</button>';
    menu.addEventListener("click", (clickEvent) => {
      const item = clickEvent.target.closest("[data-ctx]");
      if (!item) return;
      const action = item.dataset.ctx;
      closeContextMenu();
      if (action === "add-child") openFieldDialog("add", undefined, branchPath);
      if (action === "fold") {
        if (state.folded.has(branchPath)) state.folded.delete(branchPath);
        else state.folded.add(branchPath);
        renderDocEditor();
      }
    });
    document.body.appendChild(menu);
    const pad = 6;
    const rect = menu.getBoundingClientRect();
    const x = Math.min(event.clientX, window.innerWidth - rect.width - pad);
    const y = Math.min(event.clientY, window.innerHeight - rect.height - pad);
    menu.style.left = Math.max(pad, x) + "px";
    menu.style.top = Math.max(pad, y) + "px";
    const first = menu.querySelector("button");
    if (first) first.focus();
  }

  function handleDocContextMenu(event) {
    if (!state.editor || state.fmt !== "yaml") return;
    const branch = event.target.closest(".ln.parent[data-branch]");
    if (!branch) {
      closeContextMenu();
      return;
    }
    event.preventDefault();
    showContextMenu(event, branch.dataset.branch);
  }

  function handleDocClick(event) {
    if (!state.editor) return;
    closeContextMenu();
    const action = event.target.closest("[data-doc-action]");
    if (action) {
      if (action.dataset.docAction === "add-field") openFieldDialog("add");
      if (action.dataset.docAction === "import") openImportDialog();
      return;
    }
    const fold = event.target.closest("[data-fold]");
    if (fold) {
      const path = fold.dataset.fold;
      if (state.folded.has(path)) state.folded.delete(path);
      else state.folded.add(path);
      renderDocEditor();
      return;
    }
    const addChild = event.target.closest("[data-add-child]");
    if (addChild) {
      openFieldDialog("add", undefined, addChild.dataset.addChild);
      return;
    }
    const jump = event.target.closest("[data-jump]");
    if (jump) {
      jumpToField(jump.dataset.jump);
      return;
    }
    const edit = event.target.closest("[data-edit-field]");
    if (edit) {
      const index = state.editor.schema.findIndex((field) => field.path === edit.dataset.editField);
      if (index >= 0) openFieldDialog("edit", index);
      return;
    }
    const remove = event.target.closest("[data-delete-field]");
    if (remove) {
      const index = state.editor.schema.findIndex((field) => field.path === remove.dataset.deleteField);
      if (index >= 0) deleteField(index);
      return;
    }
    const clear = event.target.closest("[data-clear-secret]");
    if (clear) {
      const path = clear.dataset.clearSecret;
      state.editor.secretMode.set(path, "clear");
      state.editor.secretInput.set(path, "");
      renderDoc();
      renderChips();
      renderSaveLine();
      toast("保存草稿后清除该密钥");
      return;
    }
    const undo = event.target.closest("[data-undo-secret]");
    if (undo) {
      const path = undo.dataset.undoSecret;
      state.editor.secretMode.set(path, "keep");
      state.editor.secretInput.set(path, "");
      renderDoc();
      renderChips();
      renderSaveLine();
      return;
    }
    if (event.target.closest("#fold-all")) {
      toggleFoldAll();
      return;
    }
    if (event.target.closest("#doc-add-field")) {
      openFieldDialog("add");
      return;
    }
    if (event.target.closest("#doc-import")) {
      openImportDialog();
      return;
    }
    if (event.target.closest("#open-side")) {
      const open = $("#side").classList.toggle("open");
      $("#open-side").setAttribute("aria-expanded", String(open));
      return;
    }
    const row = event.target.closest(".ln[data-path]");
    if (row) {
      state.cur = row.dataset.path;
      $$("#ed .ln").forEach((item) => item.classList.toggle("cur", item.dataset.path === state.cur));
      renderCur(docLayout().lnOf);
    }
  }

  function handleDocInput(event) {
    if (!state.editor) return;
    const target = event.target.closest("[data-field]");
    if (!target) return;
    const path = target.dataset.field;
    const field = state.editor.schema.find((item) => item.path === path);
    if (!field) return;
    if (isSensitive(field)) {
      const text = target.value;
      state.editor.secretInput.set(path, text);
      if (text === "" && state.editor.baselineSecrets.has(path)) {
        state.editor.secretMode.set(path, "keep");
      } else {
        state.editor.secretMode.set(path, "replace");
      }
    } else {
      state.editor.values[path] = target.value;
    }
    updateDocRow(field);
    renderDocSide();
    renderChips();
    renderSaveLine();
    renderTree();
  }

  function handleDocFocus(event) {
    const target = event.target.closest(".v-in");
    if (!target || !state.editor) return;
    const path = target.dataset.field;
    if (state.cur === path) return;
    state.cur = path;
    $$("#ed .ln").forEach((row) => row.classList.toggle("cur", row.dataset.path === path));
    renderCur(docLayout().lnOf);
  }

  /* ============================================================
     环境矩阵视图
     同一个字段横着看三个环境。斜纹列 = 不参与本次对照，
     与「有没有差异」无关——否则用户会误读成「这列有问题」。
     ============================================================ */

  function matrixKey() {
    return state.route.project + "|" + state.route.service;
  }

  function readDrift(key) {
    try {
      const raw = JSON.parse(readPref("keynest.drift." + key) || "[]");
      return new Set(Array.isArray(raw) ? raw : []);
    } catch (_) {
      return new Set();
    }
  }

  function saveDrift() {
    writePref("keynest.drift." + state.matrix.key, JSON.stringify([...state.matrix.drift]));
  }

  function matrixDirtyEnvs() {
    const m = state.matrix;
    const dirty = [];
    if (!m.data) return dirty;
    for (const [env, values] of m.vals) {
      if (env === state.route.environment) continue;
      const saved = m.saved.get(env);
      if (!saved) continue;
      for (const [path, value] of values) {
        if (String(saved.get(path) ?? "") !== String(value ?? "")) {
          dirty.push(env);
          break;
        }
      }
    }
    return dirty;
  }

  function matrixDirtyCount() {
    const m = state.matrix;
    if (!m.data) return 0;
    let count = 0;
    for (const [env, values] of m.vals) {
      if (env === state.route.environment) continue;
      const saved = m.saved.get(env);
      if (!saved) continue;
      for (const [path, value] of values) {
        if (String(saved.get(path) ?? "") !== String(value ?? "")) count += 1;
      }
    }
    return count;
  }

  async function loadMatrix(force) {
    if (!state.editor || state.route.mode !== "service") return;
    const key = matrixKey();
    if (!force && state.matrix.key === key && (state.matrix.data || state.matrix.loading)) {
      renderMatrix();
      return;
    }
    const previous = state.matrix.key === key ? state.matrix : null;
    const matrix = {
      key,
      data: null,
      error: "",
      loading: true,
      vals: new Map(),
      saved: new Map(),
      q: previous ? previous.q : "",
      filterDiff: previous ? previous.filterDiff : false,
      filterDrift: previous ? previous.filterDrift : false,
      other: null,
      drift: previous ? previous.drift : readDrift(key)
    };
    state.matrix = matrix;
    renderMatrix();
    try {
      const data = await api("/api/v1/admin/matrix/" + enc(state.route.project) + "/" + enc(state.route.service));
      if (state.matrix !== matrix) return;
      // 当前环境永远排第一列，其余按项目顺序；对照起来才不会因为字典序把 prod 挤到中间。
      const baseEnv = data.environments.find((item) => item.name === state.route.environment);
      data.environments = baseEnv
        ? [baseEnv, ...data.environments.filter((item) => item !== baseEnv)]
        : data.environments;
      matrix.data = data;
      matrix.loading = false;
      for (const environment of data.environments) {
        const values = new Map();
        for (const field of data.fields) {
          const cell = (field.cells && field.cells[environment.name]) || {};
          values.set(field.path, cell.value === undefined ? "" : cell.value);
        }
        matrix.vals.set(environment.name, values);
        matrix.saved.set(environment.name, new Map(values));
      }
      const others = data.environments.filter((item) => item.name !== state.route.environment && item.exists);
      matrix.other = others.length ? others[0].name : null;
    } catch (failure) {
      if (state.matrix !== matrix) return;
      matrix.loading = false;
      matrix.error = failure.status === 404
        ? "这个服务还没有任何环境的草稿，先在配置文件里保存一次。"
        : (failure.message || "环境矩阵载入失败");
    }
    if (state.tab === "matrix") renderMatrix();
  }

  function cellOf(field, env) {
    return (field.cells && field.cells[env]) || {};
  }

  function matrixAlerting(field) {
    const m = state.matrix;
    const base = state.route.environment;
    const other = m.other;
    if (!other || m.drift.has(field.path)) return false;
    const left = cellOf(field, base);
    const right = cellOf(field, other);
    if (Boolean(left.missing) !== Boolean(right.missing)) return true;
    if (left.missing || right.missing) return false;
    if (field.sensitive) return Boolean(left.set) !== Boolean(right.set);
    const baseValue = base === state.route.environment
      ? (state.editor.values[field.path] ?? "")
      : (left.value || "");
    const values = m.vals.get(other);
    const otherValue = values ? (values.get(field.path) ?? "") : (right.value || "");
    return String(baseValue) !== String(otherValue);
  }

  function matrixCell(field, env) {
    const m = state.matrix;
    const base = state.route.environment;
    const other = m.other;
    const cell = cellOf(field, env);
    const info = m.data.environments.find((item) => item.name === env);
    let cls = "cell";
    if (env !== base && env !== other) cls += " ref";
    else if (matrixAlerting(field)) cls += " diff";
    const attr = ' data-env="' + esc(env) + '" data-field="' + esc(field.path) + '"';
    if (!info || !info.exists) return '<div class="' + cls + ' na"' + attr + ">未创建</div>";
    if (cell.missing) return '<div class="' + cls + ' na"' + attr + ">未定义</div>";
    if (field.sensitive) {
      const set = env === base ? effectiveSecretSet(field.path) : Boolean(cell.set);
      return '<div class="' + cls + '"' + attr + '><span class="setv' + (set ? "" : " off") + '">' +
        (set ? "已设置" : "未设置") + "</span></div>";
    }
    const values = m.vals.get(env);
    const value = env === base
      ? (state.editor.values[field.path] ?? "")
      : (values ? (values.get(field.path) ?? "") : (cell.value || ""));
    const label = esc(field.path + " " + env);
    if (field.type === "enum") {
      const options = (field.options || []).map((option) => '<option value="' + esc(option) + '"' +
        (String(value) === option ? " selected" : "") + ">" + esc(option) + "</option>").join("");
      return '<div class="' + cls + '"' + attr + '><select' + attr + ' aria-label="' + label + '">' +
        '<option value="">（空）</option>' + options + "</select></div>";
    }
    if (field.type === "boolean") {
      return '<div class="' + cls + '"' + attr + '><select' + attr + ' aria-label="' + label + '">' +
        '<option value="true"' + (String(value) === "true" ? " selected" : "") + ">true</option>" +
        '<option value="false"' + (String(value) !== "true" ? " selected" : "") + ">false</option></select></div>";
    }
    return '<div class="' + cls + '"' + attr + '><input type="text"' + attr + ' value="' + esc(value) +
      '" spellcheck="false" aria-label="' + label + '"></div>';
  }

  function matrixFieldMatches(field) {
    const m = state.matrix;
    if (m.q) {
      const needle = m.q.toLowerCase();
      if (!field.path.toLowerCase().includes(needle) && !String(field.label || "").toLowerCase().includes(needle)) {
        return false;
      }
    }
    if (m.filterDiff && !matrixAlerting(field)) return false;
    if (m.filterDrift && !m.drift.has(field.path)) return false;
    return true;
  }

  function renderMatrix() {
    const host = $("#mx");
    const m = state.matrix;
    if (m.loading) {
      host.innerHTML = '<div class="mx-empty">正在载入各环境配置…</div>';
      updateMatrixCounts();
      return;
    }
    if (m.error) {
      host.innerHTML = '<div class="mx-empty">' + esc(m.error) + "</div>";
      updateMatrixCounts();
      return;
    }
    const data = m.data;
    if (!data) return;
    const envs = data.environments;
    host.style.setProperty("--cols", "300px repeat(" + envs.length + ", minmax(140px, 1fr))");
    host.style.setProperty("--cols-m", "152px repeat(" + envs.length + ", minmax(119px, 1fr))");

    const errorPaths = new Set(collectErrors().map((item) => item.field.path));
    const groups = [];
    const byHead = new Map();
    for (const field of data.fields) {
      const head = field.path.split(".")[0] || "字段";
      if (!byHead.has(head)) {
        byHead.set(head, []);
        groups.push(head);
      }
      byHead.get(head).push(field);
    }

    let html = '<div class="mrow mhead"><div class="c name">字段</div>' +
      envs.map((environment) => '<div class="c env-col"><span class="env">' + esc(environment.name) +
        '</span><span class="tag">' +
        (!environment.exists ? "未创建" : environment.version ? "v" + environment.version : "未发布") +
        "</span></div>").join("") + "</div>";

    let shown = 0;
    for (const head of groups) {
      const rows = byHead.get(head).filter(matrixFieldMatches);
      if (!rows.length) continue;
      shown += rows.length;
      html += '<div class="mgrp"><h2>' + esc(head) + '</h2><span class="pfx">' + esc(head) + ".*</span></div>";
      for (const field of rows) {
        const alert = matrixAlerting(field);
        const drift = m.drift.has(field.path);
        const failed = errorPaths.has(field.path);
        const parts = field.path.split(".");
        const middle = parts.slice(1, -1).join(".") + (parts.length > 2 ? "." : "");
        const icon = failed
          ? '<svg class="icon sm"><use href="#i-warn"/></svg>'
          : alert ? '<svg class="icon sm"><use href="#i-diff"/></svg>'
            : drift ? '<svg class="icon sm"><use href="#i-lock"/></svg>'
              : '<svg class="icon sm" style="opacity:.35"><use href="#i-same"/></svg>';
        html += '<div class="mrow field' + (failed ? " err" : "") + '" data-path="' + esc(field.path) + '">' +
          '<div class="c name">' +
            '<button class="namebtn" type="button" data-open="' + esc(field.path) + '" title="在配置文件中打开">' +
              '<span class="st' + (failed ? " err" : alert ? " diff" : drift ? " lock" : "") + '">' + icon + "</span>" +
              '<span class="nm"><code class="p"><span class="pfx">' + esc(parts[0]) + '.</span><span class="mid">' +
              esc(middle) + '</span><span class="leaf">' + esc(parts[parts.length - 1]) + "</span></code>" +
              '<span class="l">' + esc(field.label || "") + (failed ? " · 取值无效" : "") + "</span></span>" +
            "</button>" +
            '<button class="icon-btn lockbtn" type="button" aria-pressed="' + drift + '" data-lock="' + esc(field.path) +
            '" title="标记为允许环境差异"><svg class="icon sm"><use href="#' + (drift ? "i-lock" : "i-unlock") +
            '"/></svg></button>' +
          "</div>" +
          envs.map((environment) => matrixCell(field, environment.name)).join("") +
        "</div>";
      }
    }
    if (!shown) html += '<div class="mx-empty">没有匹配的字段，换个关键词或清除筛选。</div>';
    host.innerHTML = html;
    updateMatrixCounts();
  }

  function updateMatrixCounts() {
    const m = state.matrix;
    const data = m.data;
    let alerts = 0;
    let drifts = 0;
    if (data) {
      for (const field of data.fields) {
        if (matrixAlerting(field)) alerts += 1;
        if (m.drift.has(field.path)) drifts += 1;
      }
    }
    $("#mx-diff").textContent = alerts;
    $("#mx-drift").textContent = drifts;
    const badge = $("#tab-matrix-count");
    badge.textContent = alerts || "";
    badge.title = alerts ? alerts + " 个字段在环境间不一致" : "";
    const scope = $("#mx-scope");
    if (m.other) {
      scope.hidden = false;
      scope.textContent = "对照 " + m.other;
      scope.setAttribute("aria-pressed", "true");
    } else {
      scope.hidden = true;
    }
    $("#mx-sum").textContent = !data ? "" : (m.other
      ? (state.route.environment + " 与 " + m.other +
        (alerts ? " 有 " + alerts + " 个字段不一致" : " 完全一致") + " · " + drifts + " 个已允许")
      : "只有一个环境，无法对照");
  }

  function cycleMatrixScope() {
    const m = state.matrix;
    if (!m.data) return;
    const others = m.data.environments.filter((item) => item.name !== state.route.environment && item.exists);
    if (others.length < 2) return;
    const index = others.findIndex((item) => item.name === m.other);
    m.other = others[(index + 1) % others.length].name;
    renderMatrix();
  }

  function handleMatrixClick(event) {
    const open = event.target.closest("[data-open]");
    if (open) {
      setTab("doc");
      jumpToField(open.dataset.open);
      return;
    }
    const lock = event.target.closest("[data-lock]");
    if (lock) {
      const path = lock.dataset.lock;
      if (state.matrix.drift.has(path)) state.matrix.drift.delete(path);
      else state.matrix.drift.add(path);
      saveDrift();
      renderMatrix();
      return;
    }
    const filter = event.target.closest("[data-mfilter]");
    if (filter) {
      const key = filter.dataset.mfilter === "diff" ? "filterDiff" : "filterDrift";
      state.matrix[key] = !state.matrix[key];
      filter.setAttribute("aria-pressed", String(state.matrix[key]));
      renderMatrix();
      return;
    }
    if (event.target.closest("#mx-scope")) cycleMatrixScope();
  }

  function handleMatrixInput(event) {
    const target = event.target.closest("[data-field]");
    if (!target || !state.matrix.data) return;
    const env = target.dataset.env;
    const path = target.dataset.field;
    if (env === state.route.environment) {
      state.editor.values[path] = target.value;
    } else {
      const values = state.matrix.vals.get(env);
      if (values) values.set(path, target.value);
    }
    updateMatrixCounts();
    renderChips();
    renderSaveLine();
    renderTree();
  }

  function handleMatrixChange(event) {
    if (!event.target.closest("[data-field]")) return;
    renderMatrix();
  }

  // 矩阵里改的是「别的环境」，保存时按环境各发一次 PUT。
  // 每次先取该环境的最新草稿，用它的 schema 提交，避免把并集结构写进去。
  async function saveMatrixOthers() {
    const envs = matrixDirtyEnvs();
    const saved = [];
    for (const env of envs) {
      const route = { project: state.route.project, environment: env, service: state.route.service };
      let data = null;
      try {
        data = await api(draftUrl(route));
      } catch (failure) {
        if (failure.status !== 404) throw failure;
      }
      if (!data) continue;
      const editor = editorFromDraft(data, route);
      const values = state.matrix.vals.get(env);
      for (const field of editor.schema) {
        if (isSensitive(field) || !values || !values.has(field.path)) continue;
        editor.values[field.path] = values.get(field.path);
      }
      await api(draftUrl(route), { method: "PUT", body: payloadForEditor(editor) });
      const savedMap = state.matrix.saved.get(env);
      if (savedMap && values) {
        savedMap.clear();
        for (const [path, value] of values) savedMap.set(path, value);
      }
      saved.push(env);
    }
    return saved;
  }

  function payloadForEditor(editor) {
    const values = {};
    const preserveSecrets = [];
    const clearSecrets = [];
    for (const field of editor.schema) {
      if (isSensitive(field)) {
        const path = field.path;
        const base = editor.baselineSecrets.has(path);
        const mode = editor.secretMode.get(path) || (base ? "keep" : "replace");
        if (mode === "clear") {
          if (base) clearSecrets.push(path);
          continue;
        }
        if (mode === "replace") {
          const text = String(editor.secretInput.get(path) || "");
          if (text !== "") setPath(values, path, text);
          else if (base) preserveSecrets.push(path);
          continue;
        }
        if (base) preserveSecrets.push(path);
        continue;
      }
      const raw = editor.values[field.path];
      const text = String(raw ?? "");
      if (field.type === "boolean") {
        setPath(values, field.path, text === "true");
        continue;
      }
      if (field.type === "integer" || field.type === "number") {
        if (text.trim() !== "") setPath(values, field.path, Number(text));
        continue;
      }
      if (field.type === "json") {
        if (text.trim() !== "") setPath(values, field.path, JSON.parse(text));
        continue;
      }
      setPath(values, field.path, text);
    }
    return { schema: editor.schema, values, preserveSecrets, clearSecrets };
  }

  function renderTabState() {
    $$(".tab").forEach((tab) => {
      const active = tab.dataset.tab === state.tab;
      tab.classList.toggle("is-active", active);
      tab.setAttribute("aria-selected", String(active));
    });
    $$(".panel").forEach((panel) => {
      const active = panel.id === "panel-" + state.tab;
      panel.classList.toggle("is-on", active);
      panel.hidden = !active;
    });
  }

  function renderServiceView() {
    if (!state.editor || state.route.mode !== "service") return;
    const entry = currentServiceEntry();
    if (!entry) return;
    $("#svc-crumbs").innerHTML =
      "<span>" + esc(entry.project.name || entry.project.id) + "</span>" +
      '<span class="crumb-sep">/</span><span class="mono">' + esc(entry.environment.name) + "</span>" +
      '<span class="crumb-sep">/</span><span class="mono">' + esc(entry.service.name) + "</span>";
    $("#svc-title").textContent = entry.service.name;
    renderChips();
    renderSaveLine();
    syncFmtButtons();
    renderDoc();
    renderTabState();
    if (state.tab === "matrix") loadMatrix();
    if (state.tab === "history") renderHistory();
    document.title = entry.service.name + " · Keynest";
  }

  function renderHistory() {
    if (!state.editor || state.route.mode !== "service") return;
    const rows = state.history || [];
    $("#history-panel").innerHTML = '<div class="table history-table">' +
      '<div class="table-head"><span>版本</span><span>发布时间</span><span>字段</span><span></span></div>' +
      (rows.length
        ? rows.map((item, index) => '<div class="table-row">' +
            '<span><span class="chip chip-mono">v' + esc(item.version) + "</span>" +
            (index === 0 ? ' <span class="chip chip-success">当前</span>' : "") + "</span>" +
            '<span class="mono">' + esc(formatDate(item.createdAt)) + "</span>" +
            "<span>" + (Array.isArray(item.schema) ? item.schema.length : 0) + " 个</span>" +
            '<span class="cell-actions">' +
              '<button class="btn btn-ghost btn-sm" type="button" data-action="view-version" data-version="' + esc(item.version) + '">查看</button>' +
              '<button class="btn btn-secondary btn-sm" type="button" data-action="restore-version" data-version="' + esc(item.version) + '">恢复为草稿</button>' +
            "</span>" +
          "</div>").join("")
        : '<div class="table-row"><span class="muted">还没有发布记录</span></div>') +
    "</div>";
  }

  function handleHistoryClick(event) {
    const button = event.target.closest("[data-action]");
    if (!button) return;
    const version = Number(button.dataset.version);
    if (button.dataset.action === "view-version") {
      openHistoryPreview(version);
      return;
    }
    if (button.dataset.action === "restore-version") {
      restoreVersion(version);
    }
  }

  async function loadHistory() {
    if (state.route.mode !== "service") return;
    try {
      const payload = await api(draftUrl(state.route, "/history"));
      state.history = Array.isArray(payload) ? payload : [];
    } catch (failure) {
      state.history = [];
      if (failure.status !== 401) toastError(failure);
    }
    renderHistory();
  }

  function setTab(tab) {
    if (tab !== "doc" && tab !== "matrix" && tab !== "history") tab = "doc";
    if (state.tab === tab) return;
    state.tab = tab;
    renderTabState();
    // 矩阵里可以直接改当前环境的字段，切回文档时必须重画，否则会看到旧值。
    if (tab === "doc") renderDoc();
    if (tab === "matrix") loadMatrix();
    if (tab === "history") loadHistory();
  }

  function renderEnvView() {
    const project = findProject(state.route.project);
    const environment = findEnvironment(state.route.project, state.route.environment);
    if (!project || !environment) {
      showEmpty();
      return;
    }
    const services = environment.services || [];
    const withKeys = services.filter((service) => service.keyId).length;
    const missing = services.length - withKeys;
    $("#env-crumbs").innerHTML = "<span>" + esc(project.name || project.id) + "</span>" +
      '<span class="crumb-sep">/</span><span class="mono">' + esc(environment.name) + "</span>";
    $("#env-title").textContent = environment.name;
    $("#env-chips").innerHTML =
      '<span class="chip chip-primary">' + services.length + " 个服务</span>" +
      '<span class="chip">' + withKeys + " 份凭证</span>" +
      (missing ? '<span class="chip chip-warn"><svg class="icon sm"><use href="#i-warn"/></svg>' +
        missing + " 个服务缺少凭证</span>" : "");
    $("#env-services").innerHTML = services.length
      ? '<div class="table env-table">' +
          '<div class="table-head"><span>服务</span><span>版本</span><span>凭证</span><span></span></div>' +
          services.map((service) => {
            const summary = findSummary(project.id, environment.name, service.name);
            return '<div class="table-row" data-service="' + esc(service.name) + '">' +
              '<span class="cell-main"><strong class="mono">' + esc(service.name) + "</strong><small>" +
              esc(project.name || project.id) + " / " + esc(environment.name) + "</small></span>" +
              '<span><span class="chip chip-mono">' + (summary && summary.version ? "v" + summary.version : "未发布") + "</span></span>" +
              '<span><span class="chip ' + (service.keyId ? "chip-success" : "chip-warn") + '">' +
              (service.keyId ? "已就绪" : "缺少凭证") + "</span></span>" +
              '<span class="cell-actions">' +
                '<button class="btn btn-secondary btn-sm" type="button" data-action="open-service" data-service="' + esc(service.name) + '">打开配置</button>' +
                '<button class="icon-btn danger-text" type="button" data-action="delete-service" data-service="' + esc(service.name) + '" aria-label="删除服务 ' + esc(service.name) + '" title="删除服务"><svg class="icon sm"><use href="#i-trash"/></svg></button>' +
              "</span>" +
            "</div>";
          }).join("") +
        "</div>"
      : '<div class="empty-fields"><h3>这个环境还没有服务</h3>' +
        "<p>服务创建后会挂在当前环境之下，并获得独立的访问凭证。配置地址仍然是 项目 / 环境 / 服务。</p>" +
        '<div class="empty-actions"><button class="btn btn-primary btn-sm" type="button" data-action="new-service">新建服务</button></div></div>';
    document.title = environment.name + " · Keynest";
  }

  function keyFor(project, environment, service) {
    return state.keys.find((key) => key.project === project && key.environment === environment && key.service === service) || null;
  }

  function keyRowScope(row) {
    return {
      project: row.project.id,
      environment: row.environment.name,
      service: row.service.name
    };
  }

  function scopeFromNode(node) {
    const target = node && node.closest("[data-project]");
    return target ? rowScope(target) : { project: "", environment: "", service: "", key: "" };
  }

  function visibleKeyRows() {
    const needle = state.keysView.q.trim().toLowerCase();
    return serviceList().filter((row) => {
      const key = keyFor(row.project.id, row.environment.name, row.service.name);
      const statusOk = state.keysView.filter === "all" ||
        (state.keysView.filter === "active" && Boolean(key)) ||
        (state.keysView.filter === "missing" && !key);
      if (!statusOk) return false;
      if (!needle) return true;
      return [row.project.id, row.project.name, row.environment.name, row.service.name, key && key.id]
        .some((value) => String(value || "").toLowerCase().includes(needle));
    });
  }

  function keyGroupLabel(row) {
    return (row.project.name || row.project.id) + " / " + row.environment.name;
  }

  function keyStatusChip(key) {
    return '<span class="chip ' + (key ? "chip-success" : "chip-warn") + '">' +
      (key ? "有效" : "待生成") + "</span>";
  }

  function renderKeys() {
    const all = serviceList();
    const active = all.filter((row) => keyFor(row.project.id, row.environment.name, row.service.name)).length;
    $("#keys-count-all").textContent = String(all.length);
    $("#keys-count-active").textContent = String(active);
    $("#keys-count-missing").textContent = String(all.length - active);

    const rows = visibleKeyRows();
    const list = $("#keys-list");
    const detail = $("#keys-detail");

    if (!all.length) {
      list.innerHTML = '<div class="keys-empty"><h3>还没有服务</h3><div>创建服务后会自动获得独立的访问凭证。</div></div>';
      detail.innerHTML = '<div class="keys-empty"><h3>暂无凭证</h3><div>在左侧创建服务后即可管理凭证。</div></div>';
      return;
    }
    if (!rows.length) {
      list.innerHTML = '<div class="keys-empty"><h3>没有匹配的凭证</h3><div>试试缩短关键词，或切换状态筛选。</div>' +
        '<button class="btn btn-secondary" type="button" data-action="clear-key-filter" style="margin-top:12px">清除筛选</button></div>';
      detail.innerHTML = '<div class="keys-empty"><h3>没有匹配的凭证</h3><div>清除筛选后选择一个服务。</div></div>';
      return;
    }

    const selected = rows.find((row) => addressKey(row.project.id, row.environment.name, row.service.name) === state.keysView.selected) || rows[0];
    state.keysView.selected = addressKey(selected.project.id, selected.environment.name, selected.service.name);

    let html = "";
    let group = "";
    for (const row of rows) {
      const label = keyGroupLabel(row);
      if (label !== group) {
        group = label;
        html += '<div class="keys-group">' + esc(label) + "<span>" +
          rows.filter((item) => keyGroupLabel(item) === label).length + "</span></div>";
      }
      const key = keyFor(row.project.id, row.environment.name, row.service.name);
      const isSelected = addressKey(row.project.id, row.environment.name, row.service.name) === state.keysView.selected;
      html += '<button class="key-card' + (isSelected ? " is-selected" : "") + '" type="button" data-action="select-key"' +
        ' data-project="' + esc(row.project.id) + '" data-environment="' + esc(row.environment.name) +
        '" data-service="' + esc(row.service.name) + '"' + (key ? ' data-key="' + esc(key.id) + '"' : "") + ">" +
        '<span class="top"><span class="name mono">' + esc(row.service.name) + "</span>" + keyStatusChip(key) + "</span>" +
        '<span class="meta"><span class="chip">' + esc(row.project.name || row.project.id) + "</span>" +
        '<span class="chip mono">' + esc(row.environment.name) + "</span></span>" +
        '<span class="foot"><span class="mono">' + (key ? esc(key.id) : "未创建凭证") + "</span>" +
        "<span>" + (key ? esc(formatDate(key.createdAt)) : "—") + "</span></span>" +
        "</button>";
    }
    list.innerHTML = html;
    renderKeyDetail(selected);
  }

  function renderKeyDetail(row) {
    const scope = keyRowScope(row);
    const key = keyFor(scope.project, scope.environment, scope.service);
    const scopeAttrs = ' data-project="' + esc(scope.project) + '" data-environment="' + esc(scope.environment) +
      '" data-service="' + esc(scope.service) + '"' + (key ? ' data-key="' + esc(key.id) + '"' : "");
    let html = '<div' + scopeAttrs + ">" +
      '<div class="keys-detail-head">' +
      '<div class="crumb mono">' + esc(scope.project) + " / " + esc(scope.environment) + " / " + esc(scope.service) + "</div>" +
      '<div class="keys-detail-title"><h2 class="mono">' + esc(scope.service) + "</h2>" + keyStatusChip(key) +
      '<button class="icon-btn keys-detail-close" type="button" data-action="close-key-detail" aria-label="关闭详情">' +
      '<svg class="icon"><use href="#i-close"/></svg></button></div>' +
      '<div class="keys-detail-actions">';

    if (key) {
      html +=
        '<button class="btn btn-secondary" type="button" data-action="key-view"><svg class="icon sm"><use href="#i-eye"/></svg>查看私钥</button>' +
        '<button class="btn btn-secondary" type="button" data-action="key-download"><svg class="icon sm"><use href="#i-download"/></svg>下载私钥</button>' +
        '<button class="btn btn-secondary" type="button" data-action="key-token"><svg class="icon sm"><use href="#i-refresh"/></svg>换令牌</button>' +
        '<button class="btn btn-secondary" type="button" data-action="key-pair"><svg class="icon sm"><use href="#i-refresh"/></svg>换密钥对</button>' +
        '<button class="btn btn-secondary" type="button" data-action="key-regenerate">全部重生成</button>' +
        '<button class="btn btn-danger" type="button" data-action="key-delete">撤销凭证</button>';
    } else {
      html += '<button class="btn btn-primary" type="button" data-action="key-generate"><svg class="icon sm"><use href="#i-plus"/></svg>生成凭证</button>';
    }
    html += "</div></div>" + '<div class="keys-detail-body">';

    if (key) {
      html +=
        '<section class="keys-section"><div class="keys-section-title">凭证概览</div><div class="keys-card">' +
        '<dl class="keys-kv"><dt>密钥 ID</dt><dd class="mono">' + esc(key.id) + "</dd></dl>" +
        '<dl class="keys-kv"><dt>创建时间</dt><dd>' + esc(formatDate(key.createdAt)) + "</dd></dl>" +
        '<dl class="keys-kv"><dt>项目</dt><dd class="mono">' + esc(scope.project) + "</dd></dl>" +
        '<dl class="keys-kv"><dt>环境</dt><dd class="mono">' + esc(scope.environment) + "</dd></dl>" +
        '<dl class="keys-kv"><dt>服务</dt><dd class="mono">' + esc(scope.service) + "</dd></dl>" +
        "</div></section>" +
        '<section class="keys-section"><div class="keys-section-title">密钥保护</div>' +
        '<div class="keys-protect"><svg class="icon" style="width:20px;height:20px;color:var(--primary)"><use href="#i-lock"/></svg>' +
        "<p><strong>明文令牌不会再次显示</strong><span class=\"sub\">需要替换时请重新生成。私钥下载会写入审计日志。</span></p></div></section>" +
        '<section class="keys-section"><div class="keys-section-title">接入信息</div><div class="keys-card">' +
        '<dl class="keys-kv"><dt>项目</dt><dd class="mono">' + esc(scope.project) + "</dd></dl>" +
        '<dl class="keys-kv"><dt>环境</dt><dd class="mono">' + esc(scope.environment) + "</dd></dl>" +
        '<dl class="keys-kv"><dt>服务</dt><dd class="mono">' + esc(scope.service) + "</dd></dl>" +
        "</div></section>";
    } else {
      html += '<div class="keys-empty"><h3>这个服务还没有凭证</h3>' +
        "<div>生成后会同时创建访问令牌与 RSA 密钥。令牌只显示一次。</div></div>";
    }
    html += "</div></div>";
    $("#keys-detail").innerHTML = html;
  }

  function renderTree() {
    const filter = $("#tree-filter").value.trim().toLowerCase();
    const match = (...values) => values.some((value) => String(value || "").toLowerCase().includes(filter));
    const html = state.resources.map((project) => {
      const projectMatches = match(project.name, project.id);
      const environments = project.environments || [];
      const envsHtml = environments.map((environment) => {
        const envMatches = projectMatches || match(environment.name);
        const services = (environment.services || []).filter((service) => {
          if (!filter) return true;
          return envMatches || match(service.name);
        });
        if (filter && !envMatches && services.length === 0) return "";
        const envKey = project.id + "|" + environment.name;
        const collapsed = !filter && state.collapsedEnvs.has(envKey);
        const envSelected = state.route.mode === "env" && state.route.project === project.id &&
          state.route.environment === environment.name;
        const missingKey = (environment.services || []).some((service) => !service.keyId);
        const servicesHtml = services.map((service) => {
          const selected = state.route.mode === "service" && state.route.project === project.id &&
            state.route.environment === environment.name && state.route.service === service.name;
          const summary = findSummary(project.id, environment.name, service.name);
          const dirty = selected && isDirty();
          return '<button class="service-row' + (selected ? " selected" : "") + '" type="button" role="treeitem" aria-selected="' +
            String(selected) + '" data-action="open-service" data-project="' + esc(project.id) + '" data-environment="' +
            esc(environment.name) + '" data-service="' + esc(service.name) + '">' +
            '<span class="dot ' + (dirty ? "warn" : (service.keyId ? "ok" : "warn")) + '"></span>' +
            '<span class="service-name mono">' + esc(service.name) + "</span>" +
            '<span class="ver mono">' + (summary && summary.version ? "v" + summary.version : "未发布") + "</span>" +
          "</button>";
        }).join("");
        return '<div class="tree-env">' +
          '<div class="tree-row env-row">' +
            '<button class="tree-toggle" type="button" data-action="toggle-env" data-env-key="' + esc(envKey) + '" aria-expanded="' + String(!collapsed) + '" aria-label="折叠环境 ' + esc(environment.name) + '"><svg class="icon sm"><use href="#i-chevron"/></svg></button>' +
            '<button class="tree-name env-name' + (envSelected ? " selected" : "") + '" type="button" data-action="open-env" data-project="' + esc(project.id) + '" data-environment="' + esc(environment.name) + '"><span class="mono">' + esc(environment.name) + '</span><span class="count">' + (environment.services || []).length + " 服务</span>" +
            (missingKey ? '<span class="dot warn" title="有服务缺少凭证"></span>' : "") + "</button>" +
            '<span class="tree-actions"><button class="icon-btn" type="button" data-action="new-service" data-project="' + esc(project.id) + '" data-environment="' + esc(environment.name) + '" aria-label="在 ' + esc(environment.name) + ' 中新建服务" title="新建服务"><svg class="icon sm"><use href="#i-plus"/></svg></button></span>' +
          "</div>" +
          '<div class="tree-children"' + (collapsed ? " hidden" : "") + ">" + servicesHtml + "</div>" +
        "</div>";
      }).join("");
      if (filter && !projectMatches && !envsHtml) return "";
      const collapsedProject = !filter && state.collapsedProjects.has(project.id);
      return '<section class="tree-project">' +
        '<div class="tree-row">' +
          '<button class="tree-toggle" type="button" data-action="toggle-project" data-project="' + esc(project.id) + '" aria-expanded="' + String(!collapsedProject) + '" aria-label="折叠项目 ' + esc(project.name) + '"><svg class="icon sm"><use href="#i-chevron"/></svg></button>' +
          '<button class="tree-name project-name" type="button" data-action="toggle-project" data-project="' + esc(project.id) + '">' + esc(project.name || project.id) + "</button>" +
          '<span class="tree-actions">' +
            '<button class="icon-btn" type="button" data-action="new-env" data-project="' + esc(project.id) + '" aria-label="在 ' + esc(project.name) + ' 中新建环境" title="新建环境"><svg class="icon sm"><use href="#i-plus"/></svg></button>' +
            '<button class="icon-btn" type="button" data-action="delete-project" data-project="' + esc(project.id) + '" aria-label="删除项目 ' + esc(project.name) + '" title="删除项目"><svg class="icon sm"><use href="#i-trash"/></svg></button>' +
          "</span>" +
        "</div>" +
        '<div class="tree-children"' + (collapsedProject ? " hidden" : "") + ">" + envsHtml + "</div>" +
      "</section>";
    }).join("");
    $("#tree").innerHTML = html || (filter
      ? '<div class="tree-empty">没有匹配的资源<button class="link" type="button" data-action="clear-filter">清除过滤</button></div>'
      : '<div class="tree-empty">还没有项目<button class="link" type="button" data-action="new-project">新建项目</button></div>');
  }

  function showEmpty() {
    state.route = { mode: "empty", project: "", environment: "", service: "" };
    state.editor = null;
    $("#view-service").hidden = true;
    $("#view-env").hidden = true;
    $("#view-keys").hidden = true;
    $("#view-empty").hidden = false;
    $("#nav-keys").classList.remove("is-active");
    document.title = "枢钥 Keynest";
  }

  function showView(mode) {
    $("#view-empty").hidden = mode !== "empty";
    $("#view-service").hidden = mode !== "service";
    $("#view-env").hidden = mode !== "env";
    $("#view-keys").hidden = mode !== "keys";
    $("#nav-keys").classList.toggle("is-active", mode === "keys");
    if (mode !== "keys") {
      $("#keys-detail").classList.remove("is-open");
      $("#keys-detail-backdrop").hidden = true;
    }
  }

  function expandAncestors(route) {
    if (!route.project) return;
    state.collapsedProjects.delete(route.project);
    if (route.environment) state.collapsedEnvs.delete(route.project + "|" + route.environment);
  }

  async function handleRoute(hash) {
    const target = hash || location.hash || "#/";
    const route = parseHash(target);
    if (route.mode === "service") {
      const entry = { project: findProject(route.project), environment: findEnvironment(route.project, route.environment), service: findService(route.project, route.environment, route.service) };
      if (!entry.project || !entry.environment || !entry.service) {
        state.hash = "#/";
        history.replaceState(null, "", "#/");
        showEmpty();
        renderTree();
        return;
      }
    }
    if (route.mode === "env") {
      if (!findProject(route.project) || !findEnvironment(route.project, route.environment)) {
        state.hash = "#/";
        history.replaceState(null, "", "#/");
        showEmpty();
        renderTree();
        return;
      }
    }
    const previous = state.route;
    state.route = route;
    state.hash = hashFor(route);
    if (route.mode !== "service" ||
      previous.mode !== "service" || previous.project !== route.project ||
      previous.environment !== route.environment || previous.service !== route.service) {
      state.tab = "doc";
      state.cur = null;
      state.folded = new Set();
      state.history = [];
      state.matrix = {
        key: "", data: null, error: "", loading: false,
        vals: new Map(), saved: new Map(),
        q: "", filterDiff: false, filterDrift: false,
        other: null, drift: new Set()
      };
    }
    expandAncestors(route);
    closeSidebar();
    if (route.mode === "empty") {
      showEmpty();
      renderTree();
      return;
    }
    if (route.mode === "keys") {
      showView("keys");
      try {
        await loadKeys();
      } catch (failure) {
        if (failure.status !== 401) toastError(failure);
      }
      renderKeys();
      renderTree();
      document.title = "访问凭证 · Keynest";
      return;
    }
    if (route.mode === "env") {
      showView("env");
      renderEnvView();
      renderTree();
      return;
    }
    showView("service");
    const requestHash = state.hash;
    state.editor = null;
    $("#svc-crumbs").textContent = "";
    $("#svc-title").textContent = route.service;
    $("#svc-chips").innerHTML = '<span class="chip">正在载入</span>';
    $("#save-line").innerHTML = "";
    $("#ed").innerHTML = "";
    $("#issues").innerHTML = "";
    $("#index").innerHTML = "";
    $("#cur").innerHTML = "";
    $("#tab-doc-count").textContent = "0";
    $("#tab-matrix-count").textContent = "";
    try {
      const editor = await loadDraftFor(route);
      if (state.hash !== requestHash) return;
      state.editor = editor;
      renderServiceView();
      renderTree();
    } catch (failure) {
      if (failure.status !== 401) {
        toastError(failure);
        showEmpty();
        renderTree();
      }
    }
  }

  function navigate(hash) {
    if (!state.loggedIn) return;
    if (hash === state.hash && hash === location.hash) return;
    if (isDirty()) {
      state.pendingHash = hash;
      openUnsaved();
      return;
    }
    if (location.hash === hash) {
      handleRoute(hash);
      return;
    }
    location.hash = hash;
  }

  function commitHash(hash) {
    state.bypassHash = true;
    state.pendingHash = null;
    if (location.hash === hash) {
      state.bypassHash = false;
      handleRoute(hash);
      return;
    }
    location.hash = hash;
  }

  function openUnsaved() {
    const entry = currentServiceEntry();
    const target = state.pendingHash ? parseHash(state.pendingHash) : null;
    let text = "当前服务的草稿有未保存的改动。离开后这些改动会丢失。";
    if (entry && target) {
      if (target.mode === "service") text = "当前服务有未保存的草稿改动。继续前往 " + target.service + " 会丢失这些改动。";
      else if (target.mode === "env") text = "当前服务有未保存的草稿改动。继续前往环境 " + target.environment + " 会丢失这些改动。";
      else if (target.mode === "keys") text = "当前服务有未保存的草稿改动。继续前往访问凭证会丢失这些改动。";
    }
    $("#unsaved-text").textContent = text;
    openDialog("dlg-unsaved");
  }

  function closeSidebar() {
    $("#sidebar").classList.remove("open");
    $("#sidebar-backdrop").hidden = true;
    $("#open-sidebar").setAttribute("aria-expanded", "false");
  }

  function openSidebar() {
    $("#sidebar").classList.add("open");
    $("#sidebar-backdrop").hidden = false;
    $("#open-sidebar").setAttribute("aria-expanded", "true");
  }

  function buildPayload() {
    return payloadForEditor(state.editor);
  }

  function setSaving(busy) {
    state.busy = busy;
    for (const id of ["save-draft", "msb-save", "publish", "msb-publish"]) {
      const button = document.getElementById(id);
      if (button) button.disabled = busy;
    }
  }

  function editorSnapshot() {
    if (!state.editor) return "";
    const matrix = [...state.matrix.vals.entries()].map(([env, values]) => [env, [...values.entries()]]);
    return JSON.stringify([
      state.editor.values,
      state.editor.schema,
      [...state.editor.secretMode.entries()],
      [...state.editor.secretInput.entries()],
      matrix
    ]);
  }

  async function reloadEditor(options = {}) {
    const route = { ...state.route };
    const editor = await loadDraftFor(route);
    if (state.route.mode !== "service" || state.route.service !== route.service ||
      state.route.project !== route.project || state.route.environment !== route.environment) {
      return;
    }
    // 保存期间用户可能继续输入；此时不要用服务器快照覆盖尚未保存的改动。
    if (options.keepSnapshot && editorSnapshot() !== options.keepSnapshot) return;
    state.editor = editor;
    state.matrix.key = "";
    state.matrix.data = null;
    renderServiceView();
    renderTree();
  }

  async function refreshSummariesQuietly() {
    try {
      await loadSummaries();
      renderTree();
    } catch (_) {
      // the editor remains usable if the summary refresh fails
    }
  }

  async function saveDraft(options = {}) {
    if (!state.editor || state.busy || state.route.mode !== "service") return false;
    const errors = collectErrors();
    if (errors.length) {
      toast("有 " + errors.length + " 个字段需要修正", "error");
      focusField(errors[0].index);
      return false;
    }
    const payload = buildPayload();
    const snapshot = editorSnapshot();
    setSaving(true);
    try {
      await api(draftUrl(state.route), { method: "PUT", body: payload });
      let extra = 0;
      if (state.matrix.data) {
        const saved = await saveMatrixOthers();
        extra = saved.length;
      }
      await reloadEditor({ keepSnapshot: options.silent ? null : snapshot });
      if (!options.silent) {
        toast(extra ? "草稿已保存，另有 " + extra + " 个环境的改动已提交" : "草稿已保存");
      }
      refreshSummariesQuietly();
      return true;
    } catch (failure) {
      if (failure.status !== 401) toastError(failure);
      return false;
    } finally {
      setSaving(false);
    }
  }

  function openPublishDialog() {
    if (!state.editor) return;
    const entry = currentServiceEntry();
    if (!entry) return;
    const errors = collectErrors();
    if (errors.length) {
      toast("有 " + errors.length + " 个字段需要修正", "error");
      focusField(errors[0].index);
      return;
    }
    if (!state.editor.schema.length) {
      toast("至少添加一个字段后才能发布", "error");
      return;
    }
    const sensitive = state.editor.schema.filter(isSensitive).length;
    const nextVersion = (state.editor.version || 0) + 1;
    $("#publish-body").innerHTML =
      '<p class="dialog-lead">发布后，客户端通过 SDK 读取到的配置会切换到新版本。</p>' +
      '<ul class="summary">' +
        "<li><span>服务</span><strong>" + esc(entry.project.id + " / " + entry.environment.name + " / " + entry.service.name) + "</strong></li>" +
        "<li><span>字段</span><strong>" + state.editor.schema.length + " 个</strong></li>" +
        "<li><span>敏感字段</span><strong>" + sensitive + " 个</strong></li>" +
        "<li><span>新版本</span><strong>v" + nextVersion + "</strong></li>" +
      "</ul>" +
      (state.editor.version ? "" : '<p class="hint publish-first">这是首次发布。发布后该服务即可用访问令牌读取配置。</p>');
    openDialog("dlg-publish");
  }

  async function beginPublish() {
    if (!state.editor || state.busy) return;
    if (!state.editor.schema.length) {
      toast("至少添加一个字段后才能发布", "error");
      return;
    }
    if (isDirty()) {
      const saved = await saveDraft({ silent: true });
      if (!saved) return;
    }
    openPublishDialog();
  }

  async function confirmPublish() {
    if (state.busy) return;
    const button = $("#confirm-publish");
    button.disabled = true;
    setSaving(true);
    try {
      const payload = await api(draftUrl(state.route, "/publish"), { method: "POST" });
      closeDialog(dialogById("dlg-publish"));
      toast("已发布 v" + payload.version);
      loadCDNStatus().catch(() => {});
      await reloadEditor();
      refreshSummariesQuietly();
      if (state.tab === "history") loadHistory();
    } catch (failure) {
      if (failure.status !== 401) toastError(failure);
    } finally {
      button.disabled = false;
      setSaving(false);
    }
  }

  function maskPreview(text, format) {
    if (!state.editor) return text;
    const fields = state.editor.schema.filter(isSensitive);
    if (!fields.length) return text;
    if (format === "env") {
      const envs = new Set(fields.map((field) => field.environment).filter(Boolean));
      return String(text).split("\n").map((line) => {
        const match = line.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
        if (match && envs.has(match[1])) return match[1] + '="••••••"';
        return line;
      }).join("\n");
    }
    const paths = new Set(fields.map((field) => field.yaml || field.path));
    const stack = [];
    return String(text).split("\n").map((line) => {
      const match = line.match(/^(\s*)([A-Za-z0-9_.-]+):(.*)$/);
      if (!match) return line;
      const indent = match[1].length;
      while (stack.length && stack[stack.length - 1].indent >= indent) stack.pop();
      stack.push({ indent, key: match[2] });
      const path = stack.map((item) => item.key).join(".");
      if (paths.has(path)) return match[1] + match[2] + ': "••••••"';
      return line;
    }).join("\n");
  }

  async function openPreview(format) {
    if (!state.editor) return;
    if (isDirty()) {
      const saved = await saveDraft({ silent: true });
      if (!saved) return;
    }
    try {
      const raw = await api(draftUrl(state.route, "/render/" + format), { rawText: true });
      const masked = maskPreview(raw, format);
      const reveal = masked !== raw;
      state.preview = { raw, masked, visible: false, reveal, history: false };
      $("#preview-title").textContent = format === "env" ? "预览 .env" : "预览 YAML";
      $("#preview-content").textContent = masked;
      $("#preview-hint").textContent = reveal ? "密钥值已遮蔽。" : "此预览不包含敏感字段。";
      $("#preview-reveal").hidden = !reveal;
      $("#preview-reveal").textContent = "显示明文";
      openDialog("dlg-preview");
    } catch (failure) {
      if (failure.status === 404) toast("草稿尚未创建，请先添加字段并保存", "error");
      else if (failure.status !== 401) toastError(failure);
    }
  }

  function openHistoryPreview(version) {
    const item = state.history.find((entry) => Number(entry.version) === Number(version));
    if (!item) return;
    const values = {};
    for (const [key, value] of Object.entries(item.values || {})) values[key] = value;
    const redact = (schema, source) => {
      const clone = JSON.parse(JSON.stringify(source || {}));
      for (const field of schema || []) {
        if (!isSensitive(field)) continue;
        const current = getPath(clone, field.path);
        if (current !== undefined && current !== null && current !== "") setPath(clone, field.path, "••••••");
      }
      return clone;
    };
    const content = JSON.stringify({ schema: item.schema || [], values: redact(item.schema, values) }, null, 2);
    state.preview = { raw: content, masked: content, visible: true, reveal: false, history: true };
    $("#preview-title").textContent = "历史版本 v" + item.version;
    $("#preview-content").textContent = content;
    $("#preview-hint").textContent = "该版本中的敏感值已遮蔽。";
    $("#preview-reveal").hidden = true;
    openDialog("dlg-preview");
  }

  function togglePreviewReveal() {
    if (!state.preview.reveal) return;
    state.preview.visible = !state.preview.visible;
    $("#preview-content").textContent = state.preview.visible ? state.preview.raw : state.preview.masked;
    $("#preview-hint").textContent = state.preview.visible ? "明文仅显示在当前浏览器中，关闭后不再保留。" : "密钥值已遮蔽。";
    $("#preview-reveal").textContent = state.preview.visible ? "隐藏明文" : "显示明文";
  }

  function openProjectDialog() {
    const form = $("#form-project");
    form.reset();
    openDialog("dlg-project");
    form.elements.id.focus();
  }

  function openEnvDialog(project) {
    const form = $("#form-env");
    form.reset();
    form.elements.project.value = project.id;
    openDialog("dlg-env");
    form.elements.name.focus();
  }

  function openServiceDialog(project, environment) {
    const form = $("#form-service");
    form.reset();
    form.elements.scope.value = project.id + " / " + environment.name;
    state.dialogScope = { project, environment };
    openDialog("dlg-service");
    form.elements.name.focus();
  }

  function showToken(token) {
    $("#token-value").textContent = token;
    openDialog("dlg-token");
  }

  async function submitProject(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const id = form.elements.id.value.trim();
    const name = form.elements.name.value.trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(id)) {
      toast("项目标识格式不正确", "error");
      form.elements.id.focus();
      return;
    }
    if (!name) {
      toast("请填写项目名称", "error");
      form.elements.name.focus();
      return;
    }
    const button = form.querySelector('button[type="submit"]');
    button.disabled = true;
    try {
      await api("/api/v1/admin/projects", { method: "POST", body: { id, name } });
      closeDialog(dialogById("dlg-project"));
      await loadResources();
      await loadSummaries();
      renderTree();
      toast("项目已创建");
    } catch (failure) {
      if (failure.status !== 401) toastError(failure);
    } finally {
      button.disabled = false;
    }
  }

  async function submitEnvironment(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const project = form.elements.project.value.trim();
    const name = form.elements.name.value.trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(name)) {
      toast("环境标识格式不正确", "error");
      form.elements.name.focus();
      return;
    }
    const button = form.querySelector('button[type="submit"]');
    button.disabled = true;
    try {
      await api("/api/v1/admin/projects/" + enc(project) + "/environments", {
        method: "POST", body: { name }
      });
      closeDialog(dialogById("dlg-env"));
      await loadResources();
      await loadSummaries();
      renderTree();
      toast("环境已创建");
      navigate(hashFor({ mode: "env", project, environment: name }));
    } catch (failure) {
      if (failure.status !== 401) toastError(failure);
    } finally {
      button.disabled = false;
    }
  }

  async function submitService(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const scope = state.dialogScope;
    const name = form.elements.name.value.trim();
    if (!scope) return;
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(name)) {
      toast("服务标识格式不正确", "error");
      form.elements.name.focus();
      return;
    }
    const button = form.querySelector('button[type="submit"]');
    button.disabled = true;
    try {
      const payload = await api("/api/v1/admin/projects/" + enc(scope.project.id) + "/environments/" +
        enc(scope.environment.name) + "/services", { method: "POST", body: { name } });
      closeDialog(dialogById("dlg-service"));
      await loadResources();
      await loadSummaries();
      renderTree();
      navigate(hashFor({ mode: "service", project: scope.project.id, environment: scope.environment.name, service: name }));
      showToken(payload.token);
      toast("服务已创建，访问令牌只显示一次");
    } catch (failure) {
      if (failure.status !== 401) toastError(failure);
    } finally {
      button.disabled = false;
    }
  }

  // 父节点候选：顶层 + 配置树里的每个节点。叶子字段也可作父（会先提升为分组）。
  function fieldParentOptions() {
    const options = [{ yaml: "", label: "（顶层）" }];
    if (state.editor) {
      for (const row of buildDocRows()) options.push({ yaml: row.yamlPath, label: row.yamlPath });
    }
    return options;
  }

  // 新增字段时，按当前选中的父节点刷新前缀提示与「叶子提升」说明。
  function syncFieldParent() {
    if (!state.fieldEdit || state.fieldEdit.mode !== "add") return;
    const parent = $("#field-parent").value;
    const leafField = state.editor.schema.find((f) => yamlPathOf(f) === parent);
    const prefix = parent ? parent + "." : "";
    const composed = $("#field-path-composed");
    composed.hidden = false;
    composed.textContent = "将创建为：" + prefix + "＜末段＞";
    const notice = $("#field-leaf-notice");
    const hint = $("#field-parent-hint");
    if (leafField) {
      notice.hidden = false;
      notice.textContent = "“" + parent + "”目前是一个字段。在它下面新增后，原值会移到 " +
        parent + ".value，该节点将变成分组。";
      hint.textContent = "在字段下新增";
    } else {
      notice.hidden = true;
      hint.textContent = parent ? "在分组下新增" : "在顶层新增";
    }
  }

  // 把叶子字段提升为分组：原字段改挂到 .value，并迁移值/密钥状态。
  function upgradeLeafToGroup(field) {
    const idx = state.editor.schema.indexOf(field);
    if (idx < 0) return;
    const oldPath = field.path;
    const newPath = oldPath + ".value";
    const upgraded = Object.assign({}, field, {
      path: newPath,
      label: (field.label || oldPath) + "（原值）",
      yaml: yamlPathOf(field) + ".value"
    });
    state.editor.schema[idx] = upgraded;
    const ed = state.editor;
    if (Object.prototype.hasOwnProperty.call(ed.values, oldPath)) {
      ed.values[newPath] = ed.values[oldPath];
      delete ed.values[oldPath];
    }
    if (Object.prototype.hasOwnProperty.call(ed.savedValues, oldPath)) {
      ed.savedValues[newPath] = ed.savedValues[oldPath];
      delete ed.savedValues[oldPath];
    }
    if (ed.baselineSecrets.has(oldPath)) {
      ed.baselineSecrets.delete(oldPath);
      ed.baselineSecrets.add(newPath);
    }
    if (ed.secretMode.has(oldPath)) {
      ed.secretMode.set(newPath, ed.secretMode.get(oldPath));
      ed.secretMode.delete(oldPath);
    }
    if (ed.secretInput.has(oldPath)) {
      ed.secretInput.set(newPath, ed.secretInput.get(oldPath));
      ed.secretInput.delete(oldPath);
    }
  }

  function openFieldDialog(mode, index, parentYaml) {
    const form = $("#form-field");
    form.reset();
    $("#field-form-error").textContent = "";
    const isAdd = mode === "add";
    state.fieldEdit = { mode, index: index === undefined ? -1 : index };
    const field = !isAdd && state.editor ? state.editor.schema[index] : null;
    $("#field-dialog-title").textContent = isAdd ? "添加字段" : "编辑字段";
    $("#field-submit").textContent = isAdd ? "添加字段" : "保存字段";

    const picker = $("#field-parent-picker");
    picker.hidden = !isAdd;
    $("#field-leaf-notice").hidden = true;
    $("#field-path-composed").hidden = isAdd ? false : true;
    $("#field-path-label").firstChild.textContent = isAdd ? "字段路径（末段）" : "字段路径";
    $("#field-path-hint").textContent = isAdd
      ? "只填末段，例如 timeout；父路径由上面的「添加到」决定。"
      : "用点分层，例如 database.timeout。路径在服务内唯一。";

    if (isAdd) {
      const parentSel = $("#field-parent");
      parentSel.innerHTML = fieldParentOptions().map((option) =>
        '<option value="' + esc(option.yaml) + '">' + esc(option.label) + "</option>").join("");
      const wanted = typeof parentYaml === "string" ? parentYaml : "";
      const exists = fieldParentOptions().some((option) => option.yaml === wanted);
      parentSel.value = exists ? wanted : "";
      syncFieldParent();
    } else if (field) {
      form.elements.path.value = field.path || "";
      form.elements.label.value = field.label || "";
      form.elements.type.value = field.type || "string";
      form.elements.env.value = field.environment || "";
      form.elements.yaml.value = field.yaml || "";
      form.elements.desc.value = field.description || "";
      form.elements.options.value = (field.options || []).join(", ");
      form.elements.default.value = field.default === undefined || field.default === null
        ? "" : (typeof field.default === "object" ? JSON.stringify(field.default) : String(field.default));
      form.elements.required.checked = Boolean(field.required);
      form.elements.sensitive.checked = Boolean(field.sensitive || field.type === "secret");
    }
    syncFieldTypeUI();
    openDialog("dlg-field");
    form.elements.path.focus();
  }

  function syncFieldTypeUI() {
    const form = $("#form-field");
    const type = form.elements.type.value;
    const sensitive = type === "secret";
    $$(".enum-only", form).forEach((node) => { node.hidden = type !== "enum"; });
    $$(".default-only", form).forEach((node) => { node.hidden = sensitive; });
    if (sensitive) form.elements.sensitive.checked = true;
    form.elements.default.disabled = sensitive;
  }

  function parseDefaultValue(form, type) {
    const text = form.elements.default.value.trim();
    if (text === "" || type === "secret") return null;
    if (type === "integer") {
      if (!/^[+-]?\d+$/.test(text)) throw new Error("默认值必须是整数。");
      return Number(text);
    }
    if (type === "number") {
      if (!Number.isFinite(Number(text))) throw new Error("默认值必须是数字。");
      return Number(text);
    }
    if (type === "boolean") {
      if (text !== "true" && text !== "false") throw new Error("布尔默认值只能是 true 或 false。");
      return text === "true";
    }
    if (type === "json") {
      try {
        return JSON.parse(text);
      } catch (_) {
        throw new Error("默认值不是有效的 JSON。");
      }
    }
    return text;
  }

  function submitField(event) {
    event.preventDefault();
    if (!state.editor || !state.fieldEdit) return;
    const form = event.currentTarget;
    const type = form.elements.type.value;
    const isAdd = state.fieldEdit.mode === "add";
    let path = form.elements.path.value.trim();
    const label = form.elements.label.value.trim();
    const environment = form.elements.env.value.trim();
    let yaml = form.elements.yaml.value.trim();
    const description = form.elements.desc.value.trim();
    const options = form.elements.options.value.split(",").map((item) => item.trim()).filter(Boolean);
    const required = form.elements.required.checked;
    const sensitive = form.elements.sensitive.checked || type === "secret";

    // 新增：把末段路径拼到所选父节点下；若父节点原来是一个字段，记下待提升操作。
    let pendingUpgrade = null;
    if (isAdd) {
      const parent = $("#field-parent").value;
      const leaf = path;
      pendingUpgrade = state.editor.schema.find((f) => yamlPathOf(f) === parent) || null;
      path = parent ? parent + "." + leaf : leaf;
      if (yaml) yaml = parent ? parent + "." + yaml : yaml;
    }
    const segments = path.split(".");
    const error = $("#field-form-error");
    error.textContent = "";
    if (!path || segments.some((segment) => !/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(segment))) {
      error.textContent = "字段路径格式不正确。";
      form.elements.path.focus();
      return;
    }
    if (!label) {
      error.textContent = "请填写显示名称。";
      form.elements.label.focus();
      return;
    }
    if (environment && !/^[A-Za-z_][A-Za-z0-9_]*$/.test(environment)) {
      error.textContent = "环境变量名格式不正确。";
      form.elements.env.focus();
      return;
    }
    if (type === "enum" && options.length === 0) {
      error.textContent = "enum 字段至少需要一个可选值。";
      form.elements.options.focus();
      return;
    }
    if (yaml && yaml.split(".").some((segment) => !/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(segment))) {
      error.textContent = "YAML 路径格式不正确。";
      form.elements.yaml.focus();
      return;
    }
    let defaultValue;
    try {
      defaultValue = parseDefaultValue(form, type);
    } catch (failure) {
      error.textContent = failure.message;
      form.elements.default.focus();
      return;
    }
    if (sensitive && defaultValue !== null) {
      error.textContent = "敏感字段不能设置默认值。";
      form.elements.default.focus();
      return;
    }
    const duplicate = state.editor.schema.some((field, index) =>
      index !== state.fieldEdit.index && field.path === path);
    if (duplicate) {
      error.textContent = "字段路径与其他字段重复。";
      form.elements.path.focus();
      return;
    }
    const duplicateEnv = environment && state.editor.schema.some((field, index) =>
      index !== state.fieldEdit.index && field.environment === environment);
    if (duplicateEnv) {
      error.textContent = "环境变量名与其他字段重复。";
      form.elements.env.focus();
      return;
    }
    const finalYaml = yaml || path;
    const duplicateYaml = state.editor.schema.some((field, index) =>
      index !== state.fieldEdit.index && (field.yaml || field.path) === finalYaml);
    if (duplicateYaml) {
      error.textContent = "YAML 路径与其他字段重复。";
      form.elements.yaml.focus();
      return;
    }
    // 用「提交后」的 schema 结构预检父子路径冲突，避免保存时才被后端拦下。
    const projected = state.editor.schema.map((field) => {
      if (isAdd && pendingUpgrade && field === pendingUpgrade) {
        return Object.assign({}, field, {
          path: field.path + ".value", yaml: yamlPathOf(field) + ".value"
        });
      }
      return field;
    });
    if (isAdd) projected.push({ path, yaml });
    else if (state.fieldEdit.index >= 0) projected[state.fieldEdit.index] = { path, yaml };
    if (yamlCollisionPaths(projected).size > 0) {
      error.textContent = "路径层级冲突：有字段的 YAML 路径同时是另一个字段的父节点。";
      form.elements.path.focus();
      return;
    }
    const next = {
      path,
      label,
      type,
      description,
      required,
      sensitive,
      environment,
      yaml,
      options: type === "enum" ? options : undefined,
      default: defaultValue === null ? undefined : defaultValue
    };
    const previous = state.fieldEdit.mode === "edit" ? state.editor.schema[state.fieldEdit.index] : null;
    if (previous && isSensitive(previous) && isSensitive(next) &&
      state.editor.baselineSecrets.has(previous.path) && previous.path !== path) {
      error.textContent = "已设置的敏感字段不能修改路径，请先清除密钥或转换为普通字段。";
      form.elements.path.focus();
      return;
    }
    const commit = () => {
      if (!previous) {
        if (pendingUpgrade) upgradeLeafToGroup(pendingUpgrade);
        state.editor.schema.push(next);
        if (defaultValue !== null) {
          state.editor.values[path] = displayValue(next, defaultValue);
        } else {
          state.editor.values[path] = "";
        }
        state.editor.savedValues[path] = state.editor.savedValues[path] ?? "";
        if (isSensitive(next)) {
          state.editor.secretMode.set(path, "replace");
          state.editor.secretInput.set(path, "");
        }
      } else {
        const oldPath = previous.path;
        if (oldPath !== path) {
          state.editor.values[path] = state.editor.values[oldPath];
          state.editor.savedValues[path] = state.editor.savedValues[oldPath];
          delete state.editor.values[oldPath];
          delete state.editor.savedValues[oldPath];
        }
        if (isSensitive(previous) && isSensitive(next)) {
          state.editor.secretMode.set(path, state.editor.secretMode.get(oldPath) || "keep");
          state.editor.secretInput.set(path, state.editor.secretInput.get(oldPath) || "");
          if (oldPath !== path) {
            state.editor.secretMode.delete(oldPath);
            state.editor.secretInput.delete(oldPath);
          }
        } else if (!isSensitive(previous) && isSensitive(next)) {
          const current = state.editor.values[path] ?? "";
          state.editor.secretMode.set(path, "replace");
          state.editor.secretInput.set(path, current);
          state.editor.values[path] = "";
        } else if (isSensitive(previous) && !isSensitive(next)) {
          state.editor.secretMode.delete(path);
          state.editor.secretInput.delete(path);
          state.editor.baselineSecrets.delete(path);
          state.editor.values[path] = "";
          state.editor.savedValues[path] = "";
        }
        state.editor.schema[state.fieldEdit.index] = next;
      }
      closeDialog(dialogById("dlg-field"));
      renderServiceView();
      renderTree();
      toast(state.fieldEdit.mode === "edit" ? "字段已更新" : "字段已添加");
      jumpToField(path);
    };
    if (pendingUpgrade) {
      const oldPath = pendingUpgrade.path;
      closeDialog(dialogById("dlg-field"));
      askConfirm({
        title: "把字段变为分组",
        text: "在 “" + yamlPathOf(pendingUpgrade) + "” 下新增字段后，它会变成分组节点。",
        extra: '<ul class="summary">' +
          '<li><span>原字段</span><strong>' + esc(oldPath) + "</strong></li>" +
          '<li><span>原值移到</span><strong>' + esc(oldPath) + ".value</strong></li>" +
          '<li><span>新增字段</span><strong>' + esc(path) + "</strong></li></ul>",
        confirmLabel: "转换并新增",
        onConfirm: commit
      });
      return;
    }
    commit();
  }

  function deleteField(index) {
    if (!state.editor) return;
    const field = state.editor.schema[index];
    if (!field) return;
    const secretSet = isSensitive(field) && state.editor.baselineSecrets.has(field.path);
    askConfirm({
      title: "删除字段",
      text: "将从草稿中移除字段 " + field.path + "。保存草稿后生效，发布版本不受影响。",
      extra: secretSet ? '<p class="hint">该字段已设置密钥，删除并保存后草稿中的密钥也会移除。</p>' : "",
      confirmLabel: "删除字段",
      danger: true,
      onConfirm: async () => {
        state.editor.schema.splice(index, 1);
        delete state.editor.values[field.path];
        delete state.editor.savedValues[field.path];
        state.editor.secretMode.delete(field.path);
        state.editor.secretInput.delete(field.path);
        renderServiceView();
        renderTree();
        toast("字段已从草稿移除，保存草稿后生效");
      }
    });
  }

  function askConfirm(options) {
    $("#confirm-title").textContent = options.title || "请确认操作";
    $("#confirm-text").textContent = options.text || "";
    $("#confirm-extra").innerHTML = options.extra || "";
    const button = $("#confirm-ok");
    button.textContent = options.confirmLabel || "确认";
    button.className = "btn " + (options.danger ? "btn-danger-solid" : "btn-primary");
    state.confirmHandler = options.onConfirm || null;
    openDialog("dlg-confirm");
  }

  async function runConfirm() {
    const handler = state.confirmHandler;
    state.confirmHandler = null;
    if (!handler) {
      closeDialog(dialogById("dlg-confirm"));
      return;
    }
    const button = $("#confirm-ok");
    button.disabled = true;
    try {
      closeDialog(dialogById("dlg-confirm"));
      await handler();
    } catch (failure) {
      if (failure.status !== 401) toastError(failure);
    } finally {
      button.disabled = false;
    }
  }

  async function deleteProject(project) {
    const environments = project.environments || [];
    const services = environments.reduce((sum, env) => sum + (env.services || []).length, 0);
    askConfirm({
      title: "删除项目",
      text: "删除项目 " + (project.name || project.id) + " 及其全部环境、服务、配置和访问凭证。此操作不可撤销。",
      extra: '<ul class="summary"><li><span>环境</span><strong>' + environments.length +
        " 个</strong></li><li><span>服务</span><strong>" + services + " 个</strong></li></ul>",
      confirmLabel: "删除项目",
      danger: true,
      onConfirm: async () => {
        await api("/api/v1/admin/projects/" + enc(project.id), { method: "DELETE" });
        if (state.route.project === project.id) {
          commitHash("#/");
        }
        await loadResources();
        await loadSummaries();
        await loadKeys();
        renderTree();
        toast("项目已删除");
      }
    });
  }

  async function deleteEnvironment() {
    const project = findProject(state.route.project);
    const environment = findEnvironment(state.route.project, state.route.environment);
    if (!project || !environment) return;
    const services = environment.services || [];
    askConfirm({
      title: "删除环境",
      text: "删除环境 " + project.id + " / " + environment.name +
        " 及其全部服务、配置和访问凭证。此操作不可撤销。",
      extra: '<ul class="summary"><li><span>服务</span><strong>' + services.length + " 个</strong></li></ul>",
      confirmLabel: "删除环境",
      danger: true,
      onConfirm: async () => {
        await api("/api/v1/admin/projects/" + enc(project.id) + "/environments/" + enc(environment.name),
          { method: "DELETE" });
        commitHash("#/");
        await loadResources();
        await loadSummaries();
        await loadKeys();
        renderTree();
        toast("环境已删除");
      }
    });
  }

  async function deleteService(serviceName) {
    const project = findProject(state.route.project);
    const environment = findEnvironment(state.route.project, state.route.environment);
    if (!project || !environment) return;
    askConfirm({
      title: "删除服务",
      text: "删除服务 " + environment.name + " / " + serviceName + " 及其草稿、发布历史和访问凭证。此操作不可撤销。",
      confirmLabel: "删除服务",
      danger: true,
      onConfirm: async () => {
        await api("/api/v1/admin/projects/" + enc(project.id) + "/environments/" + enc(environment.name) +
          "/services/" + enc(serviceName), { method: "DELETE" });
        if (state.route.mode === "service" && state.route.service === serviceName) {
          commitHash(hashFor({ mode: "env", project: project.id, environment: environment.name }));
        }
        await loadResources();
        await loadSummaries();
        await loadKeys();
        renderTree();
        toast("服务已删除");
      }
    });
  }

  function clearConfig() {
    if (!state.editor || state.route.mode !== "service") return;
    const entry = currentServiceEntry();
    if (!entry) return;
    askConfirm({
      title: "清除配置",
      text: "删除服务 " + entry.service.name + " 的草稿与发布历史。访问凭证和服务本身不受影响。此操作不可撤销。",
      confirmLabel: "清除配置",
      danger: true,
      onConfirm: async () => {
        await api(draftUrl(state.route), { method: "DELETE" });
        await reloadEditor();
        await refreshSummariesQuietly();
        toast("配置已清除");
      }
    });
  }

  function diffText(value) {
    const text = value === undefined || value === null ? "" : String(value);
    return text.length > 120 ? text.slice(0, 120) + "…" : text;
  }

  function buildVersionDiff(item, editor) {
    const historySchema = Array.isArray(item.schema) ? item.schema : [];
    const currentSchema = Array.isArray(editor.schema) ? editor.schema : [];
    const historyValues = item.values || {};
    const historyByPath = new Map(historySchema.map((field) => [field.path, field]));
    const currentByPath = new Map(currentSchema.map((field) => [field.path, field]));
    const result = { added: [], removed: [], changed: [] };

    for (const field of historySchema) {
      if (!currentByPath.has(field.path)) {
        result.added.push({ path: field.path, label: field.label, type: field.type });
      }
    }
    for (const field of currentSchema) {
      if (!historyByPath.has(field.path)) {
        result.removed.push({ path: field.path, label: field.label, type: field.type });
      }
    }
    for (const field of historySchema) {
      const current = historyByPath.has(field.path) ? currentByPath.get(field.path) : null;
      if (!current) continue;
      const changes = [];
      const attributes = [
        ["label", "显示名称"], ["type", "类型"], ["description", "说明"],
        ["required", "必填"], ["environment", "环境变量"], ["yaml", "YAML 路径"]
      ];
      for (const [key, label] of attributes) {
        const before = current[key];
        const after = field[key];
        if (String(before ?? "") !== String(after ?? "")) {
          changes.push({ label, before: diffText(before), after: diffText(after) });
        }
      }
      const currentOptions = (current.options || []).join(", ");
      const historyOptions = (field.options || []).join(", ");
      if (currentOptions !== historyOptions) {
        changes.push({ label: "可选项", before: diffText(currentOptions), after: diffText(historyOptions) });
      }
      if (isSensitive(field) || isSensitive(current)) {
        const beforeSet = effectiveSecretSet(field.path);
        const afterSet = getPath(historyValues, field.path) === KEEP_SECRET;
        if (beforeSet !== afterSet) {
          changes.push({
            label: "敏感值",
            before: beforeSet ? "已设置" : "未设置",
            after: afterSet ? "已设置" : "未设置"
          });
        }
      } else {
        const before = String(editor.values[field.path] ?? "");
        const after = displayValue(field, getPath(historyValues, field.path));
        if (before !== after) {
          changes.push({ label: "值", before: diffText(before), after: diffText(after) });
        }
      }
      if (changes.length) {
        result.changed.push({ path: field.path, label: field.label || field.path, changes });
      }
    }
    return result;
  }

  function renderVersionDiff(diff, version) {
    const total = diff.added.length + diff.removed.length + diff.changed.length;
    if (!total) {
      return '<p class="muted">历史版本 v' + esc(version) + " 与当前草稿一致，无差异。</p>";
    }
    const rows = [];
    if (diff.added.length) {
      rows.push('<h3>恢复后新增的字段</h3><ul class="diff-list">' +
        diff.added.map((field) => '<li class="diff-item diff-add"><span class="chip chip-success">新增</span>' +
          '<code class="mono">' + esc(field.path) + "</code>" +
          (field.label && field.label !== field.path ? " " + esc(field.label) : "") +
          ' <span class="muted">· ' + esc(field.type) + "</span></li>").join("") + "</ul>");
    }
    if (diff.removed.length) {
      rows.push('<h3>恢复后移除的字段</h3><ul class="diff-list">' +
        diff.removed.map((field) => '<li class="diff-item diff-remove"><span class="chip chip-warn">移除</span>' +
          '<code class="mono">' + esc(field.path) + "</code>" +
          (field.label && field.label !== field.path ? " " + esc(field.label) : "") +
          ' <span class="muted">· ' + esc(field.type) + "</span></li>").join("") + "</ul>");
    }
    if (diff.changed.length) {
      rows.push('<h3>字段变更（当前草稿 → 历史 v' + esc(version) + "）</h3>" +
        diff.changed.map((field) => '<div class="diff-field"><code class="mono">' + esc(field.path) + "</code>" +
          '<ul class="diff-list">' + field.changes.map((change) =>
            '<li class="diff-item"><span class="diff-label">' + esc(change.label) + "</span>" +
            '<span class="diff-before">' + esc(change.before || "（空）") + "</span>" +
            '<span class="diff-arrow">→</span>' +
            '<span class="diff-after">' + esc(change.after || "（空）") + "</span></li>").join("") +
          "</ul></div>").join(""));
    }
    return rows.join("");
  }

  function restoreVersion(version) {
    if (!state.editor) return;
    const item = state.history.find((entry) => Number(entry.version) === Number(version));
    if (!item) return;
    const diff = buildVersionDiff(item, state.editor);
    $("#version-diff-title").textContent = "恢复 v" + version + " 为草稿";
    $("#version-diff-body").innerHTML =
      '<div class="notice notice-warn"><svg class="icon"><use href="#i-warn" /></svg>' +
      "<div>恢复只替换草稿，发布的 v" + esc(version) +
      " 不会改变，仍需发布才会生效。当前未保存的修改会被覆盖。</div></div>" +
      renderVersionDiff(diff, version);
    state.diffVersion = Number(version);
    openDialog("dlg-version-diff");
  }

  async function confirmVersionRestore() {
    const version = state.diffVersion;
    if (!version || !state.editor) return;
    const button = $("#confirm-version-restore");
    button.disabled = true;
    closeDialog(dialogById("dlg-version-diff"));
    try {
      await api(draftUrl(state.route, "/history/" + enc(version) + "/restore"), { method: "POST" });
      await reloadEditor();
      await loadHistory();
      toast("已恢复为草稿 v" + version);
    } catch (failure) {
      if (failure.status !== 401) toastError(failure);
    } finally {
      button.disabled = false;
      state.diffVersion = null;
    }
  }

  function openImportDialog() {
    const form = $("#form-import");
    form.reset();
    $("#import-form-error").textContent = "";
    openDialog("dlg-import");
    form.elements.content.focus();
  }

  async function submitImport(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const format = form.elements.format.value;
    const content = form.elements.content.value;
    const error = $("#import-form-error");
    error.textContent = "";
    if (!content.trim()) {
      error.textContent = "请粘贴内容或选择文件。";
      form.elements.content.focus();
      return;
    }
    const button = form.querySelector('button[type="submit"]');
    button.disabled = true;
    try {
      const payload = await api(draftUrl(state.route, "/import"), {
        method: "POST", body: { format, content }
      });
      closeDialog(dialogById("dlg-import"));
      state.tab = "doc";
      state.cur = null;
      state.folded = new Set();
      await reloadEditor();
      await refreshSummariesQuietly();
      renderTabState();
      toast("已导入 " + payload.fields + " 个字段到草稿");
    } catch (failure) {
      if (failure.status !== 401) error.textContent = failure.message || "导入失败。";
    } finally {
      button.disabled = false;
    }
  }

  async function readImportFile(file) {
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      toast("导入文件不能超过 2 MiB", "error");
      return;
    }
    try {
      const text = await file.text();
      const form = $("#form-import");
      form.elements.content.value = text;
      if (/\.ya?ml$/i.test(file.name)) form.elements.format.value = "yaml";
      else if (/\.json$/i.test(file.name)) form.elements.format.value = "json";
      else form.elements.format.value = "env";
    } catch (_) {
      toast("无法读取该文件", "error");
    }
  }

  async function downloadKey(id, serviceName) {
    try {
      const response = await fetch("/api/v1/admin/keys/" + enc(id) + "/private-key", {
        credentials: "same-origin",
        cache: "no-store"
      });
      if (response.status === 401) {
        handleUnauthorized();
        return;
      }
      if (!response.ok) {
        const text = await response.text();
        let message = text;
        try {
          message = JSON.parse(text).error || text;
        } catch (_) {
          // keep text
        }
        throw new ApiError(message || "下载私钥失败。", response.status);
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "keynest-" + id + "-private.pem";
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 4000);
      markActivity();
      toast("私钥已开始下载" + (serviceName ? "：" + serviceName : ""));
    } catch (failure) {
      if (failure.status !== 401) toastError(failure);
    }
  }

  function rowScope(row) {
    return {
      project: row.dataset.project || "",
      environment: row.dataset.environment || "",
      service: row.dataset.service || "",
      key: row.dataset.key || ""
    };
  }

  async function regenerateKeyToken(scope) {
    askConfirm({
      title: "重新生成访问令牌",
      text: "只重新生成访问令牌，RSA 密钥对保持不变。旧令牌会立即失效，新令牌只显示一次。",
      confirmLabel: "换令牌",
      danger: true,
      onConfirm: async () => {
        const payload = await api("/api/v1/admin/projects/" + enc(scope.project) + "/environments/" +
          enc(scope.environment) + "/services/" + enc(scope.service) + "/key/token/regenerate", { method: "POST" });
        await loadKeys();
        renderKeys();
        showToken(payload.token);
        toast("访问令牌已重新生成");
      }
    });
  }

  async function regenerateKeyPair(scope) {
    askConfirm({
      title: "重新生成 RSA 密钥对",
      text: "只重新生成 RSA 密钥对，访问令牌保持不变。已签发的信封将无法用旧私钥解开，请同步更新客户端私钥。",
      confirmLabel: "换密钥对",
      danger: true,
      onConfirm: async () => {
        await api("/api/v1/admin/projects/" + enc(scope.project) + "/environments/" +
          enc(scope.environment) + "/services/" + enc(scope.service) + "/key/pair/regenerate", { method: "POST" });
        await loadKeys();
        renderKeys();
        toast("RSA 密钥对已重新生成");
      }
    });
  }

  async function viewKey(id, serviceName) {
    try {
      const payload = await api("/api/v1/admin/keys/" + enc(id) + "/private-key/view", { cache: "no-store" });
      $("#private-key-content").textContent = payload.privateKey || "";
      $("#private-key-title").textContent = "查看私钥" + (serviceName ? " · " + serviceName : "");
      openDialog("dlg-private-key");
    } catch (failure) {
      if (failure.status !== 401) toastError(failure);
    }
  }

  async function regenerateKey(scope) {
    askConfirm({
      title: "重新生成访问凭证",
      text: "现有访问令牌会立即失效，使用旧令牌的服务将无法读取配置。新令牌只显示一次。",
      confirmLabel: "重新生成",
      danger: true,
      onConfirm: async () => {
        const payload = await api("/api/v1/admin/projects/" + enc(scope.project) + "/environments/" +
          enc(scope.environment) + "/services/" + enc(scope.service) + "/key/regenerate", { method: "POST" });
        await loadResources();
        await loadKeys();
        await loadSummaries();
        renderKeys();
        renderTree();
        if (state.route.mode === "service") {
          await reloadEditor();
        }
        showToken(payload.token);
        toast("访问凭证已重新生成");
      }
    });
  }

  async function createMissingKey(scope) {
    askConfirm({
      title: "生成访问凭证",
      text: "为服务 " + scope.service + " 生成访问令牌与 RSA 密钥。令牌只显示一次。",
      confirmLabel: "生成凭证",
      danger: false,
      onConfirm: async () => {
        const payload = await api("/api/v1/admin/keys", {
          method: "POST",
          body: {
            name: scope.service + "/" + scope.environment,
            project: scope.project,
            environment: scope.environment,
            service: scope.service
          }
        });
        await loadResources();
        await loadKeys();
        renderKeys();
        renderTree();
        showToken(payload.token);
        toast("访问凭证已生成");
      }
    });
  }

  function deleteKey(scope) {
    askConfirm({
      title: "删除访问凭证",
      text: "删除服务 " + scope.service + " 的访问凭证后，使用该令牌的服务将立即无法读取配置。此操作不可撤销。",
      confirmLabel: "删除凭证",
      danger: true,
      onConfirm: async () => {
        await api("/api/v1/admin/keys/" + enc(scope.key), { method: "DELETE" });
        await loadResources();
        await loadKeys();
        await loadSummaries();
        renderKeys();
        renderTree();
        if (state.route.mode === "service") await reloadEditor();
        toast("访问凭证已删除");
      }
    });
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (_) {
      // fall back to a selection copy
    }
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.left = "-1000px";
    document.body.appendChild(area);
    area.select();
    let copied = false;
    try {
      copied = document.execCommand("copy");
    } catch (_) {
      copied = false;
    }
    area.remove();
    return copied;
  }

  /* Palette */
  function buildPalette() {
    const items = [];
    items.push({ kind: "操作", title: "新建项目", subtitle: "添加一个项目", icon: "i-plus", run: () => openProjectDialog() });
    items.push({ kind: "页面", title: "访问凭证", subtitle: "查看所有服务的凭证", icon: "i-key", run: () => navigate("#/keys") });
    for (const project of state.resources) {
      items.push({
        kind: "项目", title: project.name || project.id, subtitle: project.id,
        icon: "i-chevron", run: () => { state.collapsedProjects.delete(project.id); renderTree(); }
      });
      for (const environment of project.environments || []) {
        items.push({
          kind: "环境", title: environment.name,
          subtitle: (project.name || project.id) + " / " + environment.name,
          icon: "i-chevron",
          run: () => navigate(hashFor({ mode: "env", project: project.id, environment: environment.name }))
        });
        for (const service of environment.services || []) {
          const summary = findSummary(project.id, environment.name, service.name);
          items.push({
            kind: "服务", title: service.name,
            subtitle: (project.name || project.id) + " / " + environment.name +
              (summary && summary.version ? " · v" + summary.version : ""),
            icon: "i-enter",
            run: () => navigate(hashFor({
              mode: "service", project: project.id,
              environment: environment.name, service: service.name
            }))
          });
        }
      }
    }
    return items;
  }

  function openPalette() {
    state.paletteItems = [];
    state.paletteIndex = 0;
    $("#palette-input").value = "";
    renderPalette("");
    openDialog("dlg-palette");
    $("#palette-input").focus();
  }

  function renderPalette(query) {
    const needle = String(query || "").trim().toLowerCase();
    const all = buildPalette();
    const matches = needle
      ? all.filter((item) => (item.title + " " + item.subtitle + " " + item.kind).toLowerCase().includes(needle))
      : all;
    state.paletteItems = matches;
    if (state.paletteIndex >= matches.length) state.paletteIndex = Math.max(0, matches.length - 1);
    $("#palette-list").innerHTML = matches.length
      ? matches.map((item, index) => '<button class="palette-item' + (index === state.paletteIndex ? " is-active" : "") +
          '" type="button" role="option" aria-selected="' + String(index === state.paletteIndex) +
          '" data-index="' + index + '"><svg class="icon"><use href="#' + item.icon + '"/></svg>' +
          '<span class="palette-item-text"><strong>' + esc(item.title) + "</strong><small>" +
          esc(item.subtitle) + "</small></span><span class=\"palette-kind\">" + esc(item.kind) + "</span></button>").join("")
      : '<div class="palette-empty">没有匹配的资源</div>';
  }

  function paletteMove(delta) {
    if (!state.paletteItems.length) return;
    state.paletteIndex = (state.paletteIndex + delta + state.paletteItems.length) % state.paletteItems.length;
    renderPalette($("#palette-input").value);
    const active = $('#palette-list .palette-item[data-index="' + state.paletteIndex + '"]');
    if (active) active.scrollIntoView({ block: "nearest" });
  }

  function paletteRun(index) {
    const item = state.paletteItems[index];
    if (!item) return;
    closeDialog(dialogById("dlg-palette"));
    item.run();
  }

  /* Session timer */
  function startSessionWatch() {
    setInterval(() => {
      if (!state.loggedIn || state.sessionWarned) return;
      if (document.visibilityState === "hidden") return;
      if (Date.now() - state.lastActivity >= SESSION_WARN_MS) {
        state.sessionWarned = true;
        openDialog("dlg-session");
      }
    }, 30000);
  }

  /* Events */
  function bindEvents() {
    $("#login-form").addEventListener("submit", login);
    $("#toggle-password").addEventListener("click", () => {
      const input = $("#login-password");
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      $("#toggle-password").setAttribute("aria-label", show ? "隐藏密码" : "显示密码");
      $("#toggle-password").querySelector("use").setAttribute("href", show ? "#i-eye-off" : "#i-eye");
    });
    $("#logout").addEventListener("click", logout);
    $("#nav-keys").addEventListener("click", () => navigate("#/keys"));
    $("#open-sidebar").addEventListener("click", openSidebar);
    $("#sidebar-backdrop").addEventListener("click", closeSidebar);
    $("#search-trigger").addEventListener("click", openPalette);
    $("#empty-palette").addEventListener("click", openPalette);
    $("#new-project").addEventListener("click", openProjectDialog);
    $("#empty-new-project").addEventListener("click", openProjectDialog);
    $("#tree-filter").addEventListener("input", renderTree);
    $("#tree").addEventListener("click", handleTreeClick);
    $("#save-draft").addEventListener("click", () => saveDraft());
    $("#msb-save").addEventListener("click", () => saveDraft());
    $("#publish").addEventListener("click", beginPublish);
    $("#msb-publish").addEventListener("click", beginPublish);
    $("#confirm-publish").addEventListener("click", confirmPublish);
    $("#history-panel").addEventListener("click", handleHistoryClick);
    $("#confirm-version-restore").addEventListener("click", confirmVersionRestore);
    $("#panel-doc").addEventListener("click", handleDocClick);
    $("#panel-doc").addEventListener("contextmenu", handleDocContextMenu);
    $("#ed").addEventListener("scroll", closeContextMenu, { passive: true });
    document.addEventListener("keydown", (event) => { if (event.key === "Escape") closeContextMenu(); });
    document.addEventListener("click", (event) => {
      if (!event.target.closest("#ctx-menu")) closeContextMenu();
    });
    $("#panel-doc").addEventListener("input", handleDocInput);
    $("#panel-doc").addEventListener("change", handleDocInput);
    $("#panel-doc").addEventListener("focusin", handleDocFocus);
    $$("#panel-doc .fmt button").forEach((button) => {
      button.addEventListener("click", () => setFmt(button.dataset.fmt));
    });
    $("#panel-matrix").addEventListener("click", handleMatrixClick);
    $("#panel-matrix").addEventListener("input", handleMatrixInput);
    $("#panel-matrix").addEventListener("change", handleMatrixChange);
    $("#mx-q").addEventListener("input", (event) => {
      state.matrix.q = event.target.value.trim();
      renderMatrix();
    });
    $$(".tab").forEach((tab) => {
      tab.addEventListener("click", () => setTab(tab.dataset.tab));
      tab.addEventListener("keydown", (event) => {
        if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
        event.preventDefault();
        const order = ["doc", "matrix", "history"];
        const step = event.key === "ArrowRight" ? 1 : -1;
        const next = order[(order.indexOf(state.tab) + step + order.length) % order.length];
        setTab(next);
        const active = $('.tab[data-tab="' + state.tab + '"]');
        if (active) active.focus();
      });
    });
    $("#more-menu").addEventListener("click", (event) => {
      const button = event.target.closest("[data-more]");
      if (!button) return;
      const action = button.dataset.more;
      closeMenu();
      if (action === "preview-env") openPreview("env");
      if (action === "preview-yaml") openPreview("yaml");
      if (action === "import") openImportDialog();
      if (action === "add-field") openFieldDialog("add");
      if (action === "clear-config") clearConfig();
    });
    $("#new-service").addEventListener("click", () => {
      const project = findProject(state.route.project);
      const environment = findEnvironment(state.route.project, state.route.environment);
      if (project && environment) openServiceDialog(project, environment);
    });
    $("#delete-env").addEventListener("click", deleteEnvironment);
    $("#env-services").addEventListener("click", handleEnvTableClick);
    $("#keys-list").addEventListener("click", handleKeysClick);
    $("#keys-detail").addEventListener("click", handleKeysClick);
    $("#keys-detail-backdrop").addEventListener("click", () => {
      $("#keys-detail").classList.remove("is-open");
      $("#keys-detail-backdrop").hidden = true;
    });
    $("#keys-q").addEventListener("input", (event) => {
      state.keysView.q = event.target.value.trim();
      renderKeys();
    });
    $$("[data-kfilter]").forEach((button) => {
      button.addEventListener("click", () => {
        state.keysView.filter = button.dataset.kfilter;
        $$("[data-kfilter]").forEach((item) => item.setAttribute("aria-pressed", String(item === button)));
        renderKeys();
      });
    });
    $("#new-key").addEventListener("click", openKeyCreateDialog);
    $("#form-key-create").addEventListener("submit", submitNewKey);
    $("#refresh-keys").addEventListener("click", async () => {
      try {
        await loadKeys();
        renderKeys();
        toast("凭证列表已刷新");
      } catch (failure) {
        if (failure.status !== 401) toastError(failure);
      }
    });
    $("#form-project").addEventListener("submit", submitProject);
    $("#form-env").addEventListener("submit", submitEnvironment);
    $("#form-service").addEventListener("submit", submitService);
    $("#form-field").addEventListener("submit", submitField);
    $("#form-import").addEventListener("submit", submitImport);
    $("#field-parent").addEventListener("change", syncFieldParent);
    $("#form-field").elements.type.addEventListener("change", syncFieldTypeUI);
    $("#import-file").addEventListener("change", (event) => readImportFile(event.target.files[0]));
    $("#confirm-ok").addEventListener("click", runConfirm);
    $("#preview-reveal").addEventListener("click", togglePreviewReveal);
    $("#copy-token").addEventListener("click", async () => {
      const token = $("#token-value").textContent;
      const copied = await copyText(token);
      toast(copied ? "访问令牌已复制" : "无法自动复制，请手动选择令牌", copied ? undefined : "error");
    });
    $("#session-keep").addEventListener("click", async () => {
      try {
        await api("/api/v1/admin/resources");
        closeDialog(dialogById("dlg-session"));
        markActivity();
        toast("会话已续期");
      } catch (failure) {
        if (failure.status !== 401) toastError(failure);
      }
    });
    $("#session-logout").addEventListener("click", () => {
      closeDialog(dialogById("dlg-session"));
      logout();
    });
    $$("[data-close-dialog]").forEach((button) => {
      button.addEventListener("click", () => closeDialog(button.closest("dialog")));
    });
    $("#dlg-unsaved").addEventListener("close", () => {
      if (!state.bypassHash) state.pendingHash = null;
    });
    $("#discard-changes").addEventListener("click", () => {
      const target = state.pendingHash;
      state.editor = null;
      state.pendingHash = null;
      closeDialog(dialogById("dlg-unsaved"));
      if (target) commitHash(target);
    });
    $("#save-and-leave").addEventListener("click", async () => {
      const target = state.pendingHash;
      const button = $("#save-and-leave");
      button.disabled = true;
      button.textContent = "保存中";
      const saved = await saveDraft({ silent: true });
      button.disabled = false;
      button.textContent = "保存草稿并继续";
      if (!saved) {
        state.pendingHash = null;
        closeDialog(dialogById("dlg-unsaved"));
        return;
      }
      state.pendingHash = target;
      closeDialog(dialogById("dlg-unsaved"));
      if (target) commitHash(target);
    });
    $("#palette-input").addEventListener("input", (event) => {
      state.paletteIndex = 0;
      renderPalette(event.target.value);
    });
    $("#palette-input").addEventListener("keydown", (event) => {
      if (event.key === "ArrowDown") {
        event.preventDefault();
        paletteMove(1);
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        paletteMove(-1);
      } else if (event.key === "Enter") {
        event.preventDefault();
        paletteRun(state.paletteIndex);
      }
    });
    $("#palette-list").addEventListener("click", (event) => {
      const button = event.target.closest(".palette-item");
      if (button) paletteRun(Number(button.dataset.index));
    });
    document.addEventListener("keydown", (event) => {
      const commandKey = event.ctrlKey || event.metaKey;
      if (commandKey && event.key.toLowerCase() === "k") {
        event.preventDefault();
        openPalette();
        return;
      }
      if (event.key === "/" && state.tab === "matrix" && !commandKey && !event.altKey) {
        const active = document.activeElement;
        if (active && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName)) return;
        event.preventDefault();
        $("#mx-q").focus();
        return;
      }
      if (event.key === "Escape") {
        closeMenu();
        if ($("#sidebar").classList.contains("open")) closeSidebar();
      }
    });
    document.addEventListener("click", (event) => {
      const menu = $("#more-menu");
      if (menu && menu.open && !menu.contains(event.target)) closeMenu();
    });
    window.addEventListener("hashchange", () => {
      if (state.bypassHash) {
        state.bypassHash = false;
        const target = location.hash || "#/";
        state.pendingHash = null;
        handleRoute(target);
        return;
      }
      const target = location.hash || "#/";
      if (isDirty() && hashFor(state.route) !== target) {
        const revert = state.hash || hashFor(state.route);
        history.replaceState(null, "", revert);
        state.pendingHash = target;
        openUnsaved();
        return;
      }
      handleRoute(target);
    });
    window.addEventListener("beforeunload", (event) => {
      if (!isDirty()) return;
      event.preventDefault();
      event.returnValue = "";
    });
    $$("dialog").forEach((dialog) => {
      dialog.addEventListener("click", (event) => {
        if (event.target === dialog) closeDialog(dialog);
      });
    });
    $("#dlg-private-key").addEventListener("close", () => {
      $("#private-key-content").textContent = "";
    });
  }

  function closeMenu() {
    const menu = $("#more-menu");
    if (menu) menu.open = false;
  }

  function handleTreeClick(event) {
    const button = event.target.closest("[data-action]");
    if (!button) return;
    const action = button.dataset.action;
    if (action === "toggle-project") {
      const id = button.dataset.project;
      if (state.collapsedProjects.has(id)) state.collapsedProjects.delete(id);
      else state.collapsedProjects.add(id);
      renderTree();
      return;
    }
    if (action === "toggle-env") {
      const key = button.dataset.envKey;
      if (state.collapsedEnvs.has(key)) state.collapsedEnvs.delete(key);
      else state.collapsedEnvs.add(key);
      renderTree();
      return;
    }
    if (action === "open-service") {
      navigate(hashFor({
        mode: "service",
        project: button.dataset.project,
        environment: button.dataset.environment,
        service: button.dataset.service
      }));
      closeSidebar();
      return;
    }
    if (action === "open-env") {
      navigate(hashFor({
        mode: "env", project: button.dataset.project, environment: button.dataset.environment
      }));
      closeSidebar();
      return;
    }
    if (action === "new-project") {
      openProjectDialog();
      return;
    }
    if (action === "new-env") {
      const project = findProject(button.dataset.project);
      if (project) openEnvDialog(project);
      return;
    }
    if (action === "new-service") {
      const project = findProject(button.dataset.project);
      const environment = findEnvironment(button.dataset.project, button.dataset.environment);
      if (project && environment) openServiceDialog(project, environment);
      return;
    }
    if (action === "delete-project") {
      const project = findProject(button.dataset.project);
      if (project) deleteProject(project);
      return;
    }
    if (action === "clear-filter") {
      $("#tree-filter").value = "";
      renderTree();
    }
  }

  function handleEnvTableClick(event) {
    const button = event.target.closest("[data-action]");
    if (!button) return;
    const action = button.dataset.action;
    if (action === "open-service") {
      navigate(hashFor({
        mode: "service", project: state.route.project,
        environment: state.route.environment, service: button.dataset.service
      }));
      return;
    }
    if (action === "delete-service") {
      deleteService(button.dataset.service);
      return;
    }
    if (action === "new-service") {
      const project = findProject(state.route.project);
      const environment = findEnvironment(state.route.project, state.route.environment);
      if (project && environment) openServiceDialog(project, environment);
    }
  }

  function openKeyCreateDialog() {
    const rows = serviceList().filter((row) => !keyFor(row.project.id, row.environment.name, row.service.name));
    state.keyCreateRows = rows;
    const select = $("#key-create-scope");
    const submit = $("#form-key-create").querySelector('button[type="submit"]');
    select.innerHTML = rows.length
      ? rows.map((row, index) => '<option value="' + index + '">' +
        esc(row.service.name) + " · " + esc(row.project.name || row.project.id) + " / " + esc(row.environment.name) +
        "</option>").join("")
      : '<option value="">暂无待生成服务</option>';
    select.disabled = !rows.length;
    submit.disabled = !rows.length;
    $("#key-create-lead").textContent = rows.length
      ? "选择还没有凭证的服务。生成后令牌只显示一次。"
      : "所有服务都已有凭证。";
    $("#key-create-error").textContent = "";
    openDialog("dlg-key-create");
    if (rows.length) select.focus();
  }

  async function submitNewKey(event) {
    event.preventDefault();
    const row = state.keyCreateRows[Number($("#key-create-scope").value)];
    if (!row) {
      $("#key-create-error").textContent = "请选择一个服务。";
      return;
    }
    const scope = keyRowScope(row);
    try {
      const payload = await api("/api/v1/admin/keys", {
        method: "POST",
        body: {
          name: scope.service + "/" + scope.environment,
          project: scope.project,
          environment: scope.environment,
          service: scope.service
        }
      });
      state.keysView.selected = addressKey(scope.project, scope.environment, scope.service);
      await loadResources();
      await loadKeys();
      renderKeys();
      renderTree();
      closeDialog(dialogById("dlg-key-create"));
      showToken(payload.token);
      toast("访问凭证已生成");
    } catch (failure) {
      if (failure.status !== 401) {
        $("#key-create-error").textContent = failure.message || "生成凭证失败，请重试。";
        toastError(failure);
      }
    }
  }

  function handleKeysClick(event) {
    const button = event.target.closest("[data-action]");
    if (!button) return;
    const action = button.dataset.action;
    if (action === "close-key-detail") {
      $("#keys-detail").classList.remove("is-open");
      $("#keys-detail-backdrop").hidden = true;
      return;
    }
    if (action === "clear-key-filter") {
      state.keysView.q = "";
      state.keysView.filter = "all";
      $("#keys-q").value = "";
      $$("[data-kfilter]").forEach((item) => item.setAttribute("aria-pressed", String(item.dataset.kfilter === "all")));
      renderKeys();
      return;
    }
    const scope = scopeFromNode(button);
    if (!scope.project || !scope.service) return;
    if (action === "select-key") {
      state.keysView.selected = addressKey(scope.project, scope.environment, scope.service);
      renderKeys();
      if (window.matchMedia("(max-width: 900px)").matches) {
        $("#keys-detail").classList.add("is-open");
        $("#keys-detail-backdrop").hidden = false;
      }
      return;
    }
    if (action === "key-view") viewKey(scope.key, scope.service);
    if (action === "key-download") downloadKey(scope.key, scope.service);
    if (action === "key-token") regenerateKeyToken(scope);
    if (action === "key-pair") regenerateKeyPair(scope);
    if (action === "key-regenerate") regenerateKey(scope);
    if (action === "key-delete") deleteKey(scope);
    if (action === "key-generate") createMissingKey(scope);
  }

  function init() {
    initTheme();
    bindEvents();
    startSessionWatch();
    document.title = "枢钥 Keynest";
    api("/api/v1/admin/resources")
      .then(() => {
        state.loggedIn = true;
        showApp();
        bootstrap();
      })
      .catch((failure) => {
        if (failure.status === 401 || failure.status === 0) {
          showLogin(failure.status === 0 ? "无法连接服务，请稍后重试。" : "");
        } else {
          showLogin("");
          toastError(failure);
        }
      });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
