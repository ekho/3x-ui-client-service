"use strict";
const $ = (id) => document.getElementById(id);
const { mode, base, auth } = document.documentElement.dataset;
const key =
  mode === "subscription" ? decodeURIComponent(location.pathname.split("/").filter(Boolean).pop()) : "";
const routeID = mode === "account" ? location.pathname.split("/")[2].toUpperCase() : "";
const canPass =
  !!window.PublicKeyCredential?.parseRequestOptionsFromJSON &&
  !!PublicKeyCredential.parseCreationOptionsFromJSON;
let account = "",
  link = key && location.origin + base + "/" + key;
let timer, chatMode, context;
function notice(message) {
  const box = $("notice");
  box.hidden = false;
  box.textContent = message;
  clearTimeout(timer);
  timer = setTimeout(() => {
    box.hidden = true;
  }, 6000);
}
function displayError(e) {
  notice(
    e.name === "NotAllowedError"
      ? "Подтверждение отменено."
      : e.hint || "Не удалось выполнить запрос. Попробуйте позже.",
  );
}
function bind(id, event, fn) {
  $(id)?.addEventListener(event, async (e) => {
    e.preventDefault();
    const button = e.submitter || e.target.closest("button");
    if (button) button.disabled = true;
    try {
      await fn(e);
    } catch (error) {
      displayError(error);
    } finally {
      if (button) button.disabled = false;
    }
  });
}
const click = (id, fn) => bind(id, "click", fn);
const submit = (id, fn) => bind(id, "submit", fn);
function add(parent, tag, text, fn) {
  const el = document.createElement(tag);
  el.textContent = text;
  if (fn) {
    el.className = "secondary";
    el.onclick = async () => {
      el.disabled = true;
      try {
        await fn();
      } catch (e) {
        displayError(e);
      } finally {
        el.disabled = false;
      }
    };
  }
  parent.append(el);
  return el;
}
function clearPrivate() {
  if (!account) return;
  account = "";
  link = "";
  chatMode = context = undefined;
  for (const id of ["heading", "stats", "traffic", "slots", "expiry", "status", "rotation", "chatMode"])
    if ($(id)) $(id).textContent = "";
  for (const form of document.forms) form.reset();
  $("subscription").hidden = $("support").hidden = $("private").hidden = true;
  for (const id of ["sessions", "keys", "devices", "history"]) $(id)?.replaceChildren();
  $("modal").close();
  $("confirm").close();
  $("add").removeAttribute("href");
  $("manual").value = "";
  $("login").hidden = false;
}
async function api(path, body) {
  const opts = { redirect: "error", cache: "no-store", credentials: "same-origin" };
  if (body !== undefined)
    Object.assign(opts, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  const result = await fetch("/api/" + path, opts);
  if (!result.ok) {
    if (result.status === 401) clearPrivate();
    const delay = Number(result.headers.get("Retry-After"));
    const messages = {
      400: "Проверьте введённые данные.",
      401: "Войдите в кабинет.",
      403: "Проверьте данные или подтвердите вход заново.",
      409: "Данные изменились. Обновите страницу.",
      429: delay ? "Повторите через " + delay + " с." : "Слишком много попыток. Попробуйте позже.",
    };
    throw { status: result.status, hint: messages[result.status] };
  }
  return result.status === 204 ? {} : result.json();
}

// Build links locally. The personal URL never reaches a QR service.
const ua = navigator.userAgent;
$("os").value =
  /iPhone|iPad|iPod/.test(ua) || (/Mac/.test(ua) && navigator.maxTouchPoints > 1)
    ? "iOS"
    : /Android/.test(ua)
      ? "Android"
      : /Mac OS/.test(ua)
        ? "macOS"
        : /Windows/.test(ua)
          ? "Windows"
          : /Linux/.test(ua)
            ? "Linux"
            : "Другая";
let app = "Happ";
function select(value) {
  app = value;
  const happ = value === "Happ";
  $("happ").setAttribute("aria-pressed", String(happ));
  $("incy").setAttribute("aria-pressed", String(!happ));
  const os = $("os").value;
  const install = $("install");
  install.textContent = "Установите " + app + " ↗";
  install.href = ["iOS", "macOS"].includes(os)
    ? "https://apps.apple.com/app/id" + (happ ? "6504287215" : "6756943388")
    : os === "Android"
      ? happ
        ? "https://github.com/Happ-proxy/happ-android/releases/latest/download/Happ.apk"
        : "https://play.google.com/store/apps/details?id=llc.itdev.incy"
      : happ
        ? "https://www.happ.su/main"
        : "https://incy.cc/";
  if (os === "Windows" || os === "Linux") {
    const cpu = /arm64|aarch64/i.test(ua) ? "arm64" : "x64";
    const dir =
      "https://github.com/" +
      (happ ? "Happ-proxy/happ-desktop" : "INCY-DEV/incy-platforms") +
      "/releases/latest/download/";
    const filename =
      os === "Windows"
        ? happ
          ? "setup-Happ." + cpu + ".exe"
          : "incy-windows" + (cpu === "arm64" ? "-arm64" : "") + "-setup.exe"
        : (happ ? "Happ.linux." : "incy-linux-") + cpu + ".deb";
    install.href = dir + filename;
    install.textContent = "Скачайте " + app + " (" + cpu + (os === "Linux" ? ", DEB" : "") + ") ↗";
  }
  $("more").href = happ ? "https://www.happ.su/main" : "https://incy.cc/";
  if (link) $("add").href = app.toLowerCase() + "://add/" + link;
}
if (link) select(app);
click("happ", () => select("Happ"));
click("incy", () => select("INCY"));
$("os").onchange = () => select(app);
click("copy", async () => {
  try {
    await navigator.clipboard.writeText(link);
    notice("Ссылка скопирована.");
  } catch {
    const field = $("manual");
    field.hidden = false;
    field.value = link;
    field.select();
    notice("Скопируйте выделенную ссылку.");
  }
});
click("qr", () => {
  const qr = window.qrcode(0, "M");
  qr.addData(link);
  qr.make();
  const n = qr.getModuleCount(),
    canvas = $("canvas");
  canvas.width = canvas.height = (n + 8) * 8;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "white";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#052922";
  for (let x = 0; x < n; x++)
    for (let y = 0; y < n; y++) if (qr.isDark(y, x)) ctx.fillRect((x + 4) * 8, (y + 4) * 8, 8, 8);
  $("modal").showModal();
});
$("modal").onclose = () => {
  $("canvas").width = 0;
};

function inputID() {
  return $("id").value.trim().toUpperCase();
}
function enter(result) {
  location.replace("/account/" + encodeURIComponent(result.account));
}
async function pass(action, pin) {
  const create = action === "register";
  const stage = "passkeys/" + action + "/";
  const { ticket, publicKey } = await api(
    stage + "begin",
    ["login", "recover"].includes(action) ? { account: inputID() } : {},
  );
  const credential = create
    ? await navigator.credentials.create({
        publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(publicKey),
      })
    : await navigator.credentials.get({
        publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(publicKey),
      });
  return api(stage + "finish", { ticket, credential: credential.toJSON(), trust: $("trust").checked, pin });
}
if (!canPass) {
  document.querySelectorAll(".passkey").forEach((el) => {
    el.hidden = true;
  });
  document.querySelector("#action .passkey")?.remove();
  if ($("action") && !$("action").options.length) $("action").closest("details").hidden = true;
}
if ($("id")) {
  $("id").value = routeID;
  $("identity").hidden = !!key;
  $("id").oninput = () => {
    const clean = inputID()
      .replace(/[^A-Z0-9]/g, "")
      .slice(0, 12);
    $("id").value = clean.match(/.{1,4}/g)?.join("-") || "";
  };
}
function showLogin() {
  if (account) {
    $("private").scrollIntoView();
    return;
  }
  $("login").hidden = false;
  $("login").scrollIntoView();
  (key ? $("pin") : $("id")).focus();
}
click("sign", showLogin);
if ((key || routeID) && auth === "true") click("openLogin", showLogin);
submit("signin", async () => {
  const identity = key ? { key } : { account: inputID() };
  const pin = $("pin").value;
  $("pin").value = "";
  enter(await api("auth/login", { ...identity, pin, trust: $("trust").checked }));
});
click("passLogin", async () => enter(await pass("login")));
if ($("action")) {
  $("action").onchange = () => {
    $("otp").hidden = $("action").value === "pass";
  };
  $("action").onchange();
}
submit("reset", async () => {
  const pin = $("new").value;
  if (pin !== $("repeat").value) return notice("PIN-коды не совпадают.");
  const action = $("action").value;
  if (action === "pass") await pass("recover", pin);
  else {
    if (!key && !inputID()) {
      $("identity").hidden = false;
      $("id").focus();
      return notice("Введите ID кабинета.");
    }
    await api("auth/" + action, { ...(key ? { key } : { account: inputID() }), code: $("code").value, pin });
  }
  $("reset").reset();
  $("action").onchange();
  notice("PIN установлен. Войдите заново.");
});
function confirmAccess(text, fn, pinOnly = false) {
  $("hint").textContent = text;
  $("problem").textContent = "";
  $("check").value = "";
  const dialog = $("confirm");
  async function check(withPass) {
    const button = $("verify").querySelector("button");
    if (button.disabled) return;
    button.disabled = true;
    try {
      const pin = $("check").value;
      if (withPass) await pass("confirm");
      else if (!pinOnly) await api("auth/confirm", { pin });
      $("check").value = "";
      await fn(pin);
      dialog.close();
    } catch (e) {
      $("problem").textContent = e.hint || "Не удалось подтвердить действие.";
    } finally {
      button.disabled = false;
    }
  }
  $("verify").onsubmit = (e) => {
    e.preventDefault();
    check(false);
  };
  if ($("confirmPass")) {
    $("confirmPass").hidden = pinOnly || !canPass;
    $("confirmPass").onclick = () => check(true);
  }
  dialog.onclose = () => {
    $("check").value = "";
  };
  dialog.showModal();
}
click("cancel", () => $("confirm").close());
const date = (seconds) =>
  new Date(seconds * 1000).toLocaleString("ru-RU", { dateStyle: "medium", timeStyle: "short" });
async function sessions() {
  const rows = (await api("auth/sessions")).sessions;
  $("sessions").replaceChildren();
  for (const item of rows) {
    const div = add($("sessions"), "article", "");
    add(
      div,
      "strong",
      (item.browser ? item.browser + " · " : "") + (item.current ? "Текущий сеанс" : "Другой сеанс") + (item.trust ? " · Доверенный" : ""),
    );
    add(div, "p", "Последняя активность " + date(item.lastSeen) + " · До " + date(item.expires));
    if (item.current) {
      const update = async (pin) => {
        await api("auth/trust", { trust: !item.trust, pin });
        await sessions();
      };
      add(div, "button", item.trust ? "Не запоминать" : "Запомнить устройство", () =>
        item.trust ? update("") : confirmAccess("Запомнить устройство?", update, true),
      );
    } else
      add(div, "button", "Завершить", async () => {
        const stop = async () => {
          await api("auth/revoke", { session: item.id });
          await sessions();
        };
        try {
          await stop();
        } catch (e) {
          if (e.status === 403) confirmAccess("Завершить сеанс?", stop);
          else throw e;
        }
      });
  }
}
click("revoke", () =>
  confirmAccess(
    "Завершить остальные сеансы?",
    async (pin) => {
      await api("auth/revoke", { session: "", pin });
      await sessions();
    },
    true,
  ),
);
click("logout", async () => {
  await api("auth/logout", {});
  clearPrivate();
  location.replace("/");
});
submit("change", async () => {
  await api("auth/change", { pin: $("current").value, newPIN: $("next").value });
  $("change").reset();
  notice("PIN изменён.");
  await sessions();
});
async function passkeys() {
  const keys = await api("passkeys/list");
  $("keys").replaceChildren();
  for (const item of keys || []) {
    const div = add($("keys"), "article", "");
    add(div, "p", "Добавлен " + date(item.createdAt));
    add(div, "button", "Удалить", () =>
      confirmAccess("Удалить Passkey?", async () => {
        await api("passkeys/remove", { id: item.id });
        await passkeys();
      }),
    );
  }
}
click("enroll", () =>
  confirmAccess("Добавить Passkey?", async () => {
    await pass("register");
    await passkeys();
  }),
);
async function devices(list) {
  const { devices, canBlock, limit } = list || (await api("devices"));
  $("devices").replaceChildren();
  if (!devices?.length) add($("devices"), "p", "Пока нет привязанных устройств.");
  if (limit > 0) $("slots").textContent = (devices || []).filter((d) => !d.blocked).length + " из " + limit;
  for (const d of devices || []) {
    const row = add($("devices"), "article", "");
    add(row, "strong", d.name || d.model || "Устройство");
    add(
      row,
      "p",
      [d.app, d.os, d.lastSeen && date(d.lastSeen), d.blocked && "Заблокировано"].filter(Boolean).join(" · "),
    );
    function operation(label, type) {
      add(row, "button", label, async () => {
        const body = { ref: d.ref };
        if (type === "rename") {
          body.name = prompt("Название устройства", d.name || "");
          if (body.name === null) return;
        } else if (
          !confirm(
            type === "unlink"
              ? "Отвязать устройство? Удалите подписку в приложении, иначе оно может занять место снова."
              : label + " устройство?",
          )
        )
          return;
        const apply = async () => devices(await api("devices/" + type, body));
        try {
          await apply();
        } catch (e) {
          if (e.status === 403) confirmAccess(label + " устройство", apply);
          else throw e;
        }
      });
    }
    operation("Переименовать", "rename");
    if (!d.blocked) operation("Отвязать", "unlink");
    if (canBlock) operation(d.blocked ? "Разблокировать" : "Заблокировать", d.blocked ? "unblock" : "block");
  }
}
async function rotation(state) {
  const { status } = state || (await api("subscriptions/reissue"));
  $("rotate").disabled = !["idle", "complete"].includes(status);
  if (status === "pending") {
    $("setup").hidden = true;
    link = "";
    $("manual").value = "";
    $("manual").hidden = true;
    $("add").removeAttribute("href");
    $("modal").close();
    $("rotation").textContent = "Обновляем подписку. Проверяем новые ключи на серверах.";
    setTimeout(() => {
      if (account) rotation().catch(displayError);
    }, 5000);
  } else if (status === "complete") {
    $("rotation").textContent = "Перевыпуск завершён. Добавьте новую подписку на всех устройствах.";
    await loadAccount(false);
  } else if (status !== "idle") $("rotation").textContent = "Перевыпуск временно недоступен.";
}
click("rotate", () =>
  confirmAccess(
    "Старая ссылка и ключи перестанут работать. Сохраните ID кабинета " +
      account +
      ". Вам придётся добавить подписку на всех устройствах заново.",
    async () => {
      await rotation(await api("subscriptions/reissue", { acknowledge: true }));
    },
  ),
);
async function loadAccount(first = true) {
  let data;
  try {
    data = await api("account");
  } catch (e) {
    if (e.status !== 409 || !$("rotate")) throw e;
    const session = await api("auth/sessions");
    if (!routeID) {
      enter(session);
      return;
    }
    if (session.account !== routeID) return;
    account = routeID;
    $("private").hidden = false;
    $("login").hidden = true;
    $("heading").textContent = "Кабинет " + account;
    await rotation({ status: "pending" });
    return;
  }
  if (!routeID) {
    enter({ account: data.id });
    return;
  }
  if (data.id !== routeID) return;
  account = data.id;
  link = location.origin + base + "/" + data.subId;
  $("heading").textContent = "Кабинет " + account;
  $("subscription").hidden = $("private").hidden = false;
  $("login").hidden = $("sign").hidden = true;
  const used = data.upload + data.download;
  const status = !data.enabled
    ? "Приостановлена"
    : data.expiry > 0 && data.expiry <= Date.now()
      ? "Срок истёк"
      : data.total > 0 && used >= data.total
        ? "Трафик исчерпан"
        : "Активна";
  $("status").textContent = status;
  $("setup").hidden = status !== "Активна";
  $("inactive").hidden = status === "Активна";
  $("expiry").textContent =
    data.expiry > 0
      ? new Date(data.expiry).toLocaleDateString("ru-RU")
      : data.expiry < 0
        ? "С первого подключения"
        : "Бессрочно";
  $("traffic").textContent =
    data.total > 0
      ? (used / 2 ** 30).toFixed(1) + " из " + (data.total / 2 ** 30).toFixed(1) + " ГБ"
      : "Безлимитный";
  $("slots").textContent = data.limitHWID > 0 ? "До " + data.limitHWID : "Без ограничений";
  $("stats").textContent =
    "Загружено " +
    data.download.toLocaleString("ru-RU") +
    " Б · Отправлено " +
    data.upload.toLocaleString("ru-RU") +
    " Б";
  select(app);
  if (first || !$("sessions").childNodes.length) {
    for (const load of [
      sessions,
      $("devices") && devices,
      $("keys") && passkeys,
      first && $("rotate") && rotation,
    ])
      if (load) load().catch(displayError);
  }
}
if (auth === "true" && ["home", "account"].includes(mode)) {
  loadAccount().catch((e) => {
    if (![401, 403].includes(e.status)) displayError(e);
  });
  window.addEventListener("pageshow", (e) => {
    if (e.persisted) location.reload();
  });
  window.addEventListener("pagehide", clearPrivate);
  let lastTouch = 0;
  async function checkSession() {
    if (!account) return;
    try {
      const session = await api("auth/sessions");
      if (session.account !== account) clearPrivate();
    } catch {
      clearPrivate();
    }
  }
  window.addEventListener("focus", checkSession);
  // Checking revocation is read-only. Only actual interaction extends idle time.
  setInterval(() => {
    if (!document.hidden) checkSession();
  }, 60000);
  for (const name of ["pointerdown", "keydown"])
    window.addEventListener(name, (e) => {
      if (!e.isTrusted || !account || Date.now() - lastTouch < 60000) return;
      lastTouch = Date.now();
      api("auth/touch", {}).catch(clearPrivate);
    });
}
async function chat(input) {
  const payload = { action: input ? "sendMessage" : "loadPreviousSession", context };
  if (input) payload.chatInput = input;
  if (account) payload.account = account;
  else if (key) payload.key = key;
  let reply;
  try {
    reply = await api("support/chat", payload);
  } catch (e) {
    if (e.status === 403) {
      context = chatMode = undefined;
      $("history").replaceChildren();
      $("chatMode").textContent = "Подтвердите доступ или откройте чат заново.";
    }
    throw e;
  }
  if (payload.account && payload.account !== account) return;
  if (chatMode !== reply.mode || !input) $("history").replaceChildren();
  context = reply.context;
  chatMode = reply.mode;
  $("chatMode").textContent = {
    temporary: "История не сохраняется.",
    append: "Переписка сохраняется. Войдите, чтобы увидеть историю.",
    full: "История обращений",
  }[chatMode];
  for (const m of reply.messages || [])
    add(
      $("history"),
      "p",
      (m.role === "user" ? "Вы" : "Поддержка") +
        (m.unauthenticated ? " · Без авторизации" : "") +
        " — " +
        m.text,
    );
  if (input) add($("history"), "p", "Вы — " + input);
  if (reply.output) add($("history"), "p", "Поддержка — " + reply.output);
  $("history").scrollTop = $("history").scrollHeight;
}
if ($("send")) {
  async function openChat() {
    $("support").hidden = false;
    $("support").scrollIntoView();
    if (!chatMode) await chat();
    $("message").focus();
  }
  click("help", openChat);
  submit("send", async () => {
    const m = $("message").value.trim();
    if (m) {
      await chat(m);
      $("message").value = "";
    }
  });
  if (mode === "support" || new URLSearchParams(location.search).get("chat") === "1")
    openChat().catch(displayError);
}
