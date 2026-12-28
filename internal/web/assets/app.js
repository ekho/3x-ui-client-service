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
let timer, chatMode, context, rotationTimer;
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
  clearTimeout(rotationTimer);
  clearLink();
  chatMode = context = undefined;
  for (const id of ["heading", "stats", "traffic", "slots", "expiry", "status", "rotation", "chatMode"])
    if ($(id)) $(id).textContent = "";
  for (const form of document.forms) form.reset();
  $("subscription").hidden = $("support").hidden = $("private").hidden = true;
  for (const id of ["sessions", "keys", "devices", "history"]) $(id)?.replaceChildren();
  $("confirm").close();
  $("hint").textContent = $("problem").textContent = "";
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
const os = $("os");
const ua = navigator.userAgent;
const platform = navigator.userAgentData?.platform || navigator.platform;
const ios = /iPhone|iPad|iPod/.test(ua) || (/Mac/.test(platform) && navigator.maxTouchPoints > 1);
os.value = ios ? "ios" : /Android/.test(ua) ? "android" : /Windows/.test(ua) ? "win" :
  /Macintosh|Mac OS X/.test(ua) ? "mac" : /Linux/.test(ua) ? "linux" : "other";
const app = $("app");
// Remove unavailable options from the native picker, including on mobile.
const appGroups = Array.from(app.children);
function updateApps() {
  const previous = app.value;
  app.disabled = os.value === "other";
  if (app.disabled) {
    app.replaceChildren(new Option("Приложение", ""));
  } else {
    app.replaceChildren(...appGroups.map(group => group.cloneNode(true)));
    for (const option of app.querySelectorAll("[data-os]")) {
      if (!option.dataset.os.split(" ").includes(os.value)) option.remove();
    }
    for (const group of app.querySelectorAll("optgroup")) {
      if (!group.childElementCount) group.remove();
    }
    app.value = previous;
    if (!app.value) app.value = "Happ";
  }
  render();
}
let arm = /aarch64|arm64/i.test(ua);
const happ = "https://github.com/Happ-proxy/happ-desktop/releases/latest/download/";
const incy = "https://github.com/INCY-DEV/incy-platforms/releases/latest/download/";
const apple = "https://apps.apple.com/";
const play = "https://play.google.com/store/apps/details?id=";
function downloads(client) {
  const alt = arm ? "x64" : "arm64", cpu = arm ? "arm64" : "x64";
  const win = arch => client === "Happ" ? happ + "setup-Happ." + arch + ".exe" :
    incy + "incy-windows" + (arch === "arm64" ? "-arm64" : "") + "-setup.exe";
  const linux = (arch, ext) => (client === "Happ" ? happ + "Happ.linux." : incy + "incy-linux-") + arch + "." + ext;
  const store = client === "Happ" ? apple + "app/id6504287215" : apple + "app/id6756943388";
  const variants = {
    ios: [["App Store", store]],
    mac: [["App Store", store]],
    android: [["Google Play", play + "llc.itdev.incy"]],
    win: [["Скачать · " + cpu, win(cpu)], ["Версия " + alt, win(alt)]],
    linux: [["Скачать DEB · " + cpu, linux(cpu, "deb")], ["RPM · " + cpu, linux(cpu,"rpm")],
            ["DEB · " + alt, linux(alt,"deb")], ["RPM · " + alt, linux(alt,"rpm")]],
  };
  if (client === "Happ") {
    variants.ios.push(["Другие способы установки", "https://www.happ.su/main"]);
    variants.mac.push(["Скачать DMG", happ + "Happ.macOS.universal.dmg"]);
    variants.android = [["Скачать APK", "https://github.com/Happ-proxy/happ-android/releases/latest/download/Happ.apk"]];
  } else {
    variants.mac.push(["Apple Silicon", incy + "incy-macos-arm64.dmg"], ["Intel", incy + "incy-macos-intel.dmg"]);
    variants.android.push(["Скачать APK", incy + "Incy.apk"]);
  }
  return variants[os.value];
}
function explainFormat(name) {
  $("formatTitle").textContent = "Подключение через " + name;
  const shadowrocket = name === "Shadowrocket";
  $("bindingHint").textContent = "Если подписка требует идентификатор устройства (HWID), " +
    (shadowrocket ? "включите «Отправить HWID» (Send HWID) в настройках обновления подписок Shadowrocket." :
      "используйте V2RayTun с поддержкой HWID.");
  $("formatHint").textContent = "В " + name + " добавьте подписку по URL, вставьте скопированную ссылку и обновите список. Выберите страну вручную.";
}
function render() {
  if (!link || $("setup").hidden) return;
  const client = app.value;
  const recommended = client === "Happ" || client === "INCY";
  $("icon").setAttribute("href", ["android","ios"].includes(os.value) ? "#icon-phone" : "#icon-device");
  $("steps").hidden = !recommended;
  $("transfer").hidden = false;
  $("alternatives").hidden = recommended || !client;
  if (!client) {
    $("alternatives").hidden = false;
    $("formatTitle").textContent = "Выберите операционную систему";
    $("bindingHint").textContent = "";
    $("formatHint").textContent = "Или скопируйте ссылку для ручной настройки.";
  }
  if (!recommended) {
    $("install").removeAttribute("href");
    $("add").removeAttribute("href");
    $("variants").replaceChildren();
    if (client) explainFormat(client);
    return;
  }
  const [[label,url], ...more] = downloads(client);
  $("installTitle").textContent = "Установите " + client;
  $("install").href = url;
  $("installLabel").textContent = label;
  $("variants").replaceChildren(...more.map(([text, href]) => {
    const link = document.createElement("a");
    Object.assign(link, {textContent:text, href, target:"_blank", rel:"noopener noreferrer"});
    return link;
  }));
  $("instructions").textContent = "Разрешите браузеру открыть " + client + " и подтвердите импорт.";
  $("connect").textContent = client === "Happ" ? "Выберите страну выхода или доступный сервер и нажмите кнопку подключения." :
    "Выберите сервер с нужным флагом и нажмите кнопку подключения.";
  $("add").href = client.toLowerCase() + "://add/" + link;
}
function clearLink() {
  link = "";
  $("setup").hidden = true;
  $("transfer").hidden = true;
  $("add").removeAttribute("href");
  $("manual").value = "";
  $("manual").hidden = true;
  $("modal").close();
  $("canvas").width = 0;
}
os.onchange = updateApps;
app.onchange = render;
if (link && !$("setup").hidden) updateApps();
else clearLink();
navigator.userAgentData?.getHighEntropyValues?.(["architecture"]).then(info => {
  if (info.architecture) { arm = info.architecture === "arm"; render(); }
}).catch(() => {});
click("copy", async () => {
  if (!link) return;
  try {
    await navigator.clipboard.writeText(link);
    notice("Ссылка скопирована.");
  } catch {
    if (!link) return;
    const field = $("manual");
    field.hidden = false;
    field.value = link;
    field.select();
    notice("Скопируйте выделенную ссылку.");
  }
});
click("qr", () => {
  if (!link) return;
  const qr = window.qrcode(0, "M");
  qr.addData(link);
  qr.make();
  const n = qr.getModuleCount(),
    canvas = $("canvas");
  canvas.width = canvas.height = (n + 8) * 8;
  const ctx = canvas.getContext("2d");
  ctx.fillStyle = "white";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#0c1428";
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
    button.disabled = $("cancel").disabled = true;
    try {
      const pin = $("check").value;
      if (withPass) await pass("confirm");
      else if (!pinOnly) await api("auth/confirm", { pin });
      $("check").value = "";
      if (!dialog.open || !account) return;
      await fn(pin);
      dialog.close();
    } catch (e) {
      $("problem").textContent = e.hint || "Не удалось подтвердить действие.";
    } finally {
      button.disabled = $("cancel").disabled = false;
    }
  }
  dialog.oncancel = (e) => {
    if ($("cancel").disabled) e.preventDefault();
  };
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
  if (!account || $("devicePanel").hidden) return;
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
const rotationPath = "subscriptions/rotate";
function rotationMessage(text, help = false) {
  $("rotation").textContent = text;
  $("rotationHelp").hidden = !help;
}
function suspendSetup(protectedAccess) {
  clearLink();
  $("subscription").hidden = true;
  $("stats").textContent = "";
  if ($("devicePanel")) {
    $("devicePanel").hidden = true;
    $("devices").replaceChildren();
  }
  if ($("rotate")) {
    $("rotate").hidden = true;
    $("refreshRotation").hidden = protectedAccess;
  }
  chatMode = context = undefined;
}
function pending(started) {
  const age = Math.max(0, Date.now() / 1000 - started) || 0;
  let delay = 3;
  let message = "Обновляем подписку. Проверяем синхронизацию серверов.";
  if (age >= 900) {
    delay = age >= 3600 ? 300 : 60;
    message = "Обновление подписки задерживается. Требуется проверка администратора.";
  } else if (age >= 120) {
    delay = 30;
    message = "Обновление продолжается в фоне. Новая ссылка появится в кабинете после завершения.";
  } else if (age >= 30) {
    delay = 10;
    message = "Обновление занимает больше времени, чем обычно. Можно закрыть страницу и вернуться позже.";
  }
  rotationMessage(message, age >= 900);
  clearTimeout(rotationTimer);
  rotationTimer = setTimeout(checkRotation, delay * 1000);
}
let checking = false;
async function checkRotation() {
  if (!account || checking) return;
  checking = true;
  clearTimeout(rotationTimer);
  try {
    const state = await api(rotationPath);
    if (!account) return;
    if (state.status === "pending") pending(state.started_at);
    else if (["idle", "complete"].includes(state.status)) await loadAccount(false, state.status === "complete");
    else throw new Error("unknown rotation status");
  } catch {
    if (!account) return;
    rotationMessage("Не удалось проверить статус. Повторим проверку через 30 секунд.", true);
    rotationTimer = setTimeout(checkRotation, 30000);
  } finally {
    checking = false;
  }
}
click("refreshRotation", checkRotation);
click("rotate", () =>
  confirmAccess(
    "Сохраните ID кабинета " + account +
      ". Старая ссылка и ключи перестанут работать. Другие сеансы завершатся. " +
      "Заново добавьте подписку в Happ или INCY на каждом устройстве после перевыпуска.",
    async () => {
      let state;
      try {
        state = await api(rotationPath, { acknowledge: true });
      } catch (e) {
        if (e.status && e.status < 500) throw e;
        // A lost response does not imply the server rejected the operation.
      }
      if (!account) return;
      suspendSetup(false);
      pending(state?.started_at);
      if (!state) {
        // Re-read the authoritative account before offering the old link again.
        try {
          if (await loadAccount(false))
            rotationMessage(
              "Перевыпуск временно недоступен. Если ваша ссылка попала к посторонним, " +
                "обратитесь в поддержку для экстренного отзыва доступа.",
              true,
            );
        } catch {
          await checkRotation();
        }
      } else if (state.status === "complete") await checkRotation();
    },
  ),
);
async function loadAccount(first = true, completed = false) {
  const data = await api("account");
  if (!first && !account) return;
  if (!routeID) {
    enter({ account: data.id });
    return;
  }
  if (data.id !== routeID) {
    clearPrivate();
    return;
  }
  account = data.id;
  clearTimeout(rotationTimer);
  clearLink();
  $("heading").textContent = "Кабинет " + account;
  $("private").hidden = false;
  $("login").hidden = $("sign").hidden = true;
  sessions().catch(displayError);
  if (first && $("keys")) passkeys().catch(displayError);
  if (data.protected || data.pending) {
    suspendSetup(data.protected);
    if (data.protected) {
      rotationMessage(
        "VPN-доступ заблокирован в целях безопасности. Для восстановления обратитесь в поддержку. " +
          "После восстановления заново добавьте подписку на устройствах.",
        true,
      );
      if (data.pending) return;
    } else {
      rotationMessage("Обновляем подписку. Проверяем синхронизацию серверов.");
      if (first) await checkRotation();
      else pending();
      return;
    }
  } else {
    rotationMessage(completed ? "Перевыпуск завершён. Добавьте новую подписку на всех устройствах." : "");
    if ($("rotate")) {
      $("refreshRotation").hidden = true;
      $("rotate").hidden = !data.rotation_enabled;
    }
    if ($("devicePanel")) {
      $("devicePanel").hidden = false;
      devices().catch(displayError);
    }
  }
  $("subscription").hidden = false;
  const used = data.upload + data.download;
  const status = data.protected
    ? "Защитная блокировка"
    : !data.enabled
      ? "Приостановлена"
      : data.expiry > 0 && data.expiry <= Date.now()
        ? "Срок истёк"
        : data.total > 0 && used >= data.total
          ? "Трафик исчерпан"
          : "Активна";
  $("status").textContent = status;
  $("status").classList.toggle("off", status !== "Активна");
  if (status === "Активна" && data.subId) {
    link = location.origin + base + "/" + data.subId;
    $("setup").hidden = false;
    updateApps();
  }
  $("inactive").hidden = !$("setup").hidden || data.protected;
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
  return !data.protected;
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
  click("rotationHelp", openChat);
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
