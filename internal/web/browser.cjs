const assert = require("node:assert/strict");
const { chromium } = require("playwright");

(async () => {
  const base = process.argv[2];
  const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_PATH });
  try {
    for (const width of [375, 1280]) {
      const page = await browser.newPage({ viewport: { width, height: 840 }, colorScheme: width === 375 ? "light" : "dark" });
      page.setDefaultTimeout(4000);
      const errors = [],
        reqs = [];
      page.on("pageerror", (e) => errors.push(e.message));
      await page.route("**/*", (route) => {
        const url = new URL(route.request().url());
        if (url.origin !== base) {
          errors.push(url.origin);
          return route.abort();
        }
        reqs.push(url.pathname);
        return route.continue();
      });
      await page.goto(base + "/sub/example");
      assert(!reqs.includes("/api/devices"));
      assert(!reqs.includes("/api/account"));
      assert.equal(await page.textContent("#slots"), "2 из 3");
      assert.equal(await page.getAttribute("#add", "href"), "happ://add/" + base + "/sub/example");
      assert(await page.isHidden("#devicePanel"));
      assert(await page.isVisible("#transfer"));
      await page.evaluate(() => document.fonts.ready);
      assert(reqs.includes("/assets/manrope-cyrillic-wght-normal.woff2"));
      assert.equal(await page.locator(".pass").evaluate(el => getComputedStyle(el).backgroundColor), "rgb(32, 72, 214)");
      await page.selectOption("#os", "mac");
      assert.equal(await page.textContent("#installLabel"), "App Store");
      assert((await page.getAttribute("#variants a", "href")).endsWith(".dmg"));
      await page.selectOption("#app", "Shadowrocket");
      assert(await page.isHidden("#steps"));
      assert.equal(await page.getAttribute("#add", "href"), null);
      await page.selectOption("#os", "android");
      assert.equal(await page.inputValue("#app"), "Happ");
      await page.selectOption("#app", "INCY");
      assert.equal(await page.textContent("#installLabel"), "Google Play");
      assert.equal(await page.getAttribute("#add", "href"), "incy://add/" + base + "/sub/example");
      await page.click("#qr");
      await page.waitForSelector("#modal[open]");
      await page.click("#modal button");
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await page.click("#help");
      await page.waitForSelector("#history p");
      await page.fill("#message", "Нужна помощь");
      await page.click("#send button");
      await page.getByText("Вы — Нужна помощь").waitFor();
      await page.click("#sign");
      await page.fill("#pin", "632578");
      const login = page.waitForRequest(base + "/api/auth/login");
      await page.click("#signin button:first-of-type");
      assert.deepEqual((await login).postDataJSON(), { key: "example", pin: "632578", trust: false });
      await page.waitForURL(base + "/account/XXXX-XXXX-XXXX");
      await page.getByText("Test Device").waitFor();
      assert.equal(await page.textContent("#slots"), "1 из 3");
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      const id = "XXXX-XXXX-XXXX";
      const entitled = { id, upload: 300, download: 800, total: 90000, enabled: true, limitHWID: 3, rotation_enabled: true };
      let data = { ...entitled, subId: "example" };
      let status = "idle", unavailable = true, started = Math.floor(Date.now() / 1000);
      const posts = [];
      await page.route(base + "/api/account", (route) => route.fulfill({ json: data }));
      await page.route(base + "/api/subscriptions/rotate", (route) => {
        if (route.request().method() === "POST") {
          posts.push(route.request().postDataJSON());
          if (unavailable) return route.fulfill({ status: 503 });
          status = "pending";
          data = { id, pending: true, rotation_enabled: true };
        }
        return route.fulfill({ json: { status, started_at: started } });
      });
      const confirmWithPin = async () => {
        await page.click("#rotate");
        await page.fill("#check", "632578");
        const confirm = page.waitForRequest(base + "/api/auth/confirm");
        await page.click("#verify button:first-of-type");
        assert.deepEqual((await confirm).postDataJSON(), { pin: "632578" });
      };
      const assertNoLink = async () => {
        assert(await page.isHidden("#setup"));
        assert(await page.isHidden("#transfer"));
        assert(await page.isHidden("#rotate"));
        assert.equal(await page.getAttribute("#add", "href"), null);
        assert.equal(await page.inputValue("#manual"), "");
        assert.equal(await page.locator("#canvas").evaluate((el) => el.width), 0);
      };
      await page.click("#rotate");
      assert((await page.textContent("#hint")).includes(id));
      await page.click("#cancel");
      assert.deepEqual(posts, []);
      await confirmWithPin();
      await page.getByText("для экстренного отзыва", { exact: false }).waitFor();
      assert(await page.isVisible("#rotationHelp"));
      assert(await page.isVisible("#setup"));
      unavailable = false;
      await page.click("#qr");
      await page.click("#modal button");
      await confirmWithPin();
      await page.getByText("Обновляем подписку.", { exact: false }).waitFor();
      assert.deepEqual(posts, [{ acknowledge: true }, { acknowledge: true }]);
      await assertNoLink();
      started -= 40;
      await page.reload();
      await page.getByText("закрыть страницу", { exact: false }).waitFor();
      await assertNoLink();
      started -= 120;
      await page.click("#refreshRotation");
      await page.getByText("в фоне", { exact: false }).waitFor();
      started -= 900;
      await page.click("#refreshRotation");
      await page.getByText("проверка администратора", { exact: false }).waitFor();
      assert(await page.isVisible("#rotationHelp"));
      status = "complete";
      data = { ...entitled, subId: "new-key" };
      await page.click("#refreshRotation");
      await page.getByText("Перевыпуск завершён.", { exact: false }).waitFor();
      assert.equal(await page.getAttribute("#add", "href"), "happ://add/" + base + "/sub/new-key");
      assert.equal(posts.length, 2);
      // Perform a second confirmation with Chromium's software authenticator.
      const cdp = await page.context().newCDPSession(page);
      await cdp.send("WebAuthn.enable");
      const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
        options: {
          protocol: "ctap2", transport: "internal", hasResidentKey: true,
          hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
        },
      });
      const credentialID = await page.evaluate(async () => {
        const created = await navigator.credentials.create({ publicKey: {
          rp: { id: location.hostname, name: "Test" },
          user: { id: new Uint8Array([5, 6, 7]), name: "Test", displayName: "Test" },
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          authenticatorSelection: { residentKey: "required", userVerification: "required" },
        } });
        return created.id;
      });
      let passConfirmed = false;
      await page.route(base + "/api/passkeys/confirm/begin", (route) =>
        route.fulfill({ json: { ticket: "ticket", publicKey: {
          challenge: Buffer.alloc(32, 7).toString("base64url"), userVerification: "required",
        } } }),
      );
      await page.route(base + "/api/passkeys/confirm/finish", (route) => {
        const body = route.request().postDataJSON();
        passConfirmed = body.ticket === "ticket" && body.credential.id === credentialID && !!body.credential.response.signature;
        return route.fulfill({ json: { ok: true, account: id } });
      });
      await page.click("#rotate");
      await page.click("#confirmPass");
      await page.getByText("проверка администратора", { exact: false }).waitFor();
      assert.equal(passConfirmed, true);
      assert.equal(posts.length, 3);
      await assertNoLink();
      await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
      data = { id, protected: true, pending: true, rotation_enabled: true };
      await page.reload();
      await page.getByText("VPN-доступ заблокирован", { exact: false }).waitFor();
      await assertNoLink();
      assert(await page.isHidden("#devicePanel"));
      assert(await page.isHidden("#refreshRotation"));
      assert(await page.isVisible("#logout"));
      assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      data = { ...entitled, enabled: false, protected: true, pending: false };
      await page.reload();
      await page.getByText("Защитная блокировка", { exact: true }).waitFor();
      await assertNoLink();
      assert(await page.isVisible("#stats"));
      await page.click("#rotationHelp");
      await page.waitForSelector("#history p");
      data = { ...entitled, rotation_enabled: false, subId: "new-key" };
      await page.reload();
      await page.getByText("Test Device").waitFor();
      assert(await page.isHidden("#rotate"));
      await page.route(base + "/api/auth/sessions", (route) => route.fulfill({ status: 403 }));
      await page.evaluate(() => window.dispatchEvent(new Event("focus")));
      await page.waitForSelector("#login");
      assert.equal(await page.textContent("#devices"), "");
      assert.equal(await page.getAttribute("#add", "href"), null);
      assert.deepEqual(errors, []);
      await page.close();
    }
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
