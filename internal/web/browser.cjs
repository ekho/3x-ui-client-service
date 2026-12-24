const assert = require("node:assert/strict");
const { chromium } = require("playwright");

(async () => {
  const base = process.argv[2];
  const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_PATH });
  try {
    for (const width of [375, 1280]) {
      const page = await browser.newPage({ viewport: { width, height: 840 } });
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
      await page.click("#incy");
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
      await page.route(base + "/api/auth/sessions", (route) => route.fulfill({ status: 403 }));
      await page.evaluate(() => window.dispatchEvent(new Event("focus")));
      await page.waitForSelector("#login");
      assert.equal(await page.textContent("#devices"), "");
      assert.equal(await page.getAttribute("#add", "href"), null);
      await page.route(base + "/api/auth/sessions", (route) =>
        route.fulfill({ json: { account: "XXXX-XXXX-XXXX", sessions: [] } }),
      );
      await page.route(base + "/api/account", (route) => route.fulfill({ status: 409 }));
      await page.reload();
      await page.getByText("Обновляем подписку.", { exact: false }).waitFor();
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
