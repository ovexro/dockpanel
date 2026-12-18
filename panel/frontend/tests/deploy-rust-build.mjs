// Run with Playwright available on NODE_PATH: node tests/deploy-rust-build.mjs <vite-out-dir>
// Only the HTTP boundary is faked. Exercise the built React app, including its router and API client.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const { chromium } = createRequire(import.meta.url)("playwright");
const dist = resolve(process.argv[2] || "dist");
const origin = "https://panel.test";
const site = "/api/sites/fixture";
const deploy = `${site}/deploy`;
const browser = await chromium.launch({ headless: true, executablePath: process.env.PW_EXECUTABLE });
try {
  const page = await browser.newPage({ serviceWorkers: "block" });
  page.setDefaultTimeout(4000);
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  page.on("console", msg => { if (msg.type() === "error") errors.push(msg.text()); });
  let runtime = "rust";
  let config = {
    site_id: "fixture", repo_url: "https://git.test/app.git", branch: "main",
    deploy_script: "", script_as_root: false, atomic_deploy: false, keep_releases: 5, auto_deploy: false,
  };
  const writes = [];
  await page.route("**/*", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (url.origin !== origin) return route.abort();
    if (request.resourceType() === "eventsource") return route.fulfill({ status: 204 });
    if (path === "/sites/fixture/deploy") return route.fulfill({ path: `${dist}/index.html` });
    if (/^\/(assets\/[\w.-]+|theme-init\.js|favicon\.svg)$/.test(path)) return route.fulfill({ path: dist + path });
    if (request.method() !== "GET") {
      writes.push([request.method(), path, request.postDataJSON()]);
      if (path === deploy && request.method() === "PUT") config = { ...config, ...request.postDataJSON() };
      return route.fulfill({ json: path === deploy ? config : {} });
    }
    const data = {
      "/api/auth/me": { id: "user", role: "admin", email: "admin@panel.test" },
      "/api/servers": [], [site]: { domain: "app.test", runtime, app_command: "./app serve" },
      [deploy]: config, [`${deploy}/logs`]: [], [`${deploy}/releases`]: [],
    };
    return route.fulfill({ json: data[path] ?? {} });
  });
  const checkbox = name => page.getByRole("checkbox", { name });
  const button = name => page.getByRole("button", { name, exact: true });
  const build = checkbox("Build Rust on server");
  const atomic = checkbox("Zero-Downtime Deploy");
  const binary = page.getByRole("textbox", { name: /Cargo binary/ });
  await page.goto(`${origin}/sites/fixture/deploy`);
  await page.getByText("app.test", { exact: true }).first().waitFor();
  assert.equal(await build.isChecked(), false);
  await page.getByLabel("Branch", { exact: true }).fill("production");
  await checkbox(/Auto-deploy/).check();
  await page.keyboard.press("Tab");
  assert.ok(await build.evaluate(el => el === document.activeElement));
  await page.keyboard.press("Space");
  assert.ok(await atomic.isChecked() && await atomic.isDisabled());
  assert.equal(await page.getByPlaceholder(".dockpanel/deploy.sh").count(), 0);
  await page.keyboard.press("Tab");
  assert.ok(await binary.evaluate(el => el === document.activeElement));
  await binary.fill("../web-server");
  assert.ok(await button("Update Config").isDisabled());
  assert.equal(await binary.getAttribute("aria-invalid"), "true");
  await binary.fill("  web-server  ");
  await button("Update Config").click();
  await page.getByText("Deploy configuration saved.").waitFor();
  assert.deepEqual(writes.shift(), ["PUT", deploy, {
    repo_url: "https://git.test/app.git", branch: "production", auto_deploy: true, keep_releases: 5,
    rust_build: true, rust_bin: "web-server", atomic_deploy: true, script_as_root: false,
  }]);
  // An unavailable site lookup must not let an ordinary save turn off a saved build.
  runtime = null;
  await page.reload();
  await page.getByText("app.test", { exact: true }).first().waitFor();
  assert.ok(await button("Update Config").isDisabled());
  runtime = "rust";
  await page.reload();
  assert.equal(await binary.inputValue(), "web-server");
  await binary.fill("unsaved-edit");
  await button("Deploy Now").click();
  await page.getByText("Deployment completed.").waitFor();
  await page.waitForFunction(() => document.getElementById("rust-bin")?.value === "web-server");
  assert.deepEqual(writes, [["POST", `${deploy}/trigger`, null]]);
  writes.length = 0;

  // Do not silently drop a saved deploy script (or resurrect its root permission).
  await build.uncheck();
  const script = page.getByPlaceholder(".dockpanel/deploy.sh");
  const root = checkbox(/Run as root/);
  await script.fill("deploy.sh");
  assert.ok(await build.isDisabled());
  await root.check();
  await script.clear();
  assert.ok(await build.isDisabled());
  await root.uncheck();
  await build.check();
  await binary.clear();
  assert.equal(await binary.getAttribute("placeholder"), "app");
  await button("Update Config").click();
  await page.getByText("Deploy configuration saved.").waitFor();
  assert.equal(writes.shift()[2].rust_bin, null);
  await build.uncheck();
  assert.ok(await atomic.isEnabled());
  await button("Update Config").click();
  await page.getByText("Deploy configuration saved.").waitFor();
  assert.equal(writes.shift()[2].rust_build, false);

  runtime = "node";
  await page.reload();
  await page.getByText("app.test", { exact: true }).first().waitFor();
  assert.equal(await build.count(), 0);
  await script.fill("deploy.sh");
  await root.check();
  await button("Update Config").click();
  await page.getByText("Deploy configuration saved.").waitFor();
  const payload = writes.shift()[2];
  assert.equal(payload.deploy_script, "deploy.sh");
  assert.equal(payload.script_as_root, true);
  assert.ok(!("rust_build" in payload) && !("rust_bin" in payload));
  assert.deepEqual(errors, []);
  console.log("PASS: Rust opt-in, keyboard, atomic lock, branch, target validation, reload, saved deploy, script exclusion and non-Rust config");
} finally {
  await browser.close();
}
