// Renders docs/images/connect-hangar-{dark,light}.png: the real settings page of the Hangar app
// with a server address entered and a passed connection test, which names the server version from
// Cargo.toml. Run it for every release; tools/check-versions.sh fails while the images show an
// older version (docs/images/connect-hangar.version).
//
//   node tools/screenshots/connect.mjs
//
// Needs Node, Edge or Chrome, and a checkout of https://github.com/feoren/hangar with its
// dependencies installed (pnpm install), next to this repository or at HANGAR_DIR. It only reads
// that checkout. Everything runs headless; temporary files go to target/screenshots.
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { pathToFileURL } from "node:url";

const HERE = import.meta.dirname;
const REPO = path.resolve(HERE, "../..");
const HANGAR = path.resolve(process.env.HANGAR_DIR ?? path.join(REPO, "../hangar"));
const WORK = path.join(REPO, "target/screenshots");
const IMAGES = path.join(REPO, "docs/images");
const HOST = "team.example.org";
const WINDOW = { width: 1296, height: 839 };
const SCALE = 2;
const MAX_BYTES = 400 * 1024;
// Behind the dialog's rounded corners: the page color of GitHub in each scheme.
const BACKDROP = { dark: "#0d1117", light: "#ffffff" };
const DIALOG_HEIGHT = 540;

const load = (file) => import(pathToFileURL(file).href);
const fromApp = createRequire(path.join(HANGAR, "package.json"));
const { findBrowser, launchBrowser, sleep, waitFor } = await load(
  path.join(HANGAR, "tools/readme-shots/browser.mjs"),
);
const { optimizePng, pngSize } = await load(path.join(HANGAR, "tools/readme-shots/png.mjs"));

/** ESM entry of a package installed in the app checkout. */
const loadPackage = (name) => {
  const root = path.join(HANGAR, "node_modules", name);
  const { exports } = fromApp(path.join(root, "package.json"));
  const main = exports["."] ?? exports;
  const file = typeof main === "string" ? main : (main.import ?? main.default);
  return load(path.join(root, typeof file === "string" ? file : file.default));
};

// Cargo.toml holds X.Y.Z+BUILD; the server reports X.Y.Z-BUILD.
const version = /^version = "(.+)"$/m
  .exec(readFileSync(path.join(REPO, "Cargo.toml"), "utf8"))[1]
  .replace("+", "-");
const appVersion = JSON.parse(
  readFileSync(path.join(HANGAR, "src-tauri/tauri.conf.json"), "utf8"),
).version;

const click = (selector, text) => `(() => {
  const target = [...document.querySelectorAll(${JSON.stringify(selector)})]
    .find((el) => (el.getAttribute("aria-label") ?? el.textContent).trim() === ${JSON.stringify(text)});
  target?.click();
  return target !== undefined;
})()`;

async function startVite() {
  const { createServer } = await loadPackage("vite");
  const { default: react } = await loadPackage("@vitejs/plugin-react");
  const server = await createServer({
    configFile: false,
    root: path.join(HANGAR, "tools/readme-shots"),
    plugins: [
      react(),
      {
        name: "connect-entry",
        transformIndexHtml: {
          order: "pre",
          handler: (html) =>
            html.replace("./entry.ts", `/@fs/${HERE.replaceAll("\\", "/")}/entry.ts`),
        },
      },
    ],
    resolve: { alias: { "@hangar": HANGAR.replaceAll("\\", "/") } },
    define: {
      __HANGAR_BUILD__: "null",
      __README_SHOTS_VERSION__: JSON.stringify(appVersion),
      __SERVER_VERSION__: JSON.stringify(version),
      __SERVER_HOST__: JSON.stringify(HOST),
    },
    cacheDir: path.join(WORK, "vite-cache"),
    logLevel: "warn",
    server: {
      host: "127.0.0.1",
      port: 0,
      hmr: false,
      watch: null,
      fs: { allow: [HANGAR, HERE] },
    },
  });
  await server.listen();
  return { server, url: `http://127.0.0.1:${server.httpServer.address().port}/` };
}

async function render(page, url, scheme) {
  await page.send("Emulation.setDeviceMetricsOverride", {
    ...WINDOW,
    deviceScaleFactor: SCALE,
    mobile: false,
  });
  await page.send("Emulation.setEmulatedMedia", {
    features: [
      { name: "prefers-color-scheme", value: scheme },
      { name: "prefers-reduced-motion", value: "reduce" },
    ],
  });
  await page.goto(url);
  await page.evaluate(`(() => {
    localStorage.clear();
    localStorage.setItem("hangar.settings", JSON.stringify({ language: "en", theme: "system" }));
    localStorage.setItem("hangar.lastSeenVersion", ${JSON.stringify(appVersion.split("+")[0])});
  })()`);
  await page.goto(url);

  const until = (expression, what) =>
    waitFor(() => page.evaluate(expression), { what, timeout: 40_000 });
  await until(click("button", "Settings"), "the settings button");
  await until(click(".settings-tab", "Account"), "the Account tab");
  await until(
    `(() => {
      const input = document.querySelector("#account-server");
      const section = input?.closest("details");
      if (section) section.open = true;
      return input?.value === "https://${HOST}/api/v1";
    })()`,
    "the server address",
  );
  await until(click("button", "Test connection"), "the connection test");
  await until(
    `document.querySelectorAll(".server-check-ok").length === 3 &&
      document.body.innerText.includes(${JSON.stringify(`version ${version}`)})`,
    "three passed checks naming the server version",
  );
  await page.evaluate("document.fonts.ready.then(() => document.activeElement?.blur())");
  await page.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: 2, y: 2 });
  await sleep(800);

  const clip = await page.evaluate(`(() => {
    // Only the dialog, without the empty space below its content.
    const style = document.createElement("style");
    style.textContent = \`
      * { visibility: hidden; }
      .settings, .settings *:not(.sr-only) { visibility: visible; }
      html, body { background: ${BACKDROP[scheme]} !important; }
      *:has(> .settings), .settings::backdrop { background: ${BACKDROP[scheme]} !important; }
      .settings { height: ${DIALOG_HEIGHT}px !important; box-shadow: none !important; }\`;
    document.head.append(style);
    const box = document.querySelector("#settings-title").closest(".settings").getBoundingClientRect();
    return { x: box.x, y: box.y, width: box.width, height: box.height };
  })()`);
  const shot = await page.send("Page.captureScreenshot", {
    format: "png",
    clip: { ...clip, scale: 1 },
  });
  return optimizePng(Buffer.from(shot.data, "base64"));
}

rmSync(WORK, { recursive: true, force: true });
mkdirSync(WORK, { recursive: true });
let vite;
let page;
try {
  vite = await startVite();
  page = await launchBrowser(findBrowser(), path.join(WORK, "profile"));
  const images = [];
  for (const scheme of ["dark", "light"]) {
    const png = await render(page, vite.url, scheme);
    if (png.length > MAX_BYTES) throw new Error(`${scheme}: ${png.length} bytes, too large`);
    images.push([`connect-hangar-${scheme}.png`, png]);
  }
  // Written only once both are done, so that the images and the version always belong together.
  for (const [name, png] of images) {
    writeFileSync(path.join(IMAGES, name), png);
    const { width, height } = pngSize(png);
    console.log(`docs/images/${name}: ${width} x ${height}, ${Math.round(png.length / 1024)} KB`);
  }
  writeFileSync(path.join(IMAGES, "connect-hangar.version"), `${version}\n`);
} catch (error) {
  if (page) {
    const failed = path.join(REPO, "target/screenshots-failed.png");
    await page.screenshot().then((png) => writeFileSync(failed, png), () => undefined);
    console.error(`The page as it stood: ${failed}\n${page.logs.slice(-15).join("\n")}`);
  }
  console.error(error);
  process.exitCode = 1;
} finally {
  await page?.close().catch(() => undefined);
  await vite?.server.close().catch(() => undefined);
  rmSync(WORK, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
}
