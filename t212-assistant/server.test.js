const assert = require("node:assert/strict");

const serverModulePath = require.resolve("./server.js");
const originalEnv = { ...process.env };

let serverModule;
let server;
let baseUrl;
const failures = [];

function applyTestEnv() {
  process.env.OPENAI_API_KEY = "test-openai-key";
  process.env.OPENAI_MODEL = "gpt-4.1-mini";
  process.env.T212_ENV = "demo";
  process.env.T212_API_KEY_INVEST = "test-invest-key";
  process.env.T212_API_SECRET_INVEST = "test-invest-secret";
  process.env.REQUIRE_APP_AUTH = "true";
  process.env.APP_AUTH_USER = "assistant";
  process.env.APP_AUTH_TOKEN = "test-app-token";
  process.env.HOST = "127.0.0.1";
  process.env.PORT = "0";
  process.env.CHAT_RATE_LIMIT_WINDOW_MS = "60000";
  process.env.MAX_CHAT_REQUESTS_PER_WINDOW = "2";
  process.env.EXECUTION_RATE_LIMIT_WINDOW_MS = "60000";
  process.env.MAX_EXECUTION_REQUESTS_PER_WINDOW = "1";
}

function restoreEnv() {
  for (const key of Object.keys(process.env)) {
    if (!(key in originalEnv)) delete process.env[key];
  }
  for (const [key, value] of Object.entries(originalEnv)) {
    process.env[key] = value;
  }
}

function loadFreshServerModule() {
  delete require.cache[serverModulePath];
  return require(serverModulePath);
}

function basicAuthHeader(user, password) {
  return `Basic ${Buffer.from(`${user}:${password}`).toString("base64")}`;
}

async function closeServer(instance) {
  await new Promise((resolve, reject) => {
    instance.close((err) => (err ? reject(err) : resolve()));
  });
}

async function runTest(name, fn) {
  try {
    await fn();
    console.log(`PASS ${name}`);
  } catch (err) {
    failures.push({ name, err });
    console.error(`FAIL ${name}`);
    console.error(err);
  }
}

async function main() {
  applyTestEnv();
  serverModule = loadFreshServerModule();
  server = serverModule.startServer({ port: 0, host: "127.0.0.1" });

  await new Promise((resolve, reject) => {
    server.once("listening", resolve);
    server.once("error", reject);
  });

  const address = server.address();
  baseUrl = `http://127.0.0.1:${address.port}`;

  await runTest("health stays minimal without auth", async () => {
    const response = await fetch(`${baseUrl}/health`);
    assert.equal(response.status, 200);

    const body = await response.json();
    assert.equal(body.ok, true);
    assert.equal(body.authRequired, true);
    assert.equal("env" in body, false);
    assert.equal("analysisProviders" in body, false);
  });

  await runTest("chat requires authentication", async () => {
    const response = await fetch(`${baseUrl}/chat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message: "What is my balance?" })
    });

    assert.equal(response.status, 401);
    assert.match(response.headers.get("www-authenticate") || "", /Basic/i);
  });

  await runTest("authenticated home page includes hardened headers", async () => {
    const response = await fetch(`${baseUrl}/`, {
      headers: {
        Authorization: basicAuthHeader("assistant", "test-app-token")
      }
    });

    assert.equal(response.status, 200);
    assert.match(response.headers.get("content-security-policy") || "", /default-src 'self'/);
    assert.equal(response.headers.get("x-frame-options"), "DENY");
    assert.match(response.headers.get("cache-control") || "", /no-store/);

    const html = await response.text();
    assert.match(html, /Trading 212 Demo Assistant/);
  });

  await runTest("chat rejects non-json content types", async () => {
    const response = await fetch(`${baseUrl}/chat`, {
      method: "POST",
      headers: {
        Authorization: "Bearer test-app-token",
        "Content-Type": "text/plain"
      },
      body: "hello"
    });

    assert.equal(response.status, 415);
    const body = await response.json();
    assert.match(body.error, /application\/json/i);
  });

  await runTest("chat rate limiting triggers before expensive processing", async () => {
    const headers = {
      Authorization: "Bearer test-app-token",
      "Content-Type": "application/json"
    };

    const first = await fetch(`${baseUrl}/chat`, {
      method: "POST",
      headers,
      body: JSON.stringify({ message: "" })
    });
    assert.equal(first.status, 400);

    const second = await fetch(`${baseUrl}/chat`, {
      method: "POST",
      headers,
      body: JSON.stringify({ message: "" })
    });
    assert.equal(second.status, 400);

    const third = await fetch(`${baseUrl}/chat`, {
      method: "POST",
      headers,
      body: JSON.stringify({ message: "" })
    });
    assert.equal(third.status, 429);
  });

  await runTest("tool validation blocks unsafe trading arguments", async () => {
    const badOrder = serverModule.validateToolArgs("place_market_order", {
      ticker: "../../AAPL_US_EQ",
      quantity: 0
    });
    assert.equal(badOrder.ok, false);

    const badCancel = serverModule.validateToolArgs("cancel_order", {
      orderId: "../1234"
    });
    assert.equal(badCancel.ok, false);

    const goodOrder = serverModule.validateToolArgs("place_market_order", {
      ticker: "PLTR_US_EQ",
      quantity: 1
    });
    assert.deepEqual(goodOrder, {
      ok: true,
      args: { ticker: "PLTR_US_EQ", quantity: 1 }
    });
  });
}

main()
  .catch((err) => {
    failures.push({ name: "test bootstrap", err });
    console.error(err);
  })
  .finally(async () => {
    try {
      if (server) await closeServer(server);
    } finally {
      restoreEnv();
      delete require.cache[serverModulePath];
      if (failures.length > 0) {
        console.error(`\n${failures.length} test(s) failed.`);
        process.exitCode = 1;
      } else {
        console.log("\nAll tests passed.");
      }
    }
  });
