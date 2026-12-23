import assert from "node:assert/strict";
import { createServer, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, test } from "node:test";
import { ApiError, type ApiErrorKind, Client, normalizeBackendUrl } from "../src/client";
import { Connection } from "../src/connection";

const scan = { scan_id: "s1", files_scanned: 1, findings: [], errors: [], score: 100, grade: "A" };
const snippet = { code: "x = 1", language: "python", filename: "app.py", report: false } as const;

let server: Server;
let url = "";
let lastBody = "";
let reply: (response: ServerResponse) => void = () => {};

const send = (status: number, body: string) => (response: ServerResponse) => response.writeHead(status).end(body);

before(async () => {
  server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      lastBody = Buffer.concat(chunks).toString();
      reply(response);
    });
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

after(() => {
  server.closeAllConnections();
  server.close();
});

const failsWith = (kind: ApiErrorKind, message?: string) => (error: unknown) =>
  error instanceof ApiError && error.kind === kind && (message === undefined || error.message === message);

test("a normal answer is returned and the request is JSON", async () => {
  reply = send(200, JSON.stringify(scan));
  assert.deepEqual(await new Client(url).scanSnippet(snippet), scan);
  assert.deepEqual(JSON.parse(lastBody), snippet);
});

test("files are uploaded with their relative path as file name", async () => {
  reply = send(200, JSON.stringify(scan));
  await new Client(url).scanFiles([{ name: "src/app.py", content: Buffer.from("x = 1") }], "demo");
  assert.match(lastBody, /name="files"; filename="src\/app\.py"/);
  assert.match(lastBody, /name="language"\r\n\r\nauto/);
  assert.match(lastBody, /name="project"\r\n\r\ndemo/);
});

test("a 4xx answer gives the detail text and the status", async () => {
  reply = send(422, '{"detail":"The file is too large."}');
  await assert.rejects(new Client(url).scanSnippet(snippet), (error: ApiError) => {
    assert.equal(error.status, 422);
    return failsWith("http", "The file is too large.")(error);
  });
});

test("an error without detail names the status", async () => {
  reply = send(500, "oops");
  await assert.rejects(new Client(url).report("s1"), failsWith("http", "The backend answered with HTTP 500."));
});

test("an answer that is not JSON or not a scan result is refused", async () => {
  reply = send(200, "<html>hello</html>");
  await assert.rejects(new Client(url).scanSnippet(snippet), failsWith("badAnswer"));
  reply = send(200, "{}");
  await assert.rejects(new Client(url).scanSnippet(snippet), failsWith("badAnswer"));
  assert.equal(await new Client(url).isHealthy(), false);
});

test("a healthy backend is recognised", async () => {
  reply = send(200, '{"status":"ok","tool":"Codibis"}');
  assert.equal(await new Client(url).isHealthy(), true);
});

test("redirects are not followed", async () => {
  reply = (response) => response.writeHead(307, { Location: "http://127.0.0.1:9/" }).end();
  await assert.rejects(new Client(url).scanSnippet(snippet), ApiError);
});

test("a slow backend times out", async () => {
  reply = () => {};
  await assert.rejects(new Client(url).scanSnippet(snippet, undefined, 100), failsWith("timeout"));
});

test("a cancelled request is not reported as offline", async () => {
  reply = () => {};
  const request = new AbortController();
  setTimeout(() => request.abort(), 50);
  await assert.rejects(new Client(url).scanSnippet(snippet, request.signal), failsWith("cancelled"));
});

test("a refused connection means offline", async () => {
  const closed = createServer();
  await new Promise<void>((done) => closed.listen(0, "127.0.0.1", done));
  const { port } = closed.address() as AddressInfo;
  await new Promise((done) => closed.close(done));
  const client = new Client(`http://127.0.0.1:${port}`);
  await assert.rejects(client.scanSnippet(snippet), failsWith("offline"));
  assert.equal(await client.isHealthy(), false);
});

test("only plain http and https addresses are accepted", () => {
  assert.equal(normalizeBackendUrl(" http://127.0.0.1:8000/ "), "http://127.0.0.1:8000");
  assert.equal(normalizeBackendUrl("https://host/lens/"), "https://host/lens");
  for (const bad of ["file:///etc/passwd", "javascript:alert(1)", "127.0.0.1:8000", "http://a:b@host", ""]) {
    assert.equal(normalizeBackendUrl(bad), undefined, bad);
  }
});

test("the loss is reported once per outage and recovery is noticed by itself", async () => {
  let healthy = false;
  let lost = 0;
  let restored: () => void = () => {};
  const back = new Promise<void>((done) => (restored = done));
  const connection = new Connection(async () => healthy, { lost: () => lost++, restored: () => restored() }, 10);
  connection.failed();
  connection.failed();
  assert.equal(lost, 1);
  healthy = true;
  await back;
  assert.equal(connection.isOffline, false);
  connection.failed();
  assert.equal(lost, 2);
  connection.reset();
});
