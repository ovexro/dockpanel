'use strict';

// Runs index.js as Actions would, against a local server that fakes both
// GitHub's OIDC token endpoint and the DockPanel API.

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const ACTION = path.join(__dirname, '..', 'index.js');
const DEPLOY_ID = '11111111-2222-3333-4444-555555555555';
const RUN_ID = '99999999-8888-7777-6666-555555555555';
const SHA = 'abcdef0123456789abcdef0123456789abcdef01';

function startServer(handler) {
  const state = { tokens: 0, audiences: [], panelAuth: [], requests: [] };
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    state.requests.push(`${req.method} ${url.pathname}`);
    const send = (status, body, type = 'application/json') => {
      res.writeHead(status, { 'content-type': type });
      res.end(typeof body === 'string' ? body : JSON.stringify(body));
    };
    if (url.pathname === '/token') {
      if (req.headers.authorization !== 'bearer request-token') return send(401, { message: 'bad request token' });
      state.tokens++;
      state.audiences.push(url.searchParams.get('audience'));
      return send(200, { value: `jwt-${state.tokens}` });
    }
    state.panelAuth.push(req.headers.authorization);
    return handler(req, url, send, state);
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({ server, state, base: `http://127.0.0.1:${port}` });
    });
  });
}

function runAction(base, extraEnv = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dockpanel-action-'));
  const outputFile = path.join(dir, 'output');
  const summaryFile = path.join(dir, 'summary');
  fs.writeFileSync(outputFile, '');
  fs.writeFileSync(summaryFile, '');
  const env = {
    PATH: process.env.PATH,
    'INPUT_PANEL-URL': `${base}/`,
    'INPUT_DEPLOY-ID': DEPLOY_ID,
    INPUT_AUDIENCE: '',
    INPUT_WAIT: 'true',
    INPUT_TIMEOUT: '10',
    'INPUT_POLL-INTERVAL': '0.05',
    ACTIONS_ID_TOKEN_REQUEST_URL: `${base}/token?api-version=2.0`,
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'request-token',
    GITHUB_OUTPUT: outputFile,
    GITHUB_STEP_SUMMARY: summaryFile,
    GITHUB_SHA: SHA,
    ...extraEnv,
  };
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [ACTION], { env });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d));
    child.stderr.on('data', (d) => (stderr += d));
    child.on('close', (code) => {
      resolve({
        code,
        stdout,
        stderr,
        outputs: parseOutputs(fs.readFileSync(outputFile, 'utf8')),
        summary: fs.readFileSync(summaryFile, 'utf8'),
      });
      fs.rmSync(dir, { recursive: true, force: true });
    });
  });
}

function parseOutputs(text) {
  const out = {};
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^([^<]+)<<(.+)$/);
    if (!m) continue;
    const value = [];
    for (i++; i < lines.length && lines[i] !== m[2]; i++) value.push(lines[i]);
    out[m[1]] = value.join('\n');
  }
  return out;
}

const deployPath = `/api/oidc/github/git-deploys/${DEPLOY_ID}/deploy`;
const statusPath = `/api/oidc/github/git-deploys/${DEPLOY_ID}/deploys/${RUN_ID}`;

function accepted(send) {
  send(202, {
    deploy_id: RUN_ID,
    name: 'my-app',
    branch: 'main',
    status_url: statusPath,
    message: 'Deployment started',
  });
}

test('success path: triggers, follows steps, writes outputs and summary', async (t) => {
  let polls = 0;
  const { server, state, base } = await startServer((req, url, send) => {
    if (req.method === 'POST' && url.pathname === deployPath) return accepted(send);
    if (req.method === 'GET' && url.pathname === statusPath) {
      polls++;
      const steps = [
        { step: 'clone', label: 'Cloning repository', status: 'in_progress' },
        { step: 'clone', label: 'Cloning repository', status: 'done' },
      ];
      if (polls >= 2) steps.push({ step: 'build', label: 'Building image', status: 'in_progress' });
      if (polls >= 3) {
        steps.push({ step: 'build', label: 'Building image', status: 'done' });
        steps.push({ step: 'complete', label: 'Deployed', status: 'done' });
      }
      return send(200, {
        deploy_id: RUN_ID,
        state: polls >= 3 ? 'succeeded' : 'running',
        steps,
        commit: polls >= 3 ? SHA : null,
        commit_message: polls >= 3 ? 'ship it' : null,
      });
    }
    return send(404, { error: 'not found' });
  });
  t.after(() => server.close());

  const r = await runAction(base);
  assert.equal(r.code, 0, r.stdout + r.stderr);
  assert.equal(r.outputs['deploy-id'], RUN_ID);
  assert.equal(r.outputs.state, 'succeeded');
  assert.equal(r.outputs.commit, SHA);

  // Default audience is the panel origin, without a trailing slash.
  assert.ok(state.audiences.every((a) => a === base), state.audiences.join(','));
  // A fresh token for every panel call.
  assert.equal(state.tokens, state.panelAuth.length);
  assert.equal(new Set(state.panelAuth).size, state.panelAuth.length);
  assert.ok(state.panelAuth.every((h) => /^Bearer jwt-\d+$/.test(h)));
  assert.match(r.stdout, /::add-mask::jwt-1/);

  // Each step change printed once.
  assert.equal(r.stdout.split('✓ Cloning repository').length - 1, 1);
  assert.equal(r.stdout.split('… Building image').length - 1, 1);
  assert.match(r.stdout, /✓ Building image/);
  assert.doesNotMatch(r.stdout, /::warning::/);

  assert.match(r.summary, /DockPanel deploy: succeeded/);
  assert.match(r.summary, /my-app/);
  assert.match(r.summary, new RegExp(RUN_ID));
});

test('403 from the panel fails with the server message', async (t) => {
  const { server, state, base } = await startServer((req, url, send) => {
    if (req.method === 'POST' && url.pathname === deployPath) {
      return send(403, { error: "Rejected: ref 'refs/heads/dev' is not allowed" });
    }
    return send(404, { error: 'not found' });
  });
  t.after(() => server.close());

  const r = await runAction(base, { INPUT_AUDIENCE: 'dockpanel-prod' });
  assert.equal(r.code, 1);
  assert.match(r.stdout, /::error::Deploy request failed \(HTTP 403\): Rejected: ref 'refs\/heads\/dev' is not allowed/);
  assert.deepEqual(state.audiences, ['dockpanel-prod']);
  assert.equal(state.requests.filter((x) => x.startsWith('POST')).length, 1, 'no retry on 403');
});

test('failed deploy exits 1, names the failing step and warns on commit mismatch', async (t) => {
  const { server, base } = await startServer((req, url, send) => {
    if (req.method === 'POST' && url.pathname === deployPath) return accepted(send);
    if (req.method === 'GET' && url.pathname === statusPath) {
      return send(200, {
        deploy_id: RUN_ID,
        state: 'failed',
        steps: [
          { step: 'clone', label: 'Cloning repository', status: 'done' },
          { step: 'build', label: 'Build', status: 'error' },
          { step: 'complete', label: 'Deploy failed', status: 'error' },
        ],
        commit: '0000000000000000000000000000000000000000',
        commit_message: 'other',
      });
    }
    return send(404, { error: 'not found' });
  });
  t.after(() => server.close());

  const r = await runAction(base);
  assert.equal(r.code, 1);
  assert.equal(r.outputs.state, 'failed');
  assert.match(r.stdout, /✗ Build/);
  assert.match(r.stdout, /::error::Deployment failed at "Build"/);
  assert.match(r.stdout, /::warning::DockPanel deployed 000000000000, not this workflow's commit/);
  assert.match(r.summary, /DockPanel deploy: failed/);
});

test('missing id-token permission fails with a clear message', async () => {
  const r = await runAction('http://127.0.0.1:9', {
    ACTIONS_ID_TOKEN_REQUEST_URL: '',
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: '',
  });
  assert.equal(r.code, 1);
  assert.match(r.stdout, /::error::.*permissions: id-token: write/);
});

test('retries once on 502, and does not loop on 409', async (t) => {
  let posts = 0;
  const keys = [];
  const { server, base } = await startServer((req, url, send) => {
    if (req.method === 'POST' && url.pathname === deployPath) {
      posts++;
      keys.push(req.headers['idempotency-key']);
      if (posts === 1) return send(502, '<html>Bad gateway</html>', 'text/html');
      return send(409, { error: 'Deploy already in progress' });
    }
    return send(404, { error: 'not found' });
  });
  t.after(() => server.close());

  const r = await runAction(base);
  assert.equal(r.code, 1);
  assert.equal(posts, 2);
  assert.ok(keys[0]);
  assert.equal(keys[0], keys[1], 'the retry carries the same idempotency key');
  assert.match(r.stdout, /::warning::Panel answered HTTP 502 \(<html>Bad gateway<\/html>\); retrying once/);
  assert.match(r.stdout, /::error::Deploy request failed \(HTTP 409\): Deploy already in progress/);
});
