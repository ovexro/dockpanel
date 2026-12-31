'use strict';

// DockPanel deploy action: trigger a git deployment with a GitHub Actions OIDC
// token and follow it to the end. Node built-ins and global fetch only.

const fs = require('node:fs');
const os = require('node:os');
const crypto = require('node:crypto');

// ---------------------------------------------------------------------------
// Workflow commands

function escapeData(s) {
  return String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

function command(name, message) {
  process.stdout.write(`::${name}::${escapeData(message)}${os.EOL}`);
}

const log = {
  info: (m) => process.stdout.write(`${m}${os.EOL}`),
  error: (m) => command('error', m),
  warning: (m) => command('warning', m),
  notice: (m) => command('notice', m),
  mask: (m) => command('add-mask', m),
  group: (m) => command('group', m),
  endGroup: () => process.stdout.write(`::endgroup::${os.EOL}`),
};

function getInput(env, name, fallback = '') {
  const key = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  const value = (env[key] || '').trim();
  return value === '' ? fallback : value;
}

function appendFileCommand(file, name, value) {
  const delimiter = `ghadelimiter_${crypto.randomUUID()}`;
  fs.appendFileSync(file, `${name}<<${delimiter}${os.EOL}${value}${os.EOL}${delimiter}${os.EOL}`);
}

function setOutput(env, name, value) {
  const v = value == null ? '' : String(value);
  if (env.GITHUB_OUTPUT) appendFileCommand(env.GITHUB_OUTPUT, name, v);
  else log.info(`output ${name}=${v}`);
}

function writeSummary(env, markdown) {
  if (!env.GITHUB_STEP_SUMMARY) return;
  try {
    fs.appendFileSync(env.GITHUB_STEP_SUMMARY, markdown + os.EOL);
  } catch (e) {
    log.warning(`Could not write the job summary: ${e.message}`);
  }
}

// ---------------------------------------------------------------------------
// Helpers

class ActionError extends Error {}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function parseSeconds(raw, name, fallback) {
  const n = Number(raw === '' ? fallback : raw);
  if (!Number.isFinite(n) || n <= 0) throw new ActionError(`Input '${name}' must be a positive number of seconds, got '${raw}'`);
  return n;
}

function parseBool(raw, name) {
  const v = raw.toLowerCase();
  if (['true', 'yes', '1', 'on'].includes(v)) return true;
  if (['false', 'no', '0', 'off'].includes(v)) return false;
  throw new ActionError(`Input '${name}' must be true or false, got '${raw}'`);
}

async function readBody(res) {
  const text = await res.text().catch(() => '');
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { text, json };
}

function serverMessage(res, body) {
  if (body.json && typeof body.json.error === 'string') return body.json.error;
  if (body.json && typeof body.json.message === 'string') return body.json.message;
  const t = (body.text || '').trim();
  if (t) return t.length > 300 ? `${t.slice(0, 300)}...` : t;
  return res.statusText || 'no response body';
}

// ---------------------------------------------------------------------------
// OIDC token

async function getIdToken(env, audience) {
  const url = env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const requestToken = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!url || !requestToken) {
    throw new ActionError(
      'GitHub did not provide an OIDC token to this job. Add `permissions: id-token: write` ' +
        'to the workflow or job (pull requests from forks never get one).',
    );
  }
  const u = new URL(url);
  u.searchParams.set('audience', audience);
  let res;
  try {
    res = await fetch(u, { headers: { Authorization: `bearer ${requestToken}`, Accept: 'application/json' } });
  } catch (e) {
    throw new ActionError(`Could not request an OIDC token from GitHub: ${e.message}`);
  }
  const body = await readBody(res);
  if (!res.ok || !body.json || typeof body.json.value !== 'string') {
    throw new ActionError(`Could not get an OIDC token from GitHub (HTTP ${res.status}): ${serverMessage(res, body)}`);
  }
  log.mask(body.json.value);
  return body.json.value;
}

// Every panel call carries a freshly minted token: the trigger token is
// single-use, and tokens only live a few minutes.
async function panelRequest(env, ctx, method, path, extraHeaders = {}) {
  const token = await getIdToken(env, ctx.audience);
  const res = await fetch(`${ctx.panelUrl}${path}`, {
    method,
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/json', ...extraHeaders },
  });
  return { res, body: await readBody(res) };
}

// ---------------------------------------------------------------------------
// Trigger

const TRIGGER_HINTS = {
  401: 'The panel rejected the token. Check that the audience matches the trust settings and that the token was not reused.',
  403: "The token does not match the deployment's trust policy (repository, ref or environment).",
  404: "No GitHub OIDC trust is configured for this deployment. Open it in DockPanel and set up the 'GitHub Actions (OIDC)' card.",
  409: 'The panel refused to start the deployment right now.',
};

async function trigger(env, ctx) {
  const path = `/api/oidc/github/git-deploys/${encodeURIComponent(ctx.deployId)}/deploy`;
  // The same key on the retry: if the first request did start the deploy and only
  // its answer was lost, the panel returns that deploy instead of refusing.
  const headers = { 'Idempotency-Key': crypto.randomUUID() };
  for (let attempt = 1; ; attempt++) {
    let result;
    try {
      result = await panelRequest(env, ctx, 'POST', path, headers);
    } catch (e) {
      if (e instanceof ActionError) throw e;
      if (attempt === 1) {
        log.warning(`Could not reach the panel (${e.message}); retrying once`);
        await sleep(ctx.retryDelayMs);
        continue;
      }
      throw new ActionError(`Could not reach the panel at ${ctx.panelUrl}: ${e.message}`);
    }
    const { res, body } = result;
    if (res.status === 202 || res.ok) {
      if (!body.json || !body.json.deploy_id) {
        throw new ActionError(`The panel accepted the deploy but returned an unexpected body: ${serverMessage(res, body)}`);
      }
      return body.json;
    }
    if ((res.status === 502 || res.status === 503) && attempt === 1) {
      log.warning(`Panel answered HTTP ${res.status} (${serverMessage(res, body)}); retrying once`);
      await sleep(ctx.retryDelayMs);
      continue;
    }
    const msg = serverMessage(res, body);
    const hint = TRIGGER_HINTS[res.status];
    throw new ActionError(`Deploy request failed (HTTP ${res.status}): ${msg}${hint ? ` -- ${hint}` : ''}`);
  }
}

// ---------------------------------------------------------------------------
// Waiting

const ICONS = { done: '✓', error: '✗', in_progress: '…', running: '…' };

function stepLine(s) {
  const icon = ICONS[s.status] || '•';
  const label = s.label || s.step;
  return `${icon} ${label}`;
}

async function waitFor(env, ctx, runId) {
  const path = `/api/oidc/github/git-deploys/${encodeURIComponent(ctx.deployId)}/deploys/${encodeURIComponent(runId)}`;
  const deadline = Date.now() + ctx.timeoutMs;
  const lastStatus = new Map();
  let seen = 0;
  let failures = 0;
  let last = null;

  for (;;) {
    let status = null;
    try {
      const { res, body } = await panelRequest(env, ctx, 'GET', path);
      if (res.ok && body.json) {
        status = body.json;
        failures = 0;
      } else if (res.status === 404) {
        return { state: 'unknown', note: `The panel no longer knows this deploy (${serverMessage(res, body)}).`, last };
      } else if (res.status === 401 || res.status === 403) {
        throw new ActionError(`The panel refused the status check (HTTP ${res.status}): ${serverMessage(res, body)}`);
      } else {
        throw new Error(`HTTP ${res.status}: ${serverMessage(res, body)}`);
      }
    } catch (e) {
      if (e instanceof ActionError) throw e;
      failures++;
      if (failures > 3) throw new ActionError(`Lost contact with the panel while waiting: ${e.message}`);
      log.warning(`Status check failed (${e.message}); will retry`);
    }

    if (status) {
      last = status;
      const steps = Array.isArray(status.steps) ? status.steps : [];
      if (steps.length < seen) seen = 0;
      for (const s of steps.slice(seen)) {
        if (!s || s.status === 'pending') continue;
        const key = s.step || s.label;
        if (lastStatus.get(key) === s.status) continue;
        lastStatus.set(key, s.status);
        log.info(stepLine(s));
      }
      seen = steps.length;
      if (status.state && status.state !== 'running') return { state: status.state, last };
    }

    if (Date.now() + ctx.pollMs > deadline) return { state: 'running', timedOut: true, last };
    await sleep(ctx.pollMs);
  }
}

// The panel names the step that failed but not its output: that can hold a
// credential, and this log is public for a public repository.
function failureMessage(status) {
  const steps = (status && Array.isArray(status.steps) ? status.steps : []).filter((s) => s && s.status === 'error');
  const failed = steps.filter((s) => s.step !== 'complete').pop();
  const where = failed ? `Deployment failed at "${failed.label || failed.step}"` : 'Deployment failed';
  if (failed && failed.step === 'post_deploy') {
    return `${where}. The new version is running, but its post-deploy command failed. DockPanel does not keep that command's output.`;
  }
  return `${where}. The output is in the deployment's history in DockPanel.`;
}

// ---------------------------------------------------------------------------
// Main

function readContext(env) {
  const rawUrl = getInput(env, 'panel-url');
  const deployId = getInput(env, 'deploy-id');
  if (!rawUrl) throw new ActionError("Input 'panel-url' is required");
  if (!deployId) throw new ActionError("Input 'deploy-id' is required");
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new ActionError(`Input 'panel-url' is not a valid URL: '${rawUrl}'`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new ActionError("Input 'panel-url' must start with https://");
  }
  if (parsed.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname)) {
    log.warning('panel-url uses plain http; the OIDC token will travel unencrypted. Use https.');
  }
  let panelUrl = rawUrl;
  while (panelUrl.endsWith('/')) panelUrl = panelUrl.slice(0, -1);
  const pollS = parseSeconds(getInput(env, 'poll-interval'), 'poll-interval', 5);
  return {
    panelUrl,
    deployId,
    audience: getInput(env, 'audience', parsed.origin),
    wait: parseBool(getInput(env, 'wait', 'true'), 'wait'),
    timeoutMs: parseSeconds(getInput(env, 'timeout'), 'timeout', 900) * 1000,
    pollMs: pollS * 1000,
    retryDelayMs: Math.min(pollS, 5) * 1000,
  };
}

function summaryTable(rows) {
  const esc = (v) => String(v == null || v === '' ? '-' : v).replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/\n/g, ' ');
  return ['| | |', '|---|---|', ...rows.map(([k, v]) => `| ${k} | ${esc(v)} |`)].join('\n');
}

async function run(env = process.env) {
  const started = Date.now();
  let ctx;
  let deploy = null;
  let state = 'unknown';
  let commit = '';
  try {
    ctx = readContext(env);

    log.group(`Starting DockPanel deploy ${ctx.deployId}`);
    try {
      deploy = await trigger(env, ctx);
    } finally {
      log.endGroup();
    }
    setOutput(env, 'deploy-id', deploy.deploy_id);
    log.info(`Started '${deploy.name || ctx.deployId}' on branch ${deploy.branch || '?'} (run ${deploy.deploy_id})`);

    if (!ctx.wait) {
      state = 'running';
      setOutput(env, 'state', state);
      setOutput(env, 'commit', '');
      log.notice(`Deployment started; not waiting for it (run ${deploy.deploy_id})`);
      return 0;
    }

    log.group('Deploying');
    let result;
    try {
      result = await waitFor(env, ctx, deploy.deploy_id);
    } finally {
      log.endGroup();
    }
    state = result.state;
    commit = (result.last && result.last.commit) || '';
    setOutput(env, 'state', state);
    setOutput(env, 'commit', commit);

    if (commit && env.GITHUB_SHA && !commit.startsWith(env.GITHUB_SHA) && !env.GITHUB_SHA.startsWith(commit)) {
      log.warning(
        `DockPanel deployed ${commit.slice(0, 12)}, not this workflow's commit ${env.GITHUB_SHA.slice(0, 12)}. ` +
          `The panel always deploys the head of the deployment's configured branch (${deploy.branch || 'unknown'}), ` +
          'which may have moved on or may not be the branch this workflow ran for.',
      );
    }

    if (state === 'succeeded') {
      log.notice(`Deployed ${deploy.name || ctx.deployId}${commit ? ` at ${commit.slice(0, 12)}` : ''}`);
      return 0;
    }
    if (state === 'failed') {
      log.error(failureMessage(result.last));
      return 1;
    }
    if (result.timedOut) {
      log.error(`Timed out after ${ctx.timeoutMs / 1000}s waiting for the deployment. It may still finish; check the panel.`);
      return 1;
    }
    log.error(
      `${result.note ? `${result.note} ` : ''}The deployment's outcome is unknown; the panel may have restarted mid-deploy. ` +
        "Check the deployment's history in DockPanel.",
    );
    return 1;
  } catch (e) {
    if (!(e instanceof ActionError)) log.info(e && e.stack ? e.stack : String(e));
    log.error(e && e.message ? e.message : String(e));
    if (deploy) {
      setOutput(env, 'state', state);
      setOutput(env, 'commit', commit);
    }
    return 1;
  } finally {
    if (ctx && deploy) {
      writeSummary(
        env,
        `### DockPanel deploy: ${state}\n\n` +
          summaryTable([
            ['Deployment', deploy.name || ctx.deployId],
            ['Branch', deploy.branch],
            ['Run ID', deploy.deploy_id],
            ['Commit', commit ? `\`${commit.slice(0, 12)}\`` : ''],
            ['State', state],
            ['Duration', `${Math.round((Date.now() - started) / 1000)}s`],
          ]) +
          '\n',
      );
    }
  }
}

module.exports = { run, getInput, escapeData, failureMessage };

if (require.main === module) {
  run().then(
    (code) => {
      process.exitCode = code;
    },
    (e) => {
      log.error(String(e));
      process.exitCode = 1;
    },
  );
}
