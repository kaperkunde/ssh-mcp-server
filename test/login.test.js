import { after, before, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import { EventEmitter } from 'node:events';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { generateLoginKey } from '../build/cli/keygen.js';
import { CommandLineParser } from '../build/cli/command-line-parser.js';
import { decryptPrivateKey, encryptPrivateKey } from '../build/login/crypto.js';
import { clientKey, SignInLimiter } from '../build/login/limiter.js';
import { LoginServer } from '../build/login/oauth.js';
import { LoginSession, signedInRequest } from '../build/login/session.js';
import { SSHConnectionManager } from '../build/services/ssh-connection-manager.js';

const { Server, utils } = createRequire(import.meta.url)('ssh2');
const entrypoint = path.resolve('build/index.js');
const PASSPHRASE = 'throwaway test passphrase';
const CALLBACK = 'https://claude.ai/api/mcp/auth_callback';
const OPENAI_CALLBACK = 'https://chatgpt.com/connector_platform_oauth_redirect';
const s256 = (value) => createHash('sha256').update(value).digest('base64url');

describe('login key encryption', () => {
  it('opens only with the passphrase, whatever the spacing, and notices changes', async () => {
    const encrypted = await encryptPrivateKey('secret key', PASSPHRASE);
    assert.ok(!encrypted.includes(Buffer.from('secret key').toString('base64url')));
    assert.equal((await decryptPrivateKey(encrypted, ' throwaway  test passphrase\n')).toString(), 'secret key');
    assert.equal(await decryptPrivateKey(encrypted, 'wrong'), undefined);
    const bytes = Buffer.from(encrypted.split('.')[1], 'base64url');
    bytes[bytes.length - 1] ^= 1;
    assert.equal(await decryptPrivateKey('SSHMCPKEY1.' + bytes.toString('base64url'), PASSPHRASE), undefined);
  });

  it('keygen refuses an empty passphrase, arguments and a missing terminal', async () => {
    await assert.rejects(generateLoginKey('  '), /empty/);
    for (const [args, message] of [[['my-passphrase'], /takes no arguments/], [[], /needs a terminal/]]) {
      const result = spawnSync(process.execPath, [entrypoint, 'keygen', ...args], { input: '', encoding: 'utf8' });
      assert.equal(result.status, 1);
      assert.match(result.stderr, message);
      assert.equal(result.stdout, '');
    }
  });
});

describe('sign-in limiter', () => {
  it('makes a failing client wait longer, without refusing others', () => {
    let now = 1_000_000;
    const limiter = new SignInLimiter(() => now);
    limiter.fail('192.0.2.1');
    limiter.fail('192.0.2.1');
    assert.equal(limiter.waitFor('192.0.2.1'), 0);
    limiter.fail('192.0.2.1');
    assert.equal(limiter.waitFor('192.0.2.1'), 10_000);
    limiter.fail('192.0.2.1');
    assert.equal(limiter.waitFor('192.0.2.1'), 20_000);
    for (let i = 0; i < 20; i++) limiter.fail('192.0.2.1');
    assert.equal(limiter.waitFor('192.0.2.1'), 15 * 60_000);
    assert.equal(limiter.waitFor('192.0.2.2'), 0);
    assert.equal(limiter.delay(), 5_000);
    now += 61_000;
    assert.equal(limiter.delay(), 0);
    limiter.succeed('192.0.2.1');
    assert.equal(limiter.waitFor('192.0.2.1'), 0);
  });

  it('counts an IPv6 /64 as one client', () => {
    assert.equal(clientKey('2001:db8::1'), clientKey('2001:db8:0:0:9:8:7:6'));
    assert.notEqual(clientKey('2001:db8::1'), clientKey('2001:db8:0:1::1'));
    assert.equal(clientKey('192.0.2.1'), '192.0.2.1');
  });
});

describe('login session', () => {
  const signIn = (session) => {
    const code = session.createCode(Buffer.from('key'), s256('verifier'), CALLBACK);
    return session.redeemCode(code, 'verifier', CALLBACK).accessToken;
  };

  it('spends a code once, also when the verifier is wrong', () => {
    const session = new LoginSession(60_000, 60_000, () => {});
    const code = session.createCode(Buffer.from('key'), s256('verifier'), CALLBACK);
    assert.equal(session.redeemCode('other', 'verifier'), undefined);
    assert.equal(session.redeemCode(code, 'wrong'), undefined);
    assert.equal(session.redeemCode(code, 'verifier'), undefined);
    session.lock('test');
  });

  it('gives the key only while the session lasts, also halfway through a request', () => {
    let closed = 0;
    const session = new LoginSession(60_000, 60_000, () => closed++);
    const token = signIn(session);
    assert.equal(session.open('wrong', '192.0.2.1'), undefined);
    const request = session.open(token, '192.0.2.1');
    assert.equal(request.readKey().toString(), 'key');
    request.lock();
    assert.equal(request.isCurrent(), false);
    assert.equal(request.readKey(), undefined);
    assert.equal(closed, 1);
    assert.equal(session.open(token, '192.0.2.1'), undefined);
    // An old request cannot lock the session of a later sign-in.
    const next = session.open(signIn(session), '192.0.2.1');
    request.lock();
    assert.equal(next.isCurrent(), true);
    session.lock('test');
  });

  it('drops a code after its lifetime, for another redirect address, and on every lock', async () => {
    const session = new LoginSession(60_000, 60_000, () => {}, 50);
    const create = () => session.createCode(Buffer.from('key'), s256('verifier'), CALLBACK);
    const expired = create();
    await sleep(120);
    assert.equal(session.redeemCode(expired, 'verifier'), undefined);
    const misdirected = create();
    assert.equal(session.redeemCode(misdirected, 'verifier', 'https://evil.example/'), undefined);
    assert.equal(session.redeemCode(misdirected, 'verifier', CALLBACK), undefined);
    const locked = create();
    session.lock('test');
    assert.equal(session.redeemCode(locked, 'verifier'), undefined);
  });

  it('a new sign-in ends the one before', () => {
    const session = new LoginSession(60_000, 60_000, () => {});
    const first = signIn(session);
    const second = signIn(session);
    assert.equal(session.open(first, '192.0.2.1'), undefined);
    assert.ok(session.open(second, '192.0.2.1'));
    session.lock('test');
  });

  it('ends when idle, and at the hard limit even while a request runs', async () => {
    let closed = 0;
    const idle = new LoginSession(60_000, 50, () => closed++);
    signIn(idle);
    const hard = new LoginSession(100, 60_000, () => closed++);
    const request = hard.open(signIn(hard), '192.0.2.1');
    // The session's own timers do not keep the process alive; this one does.
    await request.hold(() => sleep(400));
    assert.equal(closed, 2);
    assert.equal(request.isCurrent(), false);
  });

  it('only work on a host puts off the idle limit, not an open request', async () => {
    const session = new LoginSession(60_000, 100, () => {});
    const request = session.open(signIn(session), '192.0.2.1');
    await request.hold(() => sleep(300));
    assert.equal(request.isCurrent(), true);
    await signedInRequest.run(request, () => sleep(300));
    assert.equal(request.isCurrent(), false);
  });
});

describe('login mode configuration', () => {
  const saved = { argv: process.argv, key: process.env.SSH_MCP_ENCRYPTED_KEY };
  const key = 'SSHMCPKEY1.' + randomBytes(80).toString('base64url');
  const ssh = (extra = {}) => ['--ssh', JSON.stringify({ name: 'a', host: 'localhost', port: 22, username: 'test', ...extra })];
  const http = ['--mcp-transport', 'http'];
  const login = ['--login-url', 'https://mcp.example.com', '--login-client-id', 'c'.repeat(32)];
  const parse = (...args) => {
    process.env.SSH_MCP_ENCRYPTED_KEY = key;
    process.argv = ['node', 'server', ...args];
    return CommandLineParser.parseArgs();
  };
  after(() => {
    process.argv = saved.argv;
    if (saved.key === undefined) delete process.env.SSH_MCP_ENCRYPTED_KEY;
    else process.env.SSH_MCP_ENCRYPTED_KEY = saved.key;
  });

  it('defaults to one hour, 15 idle minutes and the Claude callback', () => {
    const parsed = parse(...ssh(), ...http, ...login);
    assert.equal(parsed.http.login.lifetimeMs, 3_600_000);
    assert.equal(parsed.http.login.idleMs, 900_000);
    assert.deepEqual(parsed.http.login.redirectUris, [CALLBACK]);
    assert.equal(parsed.http.login.manualToken, false);
    assert.deepEqual(parsed.http.allowedHosts, ['mcp.example.com']);
    assert.equal(parsed.configs.a.keyFromLogin, true);
  });

  it('accepts explicit exact OpenAI callback and opt-in manual token mode', () => {
    const parsed = parse(...ssh(), ...http, ...login, '--login-redirect-uris', `${CALLBACK},${OPENAI_CALLBACK}`, '--login-manual-token');
    assert.deepEqual(parsed.http.login.redirectUris, [CALLBACK, OPENAI_CALLBACK]);
    assert.equal(parsed.http.login.manualToken, true);
  });

  it('does not expose the manual route by default', async () => {
    const parsed = parse(...ssh(), ...http, ...login);
    const server = new LoginServer(parsed.http.login, '/mcp', () => {});
    assert.equal(await server.handle(new Request('https://mcp.example.com/unlock?client_id=' + 'c'.repeat(32)), '192.0.2.1'), undefined);
    server.close();
  });

  it('refuses any other credential and unsafe settings', () => {
    for (const extra of [{ privateKey: '/key' }, { password: 'x' }, { passphrase: 'x' }, { agent: '/sock' }, { tryKeyboard: true }]) {
      assert.throws(() => parse(...ssh(extra), ...http, ...login), /own credential/);
    }
    const sudo = { passwordEnv: 'SSH_MCP_SUDO_PASSWORD', commands: ['sudo /usr/bin/true'] };
    assert.throws(() => parse(...ssh({ sudo }), ...http, ...login), /sudo password/);
    assert.throws(() => parse(...ssh(), ...http, ...login, '--http-token', 'x'), /Remove the HTTP token/);
    assert.throws(() => parse(...ssh(), ...http, ...login, '--pre-connect'), /pre-connect/);
    assert.throws(() => parse(...ssh(), ...login), /transport http/);
    assert.throws(() => parse(...ssh(), ...http, '--login-url', 'http://mcp.example.com'), /login-url/);
    assert.throws(() => parse(...ssh(), ...http, ...login.slice(0, 2), '--login-client-id', 'short'), /login-client-id/);
    assert.throws(() => parse(...ssh(), ...http, ...login, '--login-minutes', '0'), /login-minutes/);
  });
});

it('Docker entrypoint forwards exact callback and optional manual token settings', () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-wrapper-'));
  try {
    fs.copyFileSync('docker/start.mjs', path.join(directory, 'start.mjs'));
    fs.mkdirSync(path.join(directory, 'build'));
    fs.writeFileSync(path.join(directory, 'build/index.js'), 'console.log(JSON.stringify(process.argv.slice(2)))');
    const env = {
      ...process.env,
      SSH_MCP_ENCRYPTED_KEY: 'synthetic-key-for-wrapper-test',
      SSH_MCP_LOGIN_CLIENT_ID: '-test-client-id-1234567890',
      SSH_MCP_LOGIN_URL: 'https://mcp.example.com',
      SSH_MCP_LOGIN_REDIRECT_URIS: `${CALLBACK},${OPENAI_CALLBACK}`,
      SSH_MCP_LOGIN_MANUAL_TOKEN: '1',
    };
    delete env.SSH_MCP_CONFIG_JSON;
    delete env.SSH_MCP_PRIVATE_KEY_BASE64;
    const result = spawnSync(process.execPath, [path.join(directory, 'start.mjs')], { env, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    const args = JSON.parse(result.stdout);
    assert.ok(args.includes(`--login-redirect-uris=${CALLBACK},${OPENAI_CALLBACK}`));
    assert.ok(args.includes('--login-manual-token'));
    assert.ok(args.includes('--login-client-id=-test-client-id-1234567890'));
    const disabled = spawnSync(process.execPath, [path.join(directory, 'start.mjs')], { env: { ...env, SSH_MCP_LOGIN_MANUAL_TOKEN: '0' }, encoding: 'utf8' });
    assert.equal(disabled.status, 0, disabled.stderr);
    assert.ok(!JSON.parse(disabled.stdout).includes('--login-manual-token'));
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

it('a blank encrypted key does not start an open server', () => {
  const env = { ...process.env, SSH_MCP_ENCRYPTED_KEY: ' \n' };
  delete env.SSH_MCP_HTTP_TOKEN;
  const ssh = JSON.stringify({ name: 'a', host: 'localhost', port: 22, username: 'test' });
  const result = spawnSync(process.execPath, [entrypoint, '--mcp-transport', 'http', '--http-port', '0', '--ssh', ssh],
    { env, encoding: 'utf8', timeout: 10_000 });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /needs an encrypted private key/);
});

describe('closing connections', () => {
  it('locking stops a connection in the middle of signing in, without touching the next one', async () => {
    const { private: privateKey } = utils.generateKeyPairSync('ed25519');
    const hostKey = utils.generateKeyPairSync('ed25519').private;
    const waiting = [];
    const commands = [];
    const clients = new Set();
    let hold = true;
    const server = new Server({ hostKeys: [hostKey] }, (client) => {
      clients.add(client);
      client.on('error', () => {});
      client.on('close', () => clients.delete(client));
      client.on('authentication', (ctx) => {
        if (ctx.method !== 'publickey') return ctx.reject(['publickey']);
        if (hold) waiting.push(ctx);
        else ctx.accept();
      });
      client.on('session', (accept) => {
        const session = accept();
        session.on('pty', (acceptPty) => acceptPty?.());
        session.on('exec', (acceptExec, _reject, info) => {
          commands.push(info.command);
          const stream = acceptExec();
          stream.exit(0);
          stream.end();
        });
      });
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const manager = SSHConnectionManager.getInstance();
    const request = () => {
      const state = { current: true };
      return Object.assign(state, {
        isCurrent: () => state.current,
        readKey: () => state.current ? Buffer.from(privateKey) : undefined,
      });
    };
    try {
      manager.setConfig({
        default: {
          host: '127.0.0.1', port: server.address().port, username: 'test', keyFromLogin: true,
          hostKeyFingerprint: 'SHA256:' + createHash('sha256').update(utils.parseKey(hostKey).getPublicSSH())
            .digest('base64').replace(/=+$/, ''),
        },
      });
      await assert.rejects(manager.executeCommand('outside'), /Not signed in/);

      const first = request();
      const stopped = assert.rejects(signedInRequest.run(first, () => manager.executeCommand('old')), /closed while connecting/);
      while (waiting.length === 0) await sleep(10);
      first.current = false;
      manager.closeConnections();
      await stopped;

      hold = false;
      const second = request();
      await signedInRequest.run(second, () => manager.executeCommand('new'));
      for (const ctx of waiting) ctx.accept();
      await sleep(200);
      await signedInRequest.run(second, () => manager.executeCommand('new again'));
      assert.deepEqual(commands, ['new', 'new again']);
      assert.equal(clients.size, 1);
      await assert.rejects(signedInRequest.run(first, () => manager.executeCommand('old')), /Not signed in/);
      manager.closeConnections();
      for (let i = 0; i < 50 && clients.size > 0; i++) await sleep(20);
      assert.equal(clients.size, 0);
    } finally {
      manager.disconnect();
      for (const client of clients) client.end();
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('a queued shell command does not run in a shell opened later', async () => {
    const manager = SSHConnectionManager.getInstance();
    const shell = () => Object.assign(new EventEmitter(), { written: [], write(text) { this.written.push(text); }, close() {} });
    manager.setConfig({ a: { host: 'localhost', port: 22, username: 'test', transportMode: 'shell' } });
    const open = (stream) => {
      manager.shellStreams.set('a', stream);
      manager.shellReady.set('a', true);
      manager.shellBuffers.set('a', '');
    };
    const before = shell();
    open(before);
    const running = assert.rejects(manager.runShellCommand('one', undefined, 'a', 5000), /closed/);
    const queued = assert.rejects(manager.runShellCommand('two', undefined, 'a', 5000), /closed before the command started/);
    await sleep(10);
    assert.equal(before.written.length, 1);
    manager.closeConnections();
    const later = shell();
    open(later);
    before.emit('close');
    await Promise.all([running, queued]);
    assert.deepEqual(later.written, []);
    manager.disconnect();
  });
});

describe('login mode over HTTP and SSH', () => {
  const clients = new Set();
  const commands = [];
  let sshServer;
  let child;
  let base;
  let clientId;
  let directory;
  let logs = '';
  let verifier;
  let token;

  before(async () => {
    const generated = await generateLoginKey(PASSPHRASE);
    clientId = generated.clientId;
    const allowed = utils.parseKey(generated.publicKey);
    const hostKey = utils.generateKeyPairSync('ed25519').private;
    sshServer = new Server({ hostKeys: [hostKey] }, (client) => {
      clients.add(client);
      client.on('error', () => {});
      client.on('close', () => clients.delete(client));
      client.on('authentication', (ctx) => {
        const known = ctx.method === 'publickey' && ctx.key.data.equals(allowed.getPublicSSH());
        if (known && (!ctx.signature || allowed.verify(ctx.blob, ctx.signature, ctx.hashAlgo) === true)) ctx.accept();
        else ctx.reject(['publickey']);
      });
      client.on('session', (accept) => {
        const session = accept();
        session.on('pty', (acceptPty) => acceptPty?.());
        session.on('exec', (acceptExec, _reject, info) => {
          commands.push(info.command);
          const stream = acceptExec();
          if (info.command === 'hang') return;
          stream.write(`ran ${info.command}\n`);
          stream.exit(info.command === 'fail' ? 3 : 0);
          stream.end();
        });
      });
    });
    await new Promise((resolve) => sshServer.listen(0, '127.0.0.1', resolve));

    const probe = net.createServer();
    await new Promise((resolve) => probe.listen(0, '127.0.0.1', resolve));
    const { port } = probe.address();
    await new Promise((resolve) => probe.close(resolve));
    base = `http://127.0.0.1:${port}`;

    directory = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-mcp-login-'));
    const keyFile = path.join(directory, 'key.enc');
    fs.writeFileSync(keyFile, generated.encryptedKey + '\n');
    const fingerprint = 'SHA256:' + createHash('sha256').update(utils.parseKey(hostKey).getPublicSSH())
      .digest('base64').replace(/=+$/, '');
    child = spawn(process.execPath, [
      entrypoint, '--mcp-transport', 'http', '--http-port', String(port), '--trust-proxy',
      '--encrypted-key-file', keyFile, '--login-url', base, '--login-client-id', clientId,
      '--login-redirect-uris', `${CALLBACK},${OPENAI_CALLBACK}`, '--login-manual-token',
      '--ssh', JSON.stringify({
        name: 'test', host: '127.0.0.1', port: sshServer.address().port, username: 'test', hostKeyFingerprint: fingerprint,
      }),
    ], { stdio: ['ignore', 'pipe', 'pipe'] });
    child.stdout.on('data', (chunk) => { logs += chunk; });
    child.stderr.on('data', (chunk) => { logs += chunk; });
    for (let i = 0; i < 100 && !logs.includes('listening on'); i++) await sleep(100);
    assert.match(logs, /listening on/);
  });

  after(async () => {
    child?.kill('SIGKILL');
    for (const client of clients) client.end();
    await new Promise((resolve) => sshServer.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true });
  });

  const authorizeUrl = (changes = {}) => {
    verifier = randomBytes(32).toString('base64url');
    const query = {
      response_type: 'code', client_id: clientId, redirect_uri: CALLBACK, code_challenge: s256(verifier),
      code_challenge_method: 'S256', state: 'the-state', resource: `${base}/mcp`, ...changes,
    };
    return `${base}/authorize?${new URLSearchParams(query)}`;
  };
  const submit = async (passphrase, { ip = '192.0.2.10', origin = base, cookie, url = authorizeUrl() } = {}) => {
    const page = await fetch(url);
    const csrf = /name="csrf" value="([^"]+)"/.exec(await page.text())[1];
    return fetch(url, {
      method: 'POST',
      redirect: 'manual',
      headers: { origin, cookie: cookie ?? page.headers.get('set-cookie').split(';')[0], 'x-forwarded-for': `203.0.113.9, ${ip}` },
      body: new URLSearchParams({ csrf, passphrase }),
    });
  };
  const redeem = (code, redirectUri = CALLBACK) => fetch(`${base}/token`, {
    method: 'POST',
    body: new URLSearchParams({
      grant_type: 'authorization_code', code, code_verifier: verifier, client_id: clientId, redirect_uri: redirectUri,
    }),
  });
  const mcp = (body, authorization) => fetch(`${base}/mcp`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json', accept: 'application/json, text/event-stream',
      'x-forwarded-for': '192.0.2.10', ...(authorization && { authorization }),
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, ...body }),
  });
  const call = async (name, args = {}) => {
    const response = await mcp({ method: 'tools/call', params: { name, arguments: args } }, `Bearer ${token}`);
    assert.equal(response.status, 200);
    return (await response.json()).result.content[0].text;
  };
  const signIn = async () => {
    const response = await submit(PASSPHRASE);
    assert.equal(response.status, 303);
    const target = new URL(response.headers.get('location'));
    const tokens = await (await redeem(target.searchParams.get('code'))).json();
    token = tokens.access_token;
    return { target, tokens };
  };

  it('publishes discovery and gives every caller without a session the same 401', async () => {
    const answers = [];
    for (const authorization of [undefined, 'Bearer wrong', 'Basic abc', `Bearer ${randomBytes(32).toString('base64url')}`]) {
      const response = await mcp({ method: 'tools/list' }, authorization);
      const headers = Object.fromEntries(response.headers);
      delete headers.date;
      answers.push({ status: response.status, headers, body: await response.text() });
    }
    assert.equal(answers[0].status, 401);
    for (const answer of answers) assert.deepEqual(answer, answers[0]);
    const pointer = /resource_metadata="([^"]+)"/.exec(answers[0].headers['www-authenticate'])[1];
    const resource = await (await fetch(pointer)).json();
    assert.equal(resource.resource, `${base}/mcp`);
    const metadata = await (await fetch(`${resource.authorization_servers[0]}/.well-known/oauth-authorization-server`)).json();
    assert.equal(metadata.issuer, base);
    assert.deepEqual(metadata.code_challenge_methods_supported, ['S256']);
    assert.deepEqual(metadata.grant_types_supported, ['authorization_code']);
    assert.equal(metadata.registration_endpoint, undefined);
  });

  it('shows the form only for the known client, redirect address and PKCE', async () => {
    for (const changes of [
      { client_id: 'someone-else' }, { redirect_uri: 'https://claude.ai.example.com/api/mcp/auth_callback' },
      { redirect_uri: `${CALLBACK}/` }, { code_challenge_method: 'plain' }, { response_type: 'token' },
      { resource: 'https://other.example.com/mcp' },
    ]) {
      const response = await fetch(authorizeUrl(changes), { redirect: 'manual' });
      assert.equal(response.status, 400);
      assert.ok(!(await response.text()).includes('passphrase'));
    }
    const page = await fetch(authorizeUrl({ state: '"><script>alert(1)</script>' }));
    const html = await page.text();
    assert.equal(page.status, 200);
    assert.match(html, /<strong>claude\.ai<\/strong>/);
    assert.ok(!html.includes('<script'));
    assert.match(page.headers.get('content-security-policy'), /frame-ancestors 'none'/);
    assert.equal(page.headers.get('x-frame-options'), 'DENY');
    assert.match(page.headers.get('set-cookie'), /^__Host-.*Secure; HttpOnly; SameSite=Strict/);
  });

  it('refuses a forged form, and slows down wrong passphrases per client', async () => {
    assert.equal((await submit(PASSPHRASE, { origin: 'https://evil.example' })).status, 403);
    assert.equal((await submit(PASSPHRASE, { cookie: '__Host-ssh-mcp-login=forged' })).status, 403);
    for (let i = 0; i < 3; i++) assert.equal((await submit('wrong', { ip: '198.51.100.1' })).status, 401);
    const limited = await submit(PASSPHRASE, { ip: '198.51.100.1' });
    assert.equal(limited.status, 429);
    assert.ok(Number(limited.headers.get('retry-after')) > 0);
  });

  it('refuses a large body before reading it all, with or without a length', async () => {
    const large = `passphrase=${'x'.repeat(5000)}`;
    const headers = { 'content-type': 'application/x-www-form-urlencoded', origin: base };
    for (const target of [authorizeUrl(), `${base}/token`]) {
      assert.equal((await fetch(target, { method: 'POST', headers, body: large })).status, 413);
      const chunked = new Blob([large]).stream();
      assert.equal((await fetch(target, { method: 'POST', headers, body: chunked, duplex: 'half' })).status, 413);
    }
  });

  it('refuses a code for another redirect address', async () => {
    const response = await submit(PASSPHRASE);
    const code = new URL(response.headers.get('location')).searchParams.get('code');
    const wrong = await redeem(code, 'https://evil.example/');
    assert.equal(wrong.status, 400);
    assert.deepEqual(await wrong.json(), { error: 'invalid_grant' });
    assert.equal((await redeem(code)).status, 400);
  });

  it('runs commands after signing in, and audits them', async () => {
    const { target, tokens } = await signIn();
    assert.equal(target.origin + target.pathname, CALLBACK);
    assert.equal(target.searchParams.get('state'), 'the-state');
    assert.equal(target.searchParams.get('iss'), base);
    assert.equal(tokens.token_type, 'Bearer');
    assert.equal(tokens.expires_in, 3600);
    assert.equal(tokens.refresh_token, undefined);
    assert.equal((await redeem(target.searchParams.get('code'))).status, 400);

    assert.match(await call('execute-command', { cmdString: 'hello' }), /ran hello/);
    assert.match(await call('execute-command', { cmdString: 'fail' }), /\[exit code\] 3/);
    assert.equal(clients.size, 1);
    assert.equal((await mcp({ method: 'tools/call', params: { name: 'execute-command', arguments: { cmdString: 'sneaky' } } })).status, 401);
    assert.deepEqual(commands, ['hello', 'fail']);

    const audit = logs.split('\n').filter((line) => line.includes('"event":"command"')).map((line) => JSON.parse(line.slice(line.indexOf('{'))));
    assert.deepEqual(audit, [
      { event: 'command', clientIp: '192.0.2.10', host: '127.0.0.1', tool: 'execute-command', command: 'hello', exitCode: 0 },
      { event: 'command', clientIp: '192.0.2.10', host: '127.0.0.1', tool: 'execute-command', command: 'fail', exitCode: 3 },
    ]);
  });

  const modern = (method, params, headers = {}) => fetch(`${base}/mcp`, {
    method: 'POST',
    signal: AbortSignal.timeout(10_000),
    headers: {
      'content-type': 'application/json', accept: 'application/json, text/event-stream', authorization: `Bearer ${token}`,
      'MCP-Protocol-Version': '2026-07-28', 'Mcp-Method': method, ...headers,
    },
    body: JSON.stringify({
      jsonrpc: '2.0', id: 1, method,
      params: {
        ...params,
        _meta: {
          'io.modelcontextprotocol/protocolVersion': '2026-07-28',
          'io.modelcontextprotocol/clientCapabilities': {},
          'io.modelcontextprotocol/clientInfo': { name: 'test', version: '1' },
        },
      },
    }),
  });

  it('works for clients of the 2026-07-28 protocol too', async () => {
    const response = await modern('tools/call', { name: 'execute-command', arguments: { cmdString: 'modern' } },
      { 'Mcp-Name': 'execute-command' });
    assert.match(await response.text(), /ran modern/);
  });

  it('does not keep a stream open for subscriptions', async () => {
    const response = await modern('subscriptions/listen', { notifications: { toolsListChanged: true } });
    // Reading to the end would time out if the stream stayed open.
    assert.match(await response.text(), /Subscription limit/i);
  });

  it('lock closes running work and connections, and needs a new sign-in', async () => {
    const running = call('execute-command', { cmdString: 'hang' });
    while (!commands.includes('hang')) await sleep(20);
    assert.match(await call('lock'), /Locked/);
    await running;
    for (let i = 0; i < 50 && clients.size > 0; i++) await sleep(20);
    assert.equal(clients.size, 0);
    assert.equal((await mcp({ method: 'tools/list' }, `Bearer ${token}`)).status, 401);
    await signIn();
    assert.match(await call('execute-command', { cmdString: 'again' }), /ran again/);
  });

  it('only accepts the explicitly configured OpenAI callback and returns issuer', async () => {
    const url = authorizeUrl({ redirect_uri: OPENAI_CALLBACK });
    const response = await submit(PASSPHRASE, { url });
    assert.equal(response.status, 303);
    const target = new URL(response.headers.get('location'));
    assert.equal(target.origin + target.pathname, OPENAI_CALLBACK);
    assert.equal(target.searchParams.get('iss'), base);
    const tokens = await (await redeem(target.searchParams.get('code'), OPENAI_CALLBACK)).json();
    assert.equal(tokens.token_type, 'Bearer');
    token = tokens.access_token;
    assert.equal((await mcp({ method: 'tools/list' }, `Bearer ${token}`)).status, 200);
    for (const redirect_uri of [`${OPENAI_CALLBACK}/`, 'https://chatgpt.com/connector/oauth/unknown']) {
      assert.equal((await fetch(authorizeUrl({ redirect_uri }))).status, 400);
    }
  });

  it('issues a temporary header only after a valid owner form, replaces the old token, and locks normally', async () => {
    const url = `${base}/unlock?client_id=${encodeURIComponent(clientId)}`;
    for (const invalid of [`${base}/unlock`, `${url}&client_id=${clientId}`, `${base}/unlock?client_id=wrong`]) {
      const denied = await fetch(invalid);
      assert.equal(denied.status, 400);
      assert.ok(!(await denied.text()).includes('name="passphrase"'));
    }
    assert.equal((await submit(PASSPHRASE, { url, origin: 'https://evil.example' })).status, 403);
    assert.equal((await submit(PASSPHRASE, { url, cookie: '__Host-ssh-mcp-login=forged' })).status, 403);
    assert.equal((await submit('wrong', { url })).status, 401);
    const previous = token;
    const response = await submit(PASSPHRASE, { url });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get('location'), null);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
    assert.match(response.headers.get('content-security-policy'), /frame-ancestors 'none'/);
    const html = await response.text();
    token = /value="Bearer ([A-Za-z0-9_-]+)"/.exec(html)[1];
    assert.ok(token.length >= 32);
    assert.equal((await mcp({ method: 'tools/list' }, `Bearer ${previous}`)).status, 401);
    assert.equal((await mcp({ method: 'tools/list' })).status, 401);
    assert.equal((await mcp({ method: 'tools/list' }, `Bearer ${token}`)).status, 200);
    assert.match(await call('lock'), /Locked/);
    assert.equal((await mcp({ method: 'tools/list' }, `Bearer ${token}`)).status, 401);
  });

  it('never logs the passphrase, a token or the key', () => {
    assert.ok(logs.includes('"event":"sign-in"'));
    for (const secret of [PASSPHRASE, token, 'OPENSSH PRIVATE KEY', 'SSHMCPKEY1.']) assert.ok(!logs.includes(secret));
  });
});
