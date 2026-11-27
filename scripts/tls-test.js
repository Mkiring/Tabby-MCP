#!/usr/bin/env node
// Behavioral tests for the HTTPS transport:
//   - certificate handling (src/services/mcpTls.service.ts)
//   - the start gate, HTTPS listener and stale-instance probes of McpService
//   - scheme detection in the STDIO bridge
//
// The TypeScript is transpiled in memory, as in exec-driver-test.js. HOME is
// pointed at a temporary directory and every server binds a random loopback
// port, so the real ~/.tabby-mcp/certs and port 3001 are never touched.

const assert = require('assert/strict');
const { spawn } = require('child_process');
const { createHash, X509Certificate } = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const os = require('os');
const path = require('path');
const selfsigned = require('selfsigned');
const ts = require('typescript');

const root = path.resolve(__dirname, '..');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tabby-mcp-tls-test-'));
// os.homedir() follows these, which keeps generated certificates out of the real home.
process.env.HOME = tmp;
process.env.USERPROFILE = tmp;

// Transpile a TypeScript file and run it. Bare imports resolve normally except
// for `stubs` (Angular and Tabby only exist inside a running Tabby); relative
// imports are transpiled the same way.
function loadTypeScript(file, stubs, cache = new Map()) {
    if (cache.has(file)) {
        return cache.get(file).exports;
    }
    const compiled = ts.transpileModule(fs.readFileSync(file, 'utf8'), {
        compilerOptions: {
            module: ts.ModuleKind.CommonJS,
            target: ts.ScriptTarget.ES2020,
            esModuleInterop: true,
            experimentalDecorators: true
        }
    }).outputText;
    const mod = { exports: {} };
    cache.set(file, mod);
    const localRequire = specifier => {
        if (Object.hasOwn(stubs, specifier)) {
            return stubs[specifier];
        }
        if (specifier.startsWith('.')) {
            const target = path.resolve(path.dirname(file), specifier);
            return fs.existsSync(`${target}.ts`) ? loadTypeScript(`${target}.ts`, stubs, cache) : require(target);
        }
        return require(specifier);
    };
    new Function('require', 'module', 'exports', compiled)(localRequire, mod, mod.exports);
    return mod.exports;
}

const mcpTls = loadTypeScript(path.join(root, 'src/services/mcpTls.service.ts'), {});
const { McpService } = loadTypeScript(path.join(root, 'src/services/mcpService.ts'), {
    '@angular/core': { Injectable: () => target => target },
    'tabby-core': { ConfigService: class {} },
    './mcpLogger.service': { McpLoggerService: class {} }
});
const { McpConfigProvider } = loadTypeScript(path.join(root, 'src/services/mcpConfigProvider.ts'), {
    '@angular/core': { Injectable: () => () => {} },
    'tabby-core': { ConfigProvider: class {} }
});

const TLS_ON = { enabled: true, certPath: '', keyPath: '' };
const TLS_OFF = { enabled: false, certPath: '', keyPath: '' };
const DAY_MS = 24 * 60 * 60 * 1000;
// Key and certificate of the stand-in instance used by the probe and bridge tests
const staleInstanceCert = selfsigned.generate([{ name: 'commonName', value: 'stale-tabby-mcp' }])
    .then(pems => ({ key: pems.private, cert: pems.cert }));
const tests = [];
const test = (name, fn) => tests.push([name, fn]);

// ---- helpers --------------------------------------------------------------

/**
 * What a plugin sees of Tabby's configuration. Tabby hands out config.store
 * through a proxy that exposes only the keys a plugin declares as defaults;
 * anything else lives on the raw store `_store` alone, and that raw store is
 * what save() writes. This stand-in follows the same rule with the plugin's
 * real defaults, so a key without a default behaves here as it does in Tabby.
 */
class ConfigProxyLike {
    constructor(real, defaults) {
        for (const key of Object.keys(defaults)) {
            const value = defaults[key];
            const structural = value instanceof Object && !(value instanceof Array) && Object.keys(value).length > 0;
            if (structural) {
                real[key] = real[key] || {};
                const nested = new ConfigProxyLike(real[key], value);
                Object.defineProperty(this, key, { enumerable: true, get: () => nested });
            } else {
                Object.defineProperty(this, key, {
                    enumerable: true,
                    get: () => real[key] !== undefined ? real[key] : structuredClone(value),
                    set: assignment => { real[key] = assignment; }
                });
            }
        }
    }
}

/** Tabby's ConfigService with the given raw `mcp` section; `saved` holds what each save() wrote. */
function fakeConfig(mcp) {
    const config = {
        /** The raw store behind the proxy */
        _store: { mcp: { ...mcp } },
        saved: [],
        async save() {
            this.saved.push(JSON.parse(JSON.stringify(this._store)));
        }
    };
    config.store = new ConfigProxyLike(config._store, new McpConfigProvider().defaults);
    return config;
}

function fakeLogger() {
    const lines = [];
    const record = level => (message, ...args) => lines.push([level, message, ...args]);
    return { info: record('info'), warn: record('warn'), error: record('error'), debug: record('debug'), lines };
}

function listen(server, port = 0) {
    return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, '127.0.0.1', () => resolve(server.address().port));
    });
}

function close(server) {
    return new Promise(resolve => {
        server.closeAllConnections?.();
        server.close(() => resolve());
    });
}

async function freePort() {
    const probe = http.createServer();
    const port = await listen(probe);
    await close(probe);
    return port;
}

/** One loopback request; rejects with the socket or TLS error. `plain` forces HTTP. */
function request({ plain, ...options }, body = null) {
    return new Promise((resolve, reject) => {
        const req = (plain ? http : https).request({ host: '127.0.0.1', timeout: 3000, ...options }, res => {
            let data = '';
            res.on('data', chunk => { data += chunk; });
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, data }));
        });
        req.on('error', reject);
        req.on('timeout', () => req.destroy(new Error('Request timed out')));
        req.end(body);
    });
}

/** The JSON-RPC message a Streamable HTTP POST answered with (sent as an SSE `data` line). */
const messageOf = response => JSON.parse(response.data.split('\n').find(line => line.startsWith('data: ')).slice(6));

/**
 * Stand-in for a Tabby MCP instance: /health identifies it, /sse and
 * /messages carry one message round trip, /internal/shutdown checks the token.
 */
function tabbyLikeServer(keyAndCert, controlToken) {
    const streams = new Set();
    const seen = { shutdownToken: undefined, messages: [] };
    const handler = (req, res) => {
        if (req.url === '/health') {
            res.end(JSON.stringify({ server: 'Tabby MCP' }));
        } else if (req.url === '/sse') {
            res.writeHead(200, { 'Content-Type': 'text/event-stream' });
            res.write('event: endpoint\ndata: /messages?sessionId=test-session\n\n');
            streams.add(res);
            req.on('close', () => streams.delete(res));
        } else if (req.method === 'POST' && req.url.startsWith('/messages?sessionId=')) {
            let body = '';
            req.on('data', chunk => { body += chunk; });
            req.on('end', () => {
                seen.messages.push(body);
                res.end('Accepted');
                const reply = { jsonrpc: '2.0', id: JSON.parse(body).id, result: { ok: true } };
                for (const stream of streams) {
                    stream.write(`data: ${JSON.stringify(reply)}\n\n`);
                }
            });
        } else if (req.url === '/internal/shutdown') {
            seen.shutdownToken = req.headers['x-tabby-mcp-control-token'];
            res.statusCode = seen.shutdownToken === controlToken ? 202 : 403;
            res.end();
        } else {
            res.statusCode = 404;
            res.end();
        }
    };
    return { server: keyAndCert ? https.createServer(keyAndCert, handler) : http.createServer(handler), seen };
}

function startBridge(port) {
    const child = spawn(process.execPath, [path.join(root, 'scripts/stdio-bridge.js'), '--port', String(port)], { stdio: ['pipe', 'pipe', 'pipe'] });
    const bridge = { child, stdout: '', stderr: '' };
    child.stdout.on('data', chunk => { bridge.stdout += chunk; });
    child.stderr.on('data', chunk => { bridge.stderr += chunk; });
    return bridge;
}

async function stopBridge(bridge) {
    if (bridge.child.exitCode === null) {
        bridge.child.kill();
        await new Promise(resolve => bridge.child.once('exit', resolve));
    }
}

/** Poll `read` until `check` passes, or fail with everything that was read. */
async function until(read, check, what, timeoutMs = 5000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        const value = read();
        if (check(value)) {
            return value;
        }
        await new Promise(resolve => setTimeout(resolve, 20));
    }
    assert.fail(`${what} (timed out after ${timeoutMs} ms)\n${read()}`);
}

const replies = text => text.split('\n').filter(Boolean).map(line => {
    try {
        return JSON.parse(line);
    } catch {
        return null;
    }
}).filter(Boolean);

/** Send one JSON-RPC line through the bridge and return the reply from stdout. */
async function bridgeRoundTrip(bridge, id) {
    bridge.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method: 'ping' })}\n`);
    return until(
        () => replies(bridge.stdout).find(message => message.id === id),
        Boolean,
        'the bridge did not relay the reply'
    );
}

// ---- certificate material -------------------------------------------------

test('the auto-generated certificate covers this machine and verifies for its addresses', async () => {
    const home = path.join(tmp, 'auto');
    const material = await mcpTls.loadTlsMaterial(TLS_ON, { homeDir: home });
    const { certPath, keyPath } = mcpTls.autoCertificatePaths(home);
    assert.equal(material.certPath, certPath);
    assert.equal(fs.readFileSync(certPath, 'utf8'), material.cert);
    assert.equal(fs.readFileSync(keyPath, 'utf8'), material.key);
    if (process.platform !== 'win32') {
        assert.equal(fs.statSync(keyPath).mode & 0o777, 0o600, 'the private key must be owner-readable only');
    }

    const cert = new X509Certificate(material.cert);
    assert.equal(cert.ca, false);
    const lifetimeDays = (Date.parse(cert.validTo) - Date.parse(cert.validFrom)) / DAY_MS;
    assert.ok(Math.abs(lifetimeDays - 825) < 2, `unexpected certificate lifetime: ${lifetimeDays} days`);

    // One spelling for every address: the URL parser lowercases and compresses IPv6,
    // which the certificate spells out in full.
    const canonical = name => new URL(name.includes(':') ? `http://[${name}]` : `http://${name}`).hostname;
    const names = new Set(cert.subjectAltName.split(', ').map(entry => canonical(entry.replace(/^(DNS|IP Address):/, ''))));
    const lanAddresses = Object.values(os.networkInterfaces()).flat().filter(item => item && !item.internal).map(item => item.address);
    for (const name of ['localhost', '127.0.0.1', os.hostname(), ...lanAddresses]) {
        assert.ok(names.has(canonical(name)), `certificate does not cover ${name}`);
    }
});

test('the auto-generated certificate is reused until it is unreadable or expiring', async () => {
    const home = path.join(tmp, 'reuse');
    const load = () => mcpTls.loadTlsMaterial(TLS_ON, { homeDir: home });
    const first = await load();
    assert.equal((await load()).cert, first.cert, 'an existing certificate must be reused');

    const { certPath, keyPath } = mcpTls.autoCertificatePaths(home);
    const expiring = await selfsigned.generate(null, { notAfterDate: new Date(Date.now() + 10 * DAY_MS) });
    fs.writeFileSync(certPath, expiring.cert);
    fs.writeFileSync(keyPath, expiring.private);
    const renewed = await load();
    assert.notEqual(renewed.cert, expiring.cert, 'a certificate with under 30 days left must be replaced');
    assert.ok(Date.parse(new X509Certificate(renewed.cert).validTo) - Date.now() > 800 * DAY_MS);

    fs.writeFileSync(certPath, 'garbage');
    assert.notEqual((await load()).cert, renewed.cert, 'an unreadable certificate must be replaced');
});

test('custom certificate paths take precedence and never fall back silently', async () => {
    const home = path.join(tmp, 'custom');
    const own = await selfsigned.generate([{ name: 'commonName', value: 'company-ca-signed' }]);
    const certPath = path.join(home, 'server.pem');
    const keyPath = path.join(home, 'server-key.pem');
    fs.mkdirSync(home, { recursive: true });
    fs.writeFileSync(certPath, own.cert);
    fs.writeFileSync(keyPath, own.private);
    const autoCertPath = mcpTls.autoCertificatePaths(home).certPath;

    const material = await mcpTls.loadTlsMaterial({ ...TLS_ON, certPath, keyPath }, { homeDir: home });
    assert.equal(material.cert, own.cert);
    assert.equal(material.certPath, certPath);
    assert.equal(fs.existsSync(autoCertPath), false, 'the auto-generated certificate must not be created');

    const expectRefusal = async (tls, code, what) => {
        await assert.rejects(mcpTls.loadTlsMaterial(tls, { homeDir: home }), { code }, what);
        assert.equal(fs.existsSync(autoCertPath), false, `${what}: no fallback to the auto-generated certificate`);
    };
    await expectRefusal({ ...TLS_ON, certPath, keyPath: '' }, mcpTls.TLS_CERT_PATHS_INCOMPLETE, 'one path is not enough');
    await expectRefusal({ ...TLS_ON, certPath: `  ${certPath}  `, keyPath: ' ' }, mcpTls.TLS_CERT_PATHS_INCOMPLETE,
        'paths are trimmed before they count as set');
    await expectRefusal({ ...TLS_ON, certPath, keyPath: path.join(home, 'missing.pem') }, mcpTls.TLS_CERT_UNREADABLE,
        'a missing key file');
    fs.writeFileSync(certPath, 'not a certificate');
    await expectRefusal({ ...TLS_ON, certPath, keyPath }, mcpTls.TLS_CERT_UNREADABLE, 'a malformed certificate');
});

test('certificate info and regeneration follow the settings', async () => {
    const home = path.join(tmp, 'manage');
    assert.equal(mcpTls.getCertificateInfo(TLS_OFF, { homeDir: home }), undefined);

    const first = await mcpTls.loadTlsMaterial(TLS_ON, { homeDir: home });
    assert.deepEqual(mcpTls.getCertificateInfo(TLS_ON, { homeDir: home }),
        { certPath: first.certPath, notAfter: new X509Certificate(first.cert).validTo });

    // With custom paths there is nothing to delete: regeneration is a restart only.
    const custom = { ...TLS_ON, certPath: path.join(home, 'c.pem'), keyPath: path.join(home, 'k.pem') };
    mcpTls.removeAutoGeneratedCertificate(custom, { homeDir: home });
    assert.equal(fs.existsSync(first.certPath), true);
    assert.deepEqual(mcpTls.getCertificateInfo(custom, { homeDir: home }), { certPath: custom.certPath },
        'an unreadable custom certificate reports its path only');

    mcpTls.removeAutoGeneratedCertificate(TLS_ON, { homeDir: home });
    assert.equal(fs.existsSync(first.certPath), false);
    assert.notEqual((await mcpTls.loadTlsMaterial(TLS_ON, { homeDir: home })).cert, first.cert);
});

// ---- server ---------------------------------------------------------------

test('a non-loopback bind is refused without HTTPS, before anything listens', async () => {
    const logger = fakeLogger();
    const service = new McpService(fakeConfig({ port: await freePort(), bindAddress: '0.0.0.0', tls: TLS_OFF }), logger);
    await assert.rejects(service.startServer(), { code: 'INSECURE_BIND_REFUSED' });
    assert.equal(service.isServerRunning(), false);
    assert.ok(logger.lines.some(([level, message]) => level === 'error' && message.includes('enable HTTPS')),
        'the log must say how to fix it');
});

test('an unusable certificate stops the start instead of falling back', async () => {
    const missing = path.join(tmp, 'missing.pem');
    const service = new McpService(
        fakeConfig({ port: await freePort(), bindAddress: '127.0.0.1', tls: { ...TLS_ON, certPath: missing, keyPath: missing } }),
        fakeLogger()
    );
    await assert.rejects(service.startServer(), { code: 'TLS_ENABLED_BUT_CERT_UNREADABLE' });
    assert.equal(service.isServerRunning(), false);
});

test('a wide bind requires the API key for local requests too, without one being started', () => {
    // Decided per request from the configured bind address, so nothing has to listen on 0.0.0.0.
    const statusFor = (bindAddress, headers = {}) => {
        const service = new McpService(
            fakeConfig({ bindAddress, tls: TLS_ON, authentication: { enabled: false, apiKeys: [] } }),
            fakeLogger()
        );
        const res = {
            statusCode: 200,
            status(code) { this.statusCode = code; return this; },
            json() { return this; }
        };
        service.authenticateRequest({ headers, socket: { remoteAddress: '127.0.0.1' } }, res);
        return res.statusCode;
    };
    assert.equal(statusFor('127.0.0.1'), 200, 'on a loopback bind the key is optional');
    assert.equal(statusFor('0.0.0.0'), 401, 'bound to every interface, a loopback request needs the key');
    assert.equal(statusFor('192.168.1.10'), 401, 'bound to a specific address, a loopback request needs the key');
});

test('HTTPS on loopback serves TLS only and keeps API key authentication', async () => {
    const legacyToken = 'f'.repeat(64);
    const config = fakeConfig({
        port: await freePort(),
        bindAddress: '127.0.0.1',
        tls: TLS_ON,
        authentication: { enabled: true, apiKeys: [] },
        // This fork's pre-1.9 setting: one Bearer token stored in plaintext.
        auth: { enabled: true, token: legacyToken }
    });
    const service = new McpService(config, fakeLogger());
    // The premise this import has to live with: `auth` is no longer in the plugin's
    // defaults, so Tabby's proxy does not show it and only the raw store has it.
    assert.equal(config.store.mcp.auth, undefined, 'premise: Tabby does not expose a key without a default');
    assert.equal(config._store.mcp.auth.token, legacyToken, 'premise: the raw store still has it');
    // One tool, so the session advertises the tools capability and a call can be made end to end.
    service.registerToolCategory({
        name: 'test',
        mcpTools: [{
            name: 'ping',
            description: 'Answers with a fixed string',
            schema: {},
            handler: async () => ({ content: [{ type: 'text', text: 'pong over TLS' }] })
        }]
    });
    await service.startServer();
    try {
        assert.equal(service.getUrlScheme(), 'https');
        const { port } = config.store.mcp;
        const ca = fs.readFileSync(mcpTls.autoCertificatePaths().certPath);

        const health = await request({ port, path: '/health', ca });
        assert.equal(health.status, 200);
        assert.equal(JSON.parse(health.data).server, 'Tabby MCP');

        const untrusted = await request({ port, path: '/health' }).then(() => null, error => error.code);
        assert.ok(['DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN'].includes(untrusted),
            `a client that does not trust the certificate must be rejected, got ${untrusted}`);
        const plaintext = await request({ port, path: '/health', plain: true }).then(result => result.status, error => error.code);
        assert.notEqual(plaintext, 200, 'plain HTTP must not reach the server');

        // A real handshake for each DNS name of this machine, plus a name the certificate lacks.
        const handshakeAs = servername => request({ port, path: '/health', ca, servername }).then(result => result.status, error => error.code);
        assert.equal(await handshakeAs('localhost'), 200);
        assert.equal(await handshakeAs(os.hostname()), 200);
        assert.equal(await handshakeAs('other-host.invalid'), 'ERR_TLS_CERT_ALTNAME_INVALID');

        // An MCP session over HTTPS: initialize opens it, tools/list needs its id.
        const post = (message, authorization, sessionId) => {
            const body = JSON.stringify(message);
            return request({
                port,
                path: '/mcp',
                method: 'POST',
                ca,
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json, text/event-stream',
                    'Content-Length': Buffer.byteLength(body),
                    ...(authorization ? { Authorization: authorization } : {}),
                    ...(sessionId ? { 'mcp-session-id': sessionId, 'mcp-protocol-version': '2025-03-26' } : {})
                }
            }, body);
        };
        const initialize = {
            jsonrpc: '2.0', id: 1, method: 'initialize',
            params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'tls-test', version: '1.0' } }
        };
        assert.equal((await post(initialize)).status, 401, 'a request without a key is rejected');
        assert.equal((await post(initialize, `Bearer ${'a'.repeat(64)}`)).status, 401, 'an unknown key is rejected');

        const opened = await post(initialize, `Bearer ${legacyToken}`);
        assert.equal(opened.status, 200, 'the imported token authenticates');
        assert.equal(messageOf(opened).result.serverInfo.name, 'Tabby MCP');
        const key = `Bearer ${legacyToken}`;
        const sessionId = opened.headers['mcp-session-id'];
        const listed = await post({ jsonrpc: '2.0', id: 2, method: 'tools/list' }, key, sessionId);
        assert.deepEqual(messageOf(listed).result.tools.map(tool => tool.name), ['ping']);
        const called = await post({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'ping', arguments: {} } }, key, sessionId);
        assert.equal(messageOf(called).result.content[0].text, 'pong over TLS');
    } finally {
        await service.stopServer();
    }

    const [imported] = service.listApiKeys();
    const keyHash = createHash('sha256').update(legacyToken, 'utf8').digest('hex');
    assert.equal(imported.keyHash, keyHash);
    assert.equal(imported.keyPrefix, legacyToken.slice(0, 8));
    const persisted = config.saved.at(-1).mcp;
    assert.equal(persisted.auth, undefined, 'the plaintext token is removed');
    assert.ok(persisted.authentication.apiKeys.some(key => key.keyHash === keyHash), 'the imported key is persisted');
    assert.ok(!JSON.stringify(config.saved.at(-1)).includes(legacyToken), 'nothing stored still contains the token');
});

test('handover probes reach a stale instance on whichever scheme it speaks', async () => {
    const token = 'c'.repeat(32);
    const logger = fakeLogger();

    // Configured for HTTPS, the instance holding the port speaks plain HTTP.
    const plain = tabbyLikeServer(null, token);
    const plainPort = await listen(plain.server);
    const tlsService = new McpService(fakeConfig({ port: plainPort, bindAddress: '127.0.0.1', tls: TLS_ON }), logger);
    assert.equal(await tlsService.findStaleMcpInstance(plainPort), 'http');
    assert.equal(await tlsService.requestStaleInstanceShutdown(plainPort, 'http'), false, 'no control token, no request');
    assert.equal(plain.seen.shutdownToken, undefined);
    tlsService.controlToken = 'w'.repeat(32);
    assert.equal(await tlsService.requestStaleInstanceShutdown(plainPort, 'http'), false, 'a wrong token is refused');
    tlsService.controlToken = token;
    assert.equal(await tlsService.requestStaleInstanceShutdown(plainPort, 'http'), true);
    assert.equal(plain.seen.shutdownToken, token);

    // Configured for HTTP, the instance holding the port speaks HTTPS.
    const secure = tabbyLikeServer(await staleInstanceCert, token);
    const securePort = await listen(secure.server);
    const plainService = new McpService(fakeConfig({ port: securePort, bindAddress: '127.0.0.1', tls: TLS_OFF }), logger);
    assert.equal(await plainService.findStaleMcpInstance(securePort), 'https');
    plainService.controlToken = token;
    assert.equal(await plainService.requestStaleInstanceShutdown(securePort, 'https'), true);
    assert.equal(secure.seen.shutdownToken, token);

    // Something else on the port is not a Tabby MCP instance.
    const foreign = http.createServer((req, res) => res.end(JSON.stringify({ server: 'other' })));
    const foreignPort = await listen(foreign);
    try {
        assert.equal(await plainService.findStaleMcpInstance(foreignPort), undefined);
    } finally {
        await Promise.all([close(plain.server), close(secure.server), close(foreign)]);
    }
});

// ---- STDIO bridge ---------------------------------------------------------

test('STDIO bridge detects HTTPS and relays a message round trip', async () => {
    const mock = tabbyLikeServer(await staleInstanceCert);
    const port = await listen(mock.server);
    const bridge = startBridge(port);
    try {
        assert.deepEqual((await bridgeRoundTrip(bridge, 1)).result, { ok: true });
        assert.equal(JSON.parse(mock.seen.messages[0]).method, 'ping');
        assert.match(bridge.stderr, /Detected https transport/);
    } finally {
        await stopBridge(bridge);
        await close(mock.server);
    }
});

test('STDIO bridge falls back to HTTP when the server speaks it', async () => {
    const mock = tabbyLikeServer(null);
    const port = await listen(mock.server);
    const bridge = startBridge(port);
    try {
        assert.deepEqual((await bridgeRoundTrip(bridge, 2)).result, { ok: true });
        assert.equal(mock.seen.messages.length, 1);
        assert.match(bridge.stderr, /Detected http transport/);
    } finally {
        await stopBridge(bridge);
        await close(mock.server);
    }
});

test('STDIO bridge keeps looking for the server when none is running yet', async () => {
    const port = await freePort();
    const bridge = startBridge(port);
    let mock;
    try {
        await until(() => bridge.stderr, text => text.includes('Cannot connect to MCP server'), 'the missing server was not reported');
        mock = tabbyLikeServer(await staleInstanceCert);
        await listen(mock.server, port);
        assert.deepEqual((await bridgeRoundTrip(bridge, 3)).result, { ok: true });
        assert.equal(mock.seen.messages.length, 1);
    } finally {
        await stopBridge(bridge);
        if (mock) {
            await close(mock.server);
        }
    }
});

test('STDIO bridge re-detects the scheme when the server restarts on the other one', async () => {
    const secure = tabbyLikeServer(await staleInstanceCert);
    const port = await listen(secure.server);
    const bridge = startBridge(port);
    let plain;
    try {
        await bridgeRoundTrip(bridge, 4);
        await close(secure.server);
        await until(() => bridge.stderr, text => text.includes('SSE connection closed'), 'the closed stream was not noticed');

        plain = tabbyLikeServer(null);
        await listen(plain.server, port);
        assert.deepEqual((await bridgeRoundTrip(bridge, 5)).result, { ok: true });
        assert.equal(JSON.parse(plain.seen.messages[0]).id, 5);
        assert.match(bridge.stderr, /Detected https transport[\s\S]*Detected http transport/);
    } finally {
        await stopBridge(bridge);
        if (plain) {
            await close(plain.server);
        }
    }
});

(async () => {
    let failed = false;
    try {
        for (const [name, fn] of tests) {
            await fn();
            process.stdout.write(`✓ ${name}\n`);
        }
        process.stdout.write(`All ${tests.length} TLS checks passed.\n`);
    } catch (error) {
        failed = true;
        console.error(error);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
    // A test that leaked a server or bridge must not hang the suite.
    process.exit(failed ? 1 : 0);
})();
