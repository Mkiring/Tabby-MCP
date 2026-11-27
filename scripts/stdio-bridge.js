#!/usr/bin/env node

/**
 * Tabby MCP STDIO Bridge
 * 
 * This script provides STDIO transport for MCP clients that don't support SSE.
 * It acts as a bridge between stdin/stdout and the Tabby MCP SSE server.
 * 
 * Usage:
 *   node stdio-bridge.js [--port 3001] [--host localhost] [--proto auto|http|https]
 *
 * --proto auto (the default) asks the server which scheme it speaks. A loopback
 * host's self-signed certificate is accepted without verification; other hosts
 * are verified, so trust the certificate first, e.g.
 * NODE_EXTRA_CA_CERTS=~/.tabby-mcp/certs/cert.pem.
 * 
 * For Claude Desktop mcp.json:
 *   {
 *     "mcpServers": {
 *       "tabby-mcp-server": {
 *         "command": "node",
 *         "args": ["/path/to/tabby-mcp-server/scripts/stdio-bridge.js"]
 *       }
 *     }
 *   }
 */

const http = require('http');
const https = require('https');
const readline = require('readline');

// Configuration - match the server's loopback-only bind
const DEFAULT_PORT = 3001;
const DEFAULT_HOST = '127.0.0.1';

// Parse command line arguments
function parseArgs() {
    const args = process.argv.slice(2);
    let port = DEFAULT_PORT;
    let host = DEFAULT_HOST;
    let proto = 'auto';

    for (let i = 0; i < args.length; i++) {
        if (args[i] === '--port' && args[i + 1]) {
            port = parseInt(args[i + 1], 10);
            i++;
        } else if (args[i] === '--host' && args[i + 1]) {
            host = args[i + 1];
            i++;
        } else if (args[i] === '--proto' && args[i + 1]) {
            proto = args[i + 1];
            i++;
        }
    }

    return { port, host, proto };
}

const config = parseArgs();
// The server's scheme once it is known; with --proto auto it stays null until
// /health answers, so an unreachable server is probed again.
let activeProto = config.proto === 'auto' ? null : config.proto;
const LOOPBACK_HOSTS = ['127.0.0.1', 'localhost', '::1'];

function currentProto() {
    return activeProto || 'https';
}

function baseUrl() {
    return `${currentProto()}://${config.host}:${config.port}`;
}

// Session state for SSE connection
let sessionId = null;
let sseConnection = null;
let connectingPromise = null;
let reconnectTimer = null;
let stopping = false;

// Log to stderr (so it doesn't interfere with STDIO protocol)
function log(message) {
    process.stderr.write(`[stdio-bridge] ${message}\n`);
}

// Send JSON-RPC response to stdout
function sendResponse(response) {
    const json = JSON.stringify(response);
    process.stdout.write(json + '\n');
}

// Options for a request over the given scheme
function requestOptions(proto, options) {
    const result = { ...options };
    if (proto === 'https' && LOOPBACK_HOSTS.includes(config.host)) {
        // The auto-generated certificate is self-signed. Only a loopback host,
        // where the peer is this machine, is trusted without verifying it.
        result.rejectUnauthorized = false;
    }
    return result;
}

// Issue one request over the given scheme and resolve with the response
function rawRequest(proto, options, body = null) {
    const lib = proto === 'https' ? https : http;
    return new Promise((resolve, reject) => {
        const req = lib.request(requestOptions(proto, options), resolve);
        req.on('error', reject);

        if (body) {
            req.write(JSON.stringify(body));
        }

        req.end();
    });
}

// Response body as text
function readBody(res) {
    return new Promise((resolve, reject) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => resolve(data));
        res.on('error', reject);
        res.on('aborted', () => reject(new Error('Response aborted')));
    });
}

// Return the scheme if the server answers /health over it. A TLS server resets
// a plain HTTP request and the other way round, so only the right one answers.
async function probeProto(proto) {
    try {
        const res = await rawRequest(proto, {
            hostname: config.host,
            port: config.port,
            path: '/health',
            method: 'GET',
            timeout: 2000
        });
        await readBody(res);
        return proto;
    } catch {
        return null;
    }
}

// Forget a detected scheme once the connection ends: the server may come back
// with HTTPS switched on or off.
function forgetProto() {
    if (config.proto === 'auto') {
        activeProto = null;
    }
}

// Scheme the server speaks. With --proto auto, https is tried before http and
// the answer is kept only while the connection is up.
async function detectProto() {
    if (activeProto) {
        return activeProto;
    }
    for (const proto of ['https', 'http']) {
        const found = await probeProto(proto);
        if (found) {
            activeProto = found;
            log(`Detected ${found} transport`);
            return found;
        }
    }
    // Unknown: assume https for this attempt and probe again next time.
    return currentProto();
}

// Make HTTP(S) request to MCP server
async function httpRequest(method, path, body = null) {
    const proto = await detectProto();
    const url = new URL(path, `http://${config.host}:${config.port}`);

    const res = await rawRequest(proto, {
        hostname: url.hostname,
        port: url.port,
        path: url.pathname + url.search,
        method: method,
        headers: {
            'Content-Type': 'application/json',
            'Accept': 'application/json'
        }
    }, body);

    const data = await readBody(res);
    try {
        return { status: res.statusCode, data: data ? JSON.parse(data) : null };
    } catch (e) {
        return { status: res.statusCode, data: data };
    }
}

// Connect to SSE endpoint and handle events. Concurrent callers share one attempt.
function connectSSE() {
    if (sessionId && sseConnection && !sseConnection.destroyed) {
        return Promise.resolve(sessionId);
    }
    if (connectingPromise) {
        return connectingPromise;
    }

    connectingPromise = detectProto().then(() => new Promise((resolve, reject) => {
        const url = new URL('/sse', baseUrl());
        let settled = false;
        let sessionTimeout;

        log(`Connecting to SSE: ${url.href}`);

        const lib = currentProto() === 'https' ? https : http;
        const req = lib.get(url.href, requestOptions(currentProto(), {}), (res) => {
            if (res.statusCode !== 200) {
                res.resume();
                settled = true;
                forgetProto();
                reject(new Error(`SSE connection failed: ${res.statusCode}`));
                return;
            }

            sseConnection = res;
            let buffer = '';

            sessionTimeout = setTimeout(() => {
                if (!settled) {
                    settled = true;
                    req.destroy();
                    reject(new Error('Timed out waiting for SSE session ID'));
                }
            }, 5000);

            res.on('data', (chunk) => {
                buffer += chunk.toString();

                // Process complete SSE lines. The endpoint event contains the
                // /messages URL and subsequent message events contain JSON-RPC.
                const lines = buffer.split('\n');
                buffer = lines.pop() || '';

                for (const line of lines) {
                    if (line.startsWith('data: ')) {
                        const payload = line.slice(6);
                        try {
                            handleSSEMessage(JSON.parse(payload));
                        } catch {
                            // Endpoint events are URLs, heartbeat comments are non-JSON
                        }
                    }

                    if (line.includes('sessionId=')) {
                        const match = line.match(/[?&]sessionId=([a-zA-Z0-9-]+)/);
                        if (match) {
                            sessionId = match[1];
                            log(`Session ID: ${sessionId}`);
                            if (!settled) {
                                settled = true;
                                clearTimeout(sessionTimeout);
                                resolve(sessionId);
                            }
                        }
                    }
                }
            });

            res.on('error', (err) => {
                log(`SSE error: ${err.message}`);
            });

            res.on('close', () => {
                clearTimeout(sessionTimeout);
                forgetProto();
                sseConnection = null;
                sessionId = null;
                log('SSE connection closed');
                if (!settled) {
                    settled = true;
                    reject(new Error('SSE connection closed before session initialization'));
                }
                if (!stopping) {
                    scheduleReconnect();
                }
            });
        });

        req.on('error', (error) => {
            clearTimeout(sessionTimeout);
            forgetProto();
            if (!settled) {
                settled = true;
                reject(error);
            }
        });
    })).finally(() => {
        connectingPromise = null;
    });

    return connectingPromise;
}

function scheduleReconnect() {
    if (stopping || reconnectTimer) return;
    reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        connectSSE().catch(error => {
            log(`Reconnect failed: ${error.message}`);
            scheduleReconnect();
        });
    }, 5000);
}

// Handle incoming SSE message
function handleSSEMessage(data) {
    // Forward SSE messages as JSON-RPC notifications
    sendResponse(data);
}

// Send message to MCP server via POST
async function sendToServer(message) {
    if (!sessionId) {
        log('No session ID, establishing SSE connection...');
        await connectSSE();
    }

    const response = await httpRequest('POST', `/messages?sessionId=${sessionId}`, message);
    if (response.status < 200 || response.status >= 300) {
        const detail = typeof response.data === 'string' ? response.data : JSON.stringify(response.data);
        throw new Error(`MCP server returned HTTP ${response.status}${detail ? `: ${detail}` : ''}`);
    }
    // Legacy SSE responses arrive exclusively on the SSE stream. Do not write
    // the POST acknowledgement body (often "Accepted") to stdout: doing so
    // corrupts the newline-delimited JSON-RPC protocol and can duplicate replies.
}

// Handle JSON-RPC request from stdin
async function handleRequest(request) {
    try {
        await sendToServer(request);
    } catch (error) {
        log(`Error handling request: ${error.message}`);
        sendResponse({
            jsonrpc: '2.0',
            id: request.id,
            error: {
                code: -32603,
                message: error.message
            }
        });
    }
}

// Main entry point
async function main() {
    log(`Starting STDIO bridge for Tabby MCP at ${baseUrl()}`);

    // Check if server is running
    try {
        const health = await httpRequest('GET', '/health');
        if (health.status !== 200) {
            log('Warning: MCP server may not be running. Start Tabby and enable MCP server.');
        } else {
            log('MCP server is running');
        }
    } catch (error) {
        log(`Warning: Cannot connect to MCP server at ${baseUrl()}`);
        log('Make sure Tabby is running and MCP server is started.');
    }

    // Connect to SSE
    try {
        await connectSSE();
    } catch (error) {
        log(`SSE connection error: ${error.message}`);
    }

    // Read from stdin
    const rl = readline.createInterface({
        input: process.stdin,
        output: process.stdout,
        terminal: false
    });

    rl.on('line', async (line) => {
        if (!line.trim()) return;

        try {
            const request = JSON.parse(line);
            await handleRequest(request);
        } catch (error) {
            log(`Invalid JSON: ${error.message}`);
        }
    });

    const shutdown = (reason) => {
        if (stopping) return;
        stopping = true;
        log(`${reason}, exiting`);
        if (reconnectTimer) clearTimeout(reconnectTimer);
        if (sseConnection) sseConnection.destroy();
        process.exit(0);
    };

    rl.on('close', () => shutdown('STDIO closed'));

    // Handle termination
    process.on('SIGINT', () => shutdown('Received SIGINT'));
    process.on('SIGTERM', () => shutdown('Received SIGTERM'));
}

main().catch(error => {
    log(`Fatal error: ${error.message}`);
    process.exit(1);
});
