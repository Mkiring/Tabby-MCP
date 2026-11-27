import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { X509Certificate } from 'crypto';
import * as selfsigned from 'selfsigned';

/**
 * HTTPS transport material for the MCP server.
 *
 * Nothing here knows about Angular or Tabby: McpService passes the `mcp.tls`
 * config section in and gets key and certificate PEM strings out. A failure
 * always throws an Error whose message and code are one of the TLS_* constants
 * below. The server never falls back to another certificate, or to plaintext,
 * on its own.
 */

/** config.store.mcp.tls */
export interface McpTlsConfig {
    enabled?: boolean;
    certPath?: string;
    keyPath?: string;
}

/** Private key and certificate the HTTPS server is created with */
export interface TlsMaterial {
    key: string;
    cert: string;
    /** File clients can trust, for example through NODE_EXTRA_CA_CERTS */
    certPath: string;
}

/** What the Settings page shows about the active certificate */
export interface TlsCertificateInfo {
    certPath: string;
    /** Missing when the file cannot be read or parsed */
    notAfter?: string;
}

/** The subset of McpLoggerService used here */
export interface TlsLogger {
    info(message: string, ...args: any[]): void;
    error(message: string, ...args: any[]): void;
}

export interface TlsOptions {
    /** Home directory; the auto-generated certificate lives in ~/.tabby-mcp/certs */
    homeDir?: string;
    logger?: TlsLogger;
}

/** Exactly one of the two custom certificate paths is set */
export const TLS_CERT_PATHS_INCOMPLETE = 'TLS_CERT_PATHS_INCOMPLETE';
/** The custom certificate or key cannot be read or parsed */
export const TLS_CERT_UNREADABLE = 'TLS_ENABLED_BUT_CERT_UNREADABLE';
/** The auto-generated certificate could not be written */
export const TLS_CERT_WRITE_FAILED = 'TLS_CERT_WRITE_FAILED';

/** An auto-generated certificate with less validity left than this is replaced */
const MINIMUM_VALIDITY_MS = 30 * 24 * 60 * 60 * 1000;
/** Lifetime of the auto-generated certificate */
const CERTIFICATE_LIFETIME_MS = 825 * 24 * 60 * 60 * 1000;

function tlsError(code: string): Error {
    const error = new Error(code) as Error & { code?: string };
    error.code = code;
    return error;
}

export function isTlsEnabled(tls: McpTlsConfig | undefined): boolean {
    return tls?.enabled === true;
}

/**
 * The custom certificate paths must be either both set or both empty.
 * Returns an error code, or null when the setting is consistent.
 */
export function customCertificateProblem(tls: McpTlsConfig | undefined): string | null {
    const hasCertificate = Boolean((tls?.certPath || '').trim());
    const hasKey = Boolean((tls?.keyPath || '').trim());
    return hasCertificate === hasKey ? null : TLS_CERT_PATHS_INCOMPLETE;
}

/** Where the auto-generated self-signed certificate lives */
export function autoCertificatePaths(homeDir: string = os.homedir()): { certPath: string, keyPath: string } {
    const directory = path.join(homeDir, '.tabby-mcp', 'certs');
    return {
        certPath: path.join(directory, 'cert.pem'),
        keyPath: path.join(directory, 'key.pem')
    };
}

/** Read and parse a key and certificate pair; throws when either is unusable */
function readKeyAndCertificate(certPath: string, keyPath: string): TlsMaterial {
    const cert = fs.readFileSync(certPath, 'utf8');
    const key = fs.readFileSync(keyPath, 'utf8');
    new X509Certificate(cert); // throws on malformed PEM
    return { key, cert, certPath };
}

/**
 * Resolve TLS material: custom cert/key paths take precedence; otherwise a
 * self-signed certificate is generated and persisted under ~/.tabby-mcp/certs
 * with SANs covering localhost, the hostname, and every non-internal interface
 * address.
 */
export async function loadTlsMaterial(tls: McpTlsConfig | undefined, options: TlsOptions = {}): Promise<TlsMaterial> {
    const logger = options.logger;
    const customCertPath = (tls?.certPath || '').trim();
    const customKeyPath = (tls?.keyPath || '').trim();
    if (customCertPath && customKeyPath) {
        try {
            const material = readKeyAndCertificate(customCertPath, customKeyPath);
            logger?.info(`Using custom TLS certificate: ${customCertPath}`);
            return material;
        } catch (error) {
            logger?.error(`Failed to load custom TLS certificate/key (${customCertPath}, ${customKeyPath}):`, error);
            throw tlsError(TLS_CERT_UNREADABLE);
        }
    }
    const problem = customCertificateProblem(tls);
    if (problem) {
        // Refuse rather than serve the auto-generated certificate while the
        // Settings page shows a custom one.
        logger?.error('HTTPS needs both a certificate and a private key path: set both or leave both empty '
            + `(${customCertPath || 'no certificate path'}, ${customKeyPath || 'no key path'})`);
        throw tlsError(problem);
    }

    const { certPath, keyPath } = autoCertificatePaths(options.homeDir);
    try {
        const material = readKeyAndCertificate(certPath, keyPath);
        const expiresAt = new Date(new X509Certificate(material.cert).validTo).getTime();
        if (expiresAt - Date.now() < MINIMUM_VALIDITY_MS) {
            throw new Error('certificate expires in under 30 days');
        }
        return material;
    } catch {
        // Missing, unreadable or expiring: regenerate below.
    }

    const altNames: { type: 2 | 7, value?: string, ip?: string }[] = [
        { type: 2, value: 'localhost' },
        { type: 7, ip: '127.0.0.1' }
    ];
    const hostname = os.hostname();
    if (hostname) {
        altNames.push({ type: 2, value: hostname });
    }
    const covered = new Set<string>(['localhost', '127.0.0.1', hostname]);
    for (const interfaces of Object.values(os.networkInterfaces())) {
        for (const iface of interfaces ?? []) {
            if (iface.internal || covered.has(iface.address)) {
                continue;
            }
            covered.add(iface.address);
            altNames.push({ type: 7, ip: iface.address });
        }
    }

    logger?.info(`Generating self-signed certificate (valid 825 days, SANs: ${[...covered].join(', ')})`);
    const pems = await selfsigned.generate(
        [{ name: 'commonName', value: 'tabby-mcp' }],
        {
            keySize: 2048,
            algorithm: 'sha256',
            notAfterDate: new Date(Date.now() + CERTIFICATE_LIFETIME_MS),
            extensions: [{ name: 'subjectAltName', altNames }]
        }
    );

    try {
        fs.mkdirSync(path.dirname(certPath), { recursive: true });
        // mode applies when the file is created, so the private key is never
        // world-readable, even briefly, whatever the umask is.
        fs.writeFileSync(certPath, pems.cert, { mode: 0o600 });
        fs.writeFileSync(keyPath, pems.private, { mode: 0o600 });
        // Also tightens files that already existed with wider permissions.
        fs.chmodSync(certPath, 0o600);
        fs.chmodSync(keyPath, 0o600);
    } catch (error) {
        logger?.error(`Failed to persist generated certificate in ${path.dirname(certPath)}:`, error);
        throw tlsError(TLS_CERT_WRITE_FAILED);
    }
    logger?.info(`Self-signed certificate written: ${certPath} (trust it via NODE_EXTRA_CA_CERTS)`);
    return { key: pems.private, cert: pems.cert, certPath };
}

/** Certificate path and expiry for the Settings page; undefined while HTTPS is off */
export function getCertificateInfo(tls: McpTlsConfig | undefined, options: TlsOptions = {}): TlsCertificateInfo | undefined {
    if (!isTlsEnabled(tls)) {
        return undefined;
    }
    const certPath = (tls?.certPath || '').trim() || autoCertificatePaths(options.homeDir).certPath;
    try {
        return { certPath, notAfter: new X509Certificate(fs.readFileSync(certPath)).validTo };
    } catch {
        return { certPath };
    }
}

/**
 * Delete the auto-generated certificate so the next server start creates a
 * new one. With custom certificate paths there is nothing to delete.
 */
export function removeAutoGeneratedCertificate(tls: McpTlsConfig | undefined, options: TlsOptions = {}): void {
    if ((tls?.certPath || '').trim() || (tls?.keyPath || '').trim()) {
        return;
    }
    const { certPath, keyPath } = autoCertificatePaths(options.homeDir);
    fs.rmSync(certPath, { force: true });
    fs.rmSync(keyPath, { force: true });
}
