import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

export type AuthRole = 'operator';

export interface StoredAuthCredential {
  saltHex: string;
  hashHex: string;
  claimedAt: string;
}

export interface AuthSessionPayload {
  sub: string;
  role: AuthRole;
  iat: number;
  exp: number;
}

export interface AuthStatus {
  envConfigured: boolean;
  claimed: boolean;
  authenticated: boolean;
  role: AuthRole | null;
  requiresSetup: boolean;
}

const TOKEN_TTL_MS = 8 * 60 * 60 * 1000;
const MIN_PASSPHRASE_LENGTH = 8;

export function hashPassphrase(passphrase: string, saltHex?: string): { saltHex: string; hashHex: string } {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const derived = crypto.scryptSync(passphrase, salt, 64, { N: 16384, r: 8, p: 1 });
  return { saltHex: salt.toString('hex'), hashHex: derived.toString('hex') };
}

export function verifyPassphraseHash(passphrase: string, credential: StoredAuthCredential): boolean {
  try {
    const candidate = crypto.scryptSync(passphrase, Buffer.from(credential.saltHex, 'hex'), 64, {
      N: 16384,
      r: 8,
      p: 1,
    });
    const stored = Buffer.from(credential.hashHex, 'hex');
    if (candidate.length !== stored.length) return false;
    return crypto.timingSafeEqual(candidate, stored);
  } catch {
    return false;
  }
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const bufB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(bufA, bufB);
}

function base64UrlEncode(input: string | Buffer): string {
  return Buffer.from(input).toString('base64url');
}

function base64UrlDecode(input: string): string {
  return Buffer.from(input, 'base64url').toString('utf8');
}

/**
 * Stateless HMAC-SHA256 Bearer session & operator credential service.
 * - `process.env.AEGIS_ADMIN_PASSCODE` always overrides any claimed fallback hash.
 * - When unset and unclaimed, supports a one-time atomic setup claim that stores
 *   only a salted scrypt hash via caller persistence callbacks.
 * - Session signing key comes from `AEGIS_SESSION_SECRET` or ephemeral CSPRNG bytes.
 */
export class AuthService {
  private readonly sessionSecret: Buffer;
  private readonly getCredential: () => StoredAuthCredential | null;
  private readonly saveCredential: (cred: StoredAuthCredential) => void;

  constructor(options: {
    getCredential: () => StoredAuthCredential | null;
    saveCredential: (cred: StoredAuthCredential) => void;
    sessionSecret?: string;
  }) {
    this.getCredential = options.getCredential;
    this.saveCredential = options.saveCredential;
    const rawSecret = options.sessionSecret ?? process.env.AEGIS_SESSION_SECRET;
    this.sessionSecret = rawSecret && rawSecret.trim().length >= 16
      ? crypto.createHash('sha256').update(rawSecret.trim(), 'utf8').digest()
      : crypto.randomBytes(32);
  }

  public isEnvConfigured(): boolean {
    const passcode = process.env.AEGIS_ADMIN_PASSCODE;
    return typeof passcode === 'string' && passcode.trim().length > 0;
  }

  public isClaimed(): boolean {
    return this.getCredential() !== null;
  }

  public getStatus(req: Request): AuthStatus {
    const session = this.verifyRequest(req);
    const envConfigured = this.isEnvConfigured();
    const claimed = this.isClaimed();
    return {
      envConfigured,
      claimed,
      authenticated: session !== null,
      role: session?.role ?? null,
      requiresSetup: !envConfigured && !claimed,
    };
  }

  public setupFirstOperator(passphrase: string): { token: string; role: AuthRole; expiresAt: string } {
    if (this.isEnvConfigured()) {
      throw new Error('Operator passcode is managed by AEGIS_ADMIN_PASSCODE environment configuration.');
    }
    if (this.isClaimed()) {
      throw new Error('Operator account has already been claimed. Please sign in.');
    }
    if (typeof passphrase !== 'string' || passphrase.trim().length < MIN_PASSPHRASE_LENGTH) {
      throw new Error(`Choose an operator passphrase with at least ${MIN_PASSPHRASE_LENGTH} characters.`);
    }
    const { saltHex, hashHex } = hashPassphrase(passphrase.trim());
    this.saveCredential({ saltHex, hashHex, claimedAt: new Date().toISOString() });
    return this.issueToken('operator', 'operator');
  }

  public login(passphrase: string): { token: string; role: AuthRole; expiresAt: string } {
    if (typeof passphrase !== 'string' || !passphrase.trim()) {
      throw new Error('Enter your operator passphrase.');
    }
    const candidate = passphrase.trim();
    const envPasscode = process.env.AEGIS_ADMIN_PASSCODE?.trim();

    if (envPasscode) {
      if (!timingSafeStringEqual(candidate, envPasscode)) {
        throw new Error('Invalid operator passphrase.');
      }
      return this.issueToken('operator', 'operator');
    }

    const stored = this.getCredential();
    if (!stored) {
      throw new Error('No operator passphrase configured yet. Complete first-run setup.');
    }
    if (!verifyPassphraseHash(candidate, stored)) {
      throw new Error('Invalid operator passphrase.');
    }
    return this.issueToken('operator', 'operator');
  }

  public changePassphrase(
    currentPassphrase: string,
    newPassphrase: string,
  ): { token: string; role: AuthRole; expiresAt: string } {
    if (this.isEnvConfigured()) {
      throw new Error('Passphrase is managed by AEGIS_ADMIN_PASSCODE environment configuration and cannot be changed in the UI.');
    }
    const stored = this.getCredential();
    if (!stored) {
      throw new Error('No operator passphrase configured yet. Complete first-run setup.');
    }
    if (typeof currentPassphrase !== 'string' || !verifyPassphraseHash(currentPassphrase.trim(), stored)) {
      throw new Error('Current operator passphrase is incorrect.');
    }
    if (typeof newPassphrase !== 'string' || newPassphrase.trim().length < MIN_PASSPHRASE_LENGTH) {
      throw new Error(`New operator passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters.`);
    }
    const { saltHex, hashHex } = hashPassphrase(newPassphrase.trim());
    this.saveCredential({ saltHex, hashHex, claimedAt: new Date().toISOString() });
    return this.issueToken('operator', 'operator');
  }

  public issueToken(sub: string, role: AuthRole): { token: string; role: AuthRole; expiresAt: string } {
    const now = Date.now();
    const exp = now + TOKEN_TTL_MS;
    const payload: AuthSessionPayload = { sub, role, iat: now, exp };
    const encodedPayload = base64UrlEncode(JSON.stringify(payload));
    const sig = crypto.createHmac('sha256', this.sessionSecret).update(encodedPayload).digest('base64url');
    return {
      token: `${encodedPayload}.${sig}`,
      role,
      expiresAt: new Date(exp).toISOString(),
    };
  }

  public verifyToken(token: string | undefined | null): AuthSessionPayload | null {
    if (!token || typeof token !== 'string') return null;
    const dotIdx = token.indexOf('.');
    if (dotIdx <= 0 || dotIdx !== token.lastIndexOf('.')) return null;
    const encodedPayload = token.slice(0, dotIdx);
    const providedSig = token.slice(dotIdx + 1);
    const expectedSig = crypto
      .createHmac('sha256', this.sessionSecret)
      .update(encodedPayload)
      .digest('base64url');

    const a = Buffer.from(providedSig, 'utf8');
    const b = Buffer.from(expectedSig, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return null;
    }

    try {
      const payload = JSON.parse(base64UrlDecode(encodedPayload)) as AuthSessionPayload;
      if (!payload || typeof payload.exp !== 'number' || Date.now() > payload.exp) {
        return null;
      }
      if (payload.role !== 'operator') {
        return null;
      }
      return payload;
    } catch {
      return null;
    }
  }

  public verifyRequest(req: Request): AuthSessionPayload | null {
    const authHeader = req.headers.authorization;
    if (typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
      return null;
    }
    return this.verifyToken(authHeader.slice(7).trim());
  }

  public requireOperator = (req: Request, res: Response, next: NextFunction): void => {
    const session = this.verifyRequest(req);
    if (!session) {
      res.status(401).json({
        error: this.isEnvConfigured() || this.isClaimed()
          ? 'Operator sign-in required for this action.'
          : 'Complete first-run operator setup to unlock privileged controls.',
        authRequired: true,
        requiresSetup: !this.isEnvConfigured() && !this.isClaimed(),
      });
      return;
    }
    next();
  };
}

/**
 * Sliding-window in-memory rate limiter keyed by client IP + bucket name.
 */
export class RateLimiter {
  private readonly buckets = new Map<string, number[]>();

  public check(key: string, maxRequests: number, windowMs: number): { allowed: boolean; retryAfterSec: number } {
    const now = Date.now();
    const cutoff = now - windowMs;
    const timestamps = (this.buckets.get(key) ?? []).filter((ts) => ts > cutoff);
    if (timestamps.length >= maxRequests) {
      const retryAfterMs = Math.max(1000, timestamps[0] + windowMs - now);
      this.buckets.set(key, timestamps);
      return { allowed: false, retryAfterSec: Math.ceil(retryAfterMs / 1000) };
    }
    timestamps.push(now);
    this.buckets.set(key, timestamps);

    // Opportunistic sweep to keep bucket map bounded
    if (this.buckets.size > 1000) {
      for (const [bKey, list] of this.buckets.entries()) {
        if (list.length === 0 || list[list.length - 1] <= cutoff) {
          this.buckets.delete(bKey);
        }
      }
    }
    return { allowed: true, retryAfterSec: 0 };
  }

  public middleware(bucket: string, maxRequests: number, windowMs: number) {
    return (req: Request, res: Response, next: NextFunction): void => {
      const clientIp = (req.ip || req.socket.remoteAddress || 'unknown').slice(0, 64);
      const outcome = this.check(`${bucket}:${clientIp}`, maxRequests, windowMs);
      if (!outcome.allowed) {
        res.setHeader('Retry-After', String(outcome.retryAfterSec));
        res.status(429).json({
          error: `Rate limit exceeded. Try again in ${outcome.retryAfterSec}s.`,
          retryAfterSec: outcome.retryAfterSec,
        });
        return;
      }
      next();
    };
  }
}

export function securityHeadersMiddleware(isProduction: boolean) {
  const csp = isProduction
    ? "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; style-src-attr 'unsafe-inline'; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: https:; connect-src 'self' https: wss: ws:;"
    : "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: https:; connect-src 'self' https: wss: ws:;";

  return (_req: Request, res: Response, next: NextFunction): void => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'same-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Content-Security-Policy', csp);
    if (isProduction) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    next();
  };
}

export function structuredRequestLogger(req: Request, res: Response, next: NextFunction): void {
  const reqId = crypto.randomBytes(6).toString('hex');
  const start = Date.now();
  res.setHeader('X-Request-Id', reqId);

  res.on('finish', () => {
    if (!req.path.startsWith('/api/') || req.path === '/api/stream') {
      return;
    }
    const entry = {
      level: res.statusCode >= 500 ? 'error' : res.statusCode >= 400 ? 'warn' : 'info',
      reqId,
      method: req.method,
      path: req.path,
      status: res.statusCode,
      durationMs: Date.now() - start,
      ts: new Date().toISOString(),
    };
    console.log(JSON.stringify(entry));
  });
  next();
}
