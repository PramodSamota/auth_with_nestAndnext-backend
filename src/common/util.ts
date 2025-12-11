import { randomBytes, createHmac, pbkdf2Sync } from 'crypto';

export function genRandomString(len = 48) {
  return randomBytes(len).toString('hex');
}

export function hashPassword(password: string, salt?: string) {
  salt = salt || randomBytes(16).toString('hex');
  const derived = pbkdf2Sync(password, salt, 100000, 64, 'sha512');
  return { salt, hash: derived.toString('hex') };
}

export function verifyPassword(
  password: string,
  salt: string,
  expectedHash: string,
) {
  const derived = pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString(
    'hex',
  );
  return derived === expectedHash;
}

export function sign(payload: string, secret: string) {
  return createHmac('sha256', secret).update(payload).digest('hex');
}

export function createToken(obj: any, secret: string) {
  const payload = Buffer.from(JSON.stringify(obj)).toString('base64');
  const signature = sign(payload, secret);
  return `${payload}.${signature}`;
}

export function verifyToken(token: string, secret: string): any {
  if (!token) return null;
  const [payload, signature] = token.split('.');
  if (!payload || !signature) return null;
  if (sign(payload, secret) !== signature) return null;
  return JSON.parse(Buffer.from(payload, 'base64').toString('utf8'));
}
