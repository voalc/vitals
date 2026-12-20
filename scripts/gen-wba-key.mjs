// Generates the Ed25519 signing key for Web Bot Auth. Run once: npm run keygen
import { webcrypto as crypto } from 'node:crypto';
import { writeFileSync, existsSync } from 'node:fs';

const { privateKey } = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
const jwk = await crypto.subtle.exportKey('jwk', privateKey);
const priv = JSON.stringify({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, d: jwk.d });
const b64u = (b) => Buffer.from(b).toString('base64url');
const thumb = b64u(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x }))));

if (existsSync('.dev.vars')) console.log('.dev.vars already exists; not overwriting it.');
else { writeFileSync('.dev.vars', `WBA_PRIVATE_JWK='${priv}'\nWBA_AGENT_URL='https://vitals.voalc.com'\n`); console.log('Wrote .dev.vars for local testing (git-ignored).'); }

console.log(`\nKey thumbprint (keyid): ${thumb}\nPublic key x: ${jwk.x}\n`);
console.log('Production: store the PRIVATE key as a secret (never commit it):');
console.log('  npx wrangler secret put WBA_PRIVATE_JWK     # paste the JSON below\n');
console.log(priv, '\n');
console.log('Then set WBA_AGENT_URL in wrangler.toml [vars] to the https origin that serves /.well-known/http-message-signatures-directory.');
