// Web Bot Auth (HTTP Message Signatures, RFC 9421) for VoalcVitalsBot.
// Follows Cloudflare's documented profile: Ed25519, tag="web-bot-auth", signed @authority + signature-agent.
const enc = new TextEncoder();
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const b64u = (buf) => b64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const nonce = () => { const a = new Uint8Array(32); crypto.getRandomValues(a); return b64(a); };

async function importEd25519(jwk) {
  for (const algo of [{ name: 'Ed25519' }, { name: 'NODE-ED25519', namedCurve: 'NODE-ED25519' }]) {
    try {
      const key = await crypto.subtle.importKey('jwk', { kty: jwk.kty, crv: jwk.crv, x: jwk.x, d: jwk.d }, algo, false, ['sign']);
      return { key, algo };
    } catch {}
  }
  throw new Error('Ed25519 is not supported by this runtime');
}

// jwkJson: private Ed25519 JWK (string). agentUrl: https origin that hosts the key directory.
export async function makeSigner(jwkJson, agentUrl) {
  if (!jwkJson || !/^https:\/\//.test(agentUrl || '')) return null;
  const jwk = JSON.parse(jwkJson);
  const { key, algo } = await importEd25519(jwk);
  const thumbprint = b64u(await crypto.subtle.digest('SHA-256', enc.encode(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x }))));
  const sign = async (base) => b64(await crypto.subtle.sign(algo.name, key, enc.encode(base)));
  const agent = `"${agentUrl.replace(/\/$/, '')}"`;
  return {
    thumbprint,
    // Headers for one outbound request to `authority` (host, plus port only if non-default).
    async requestHeaders(authority) {
      const created = Math.floor(Date.now() / 1000);
      const params = `("@authority" "signature-agent");created=${created};keyid="${thumbprint}";alg="ed25519";expires=${created + 60};nonce="${nonce()}";tag="web-bot-auth"`;
      const base = `"@authority": ${authority}\n"signature-agent": ${agent}\n"@signature-params": ${params}`;
      return { 'signature-agent': agent, 'signature-input': `sig1=${params}`, signature: `sig1=:${await sign(base)}:` };
    },
    // Signed key directory for /.well-known/http-message-signatures-directory (signature covers "@authority";req).
    async directoryResponse(authority) {
      const created = Math.floor(Date.now() / 1000);
      const params = `("@authority";req);alg="ed25519";keyid="${thumbprint}";nonce="${nonce()}";tag="http-message-signatures-directory";created=${created};expires=${created + 300}`;
      const base = `"@authority";req: ${authority}\n"@signature-params": ${params}`;
      return new Response(JSON.stringify({ keys: [{ kty: jwk.kty, crv: jwk.crv, x: jwk.x }] }), {
        headers: {
          'content-type': 'application/http-message-signatures-directory+json',
          'signature-input': `sig1=${params}`,
          signature: `sig1=:${await sign(base)}:`,
          'cache-control': 'no-store',
        },
      });
    },
  };
}
