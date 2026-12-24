// The public address of Heimdall without a domain of your own: https://<name>.<account>.workers.dev.
// It passes each request through the tunnel to Heimdall (Workers VPC). It keeps nothing and logs nothing.
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const headers = new Headers(request.headers);

    // Cloudflare writes CF-Connecting-IP. Replace the whole list, so a value from the client never reaches Heimdall.
    headers.set('X-Forwarded-For', request.headers.get('CF-Connecting-IP') ?? '');
    headers.set('X-Forwarded-Proto', url.protocol.slice(0, -1));
    headers.delete('X-Forwarded-Host');

    // Heimdall speaks plain HTTP behind the tunnel. The host stays, because it chooses the tenant (D21).
    url.protocol = 'http:';
    try {
      // "manual": the browser must follow a redirect, not this Worker.
      return await env.HEIMDALL.fetch(new Request(url, new Request(request, { headers, redirect: 'manual' })));
    } catch {
      return new Response('Heimdall is offline.', { status: 503, headers: { 'Cache-Control': 'no-store', 'Retry-After': '60' } });
    }
  },
};
