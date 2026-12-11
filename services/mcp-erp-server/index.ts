import { createServer } from 'node:http';
import { createMcpErpServerApp } from './app.ts';

const port = Number(process.env.PORT || 8082);
const app = createMcpErpServerApp({
  ENVIRONMENT: process.env.ENVIRONMENT || 'production',
  OTLP_ENDPOINT: process.env.OTLP_ENDPOINT,
  OTLP_AUTH_HEADER: process.env.OTLP_AUTH_HEADER,
  OTEL_SERVICE_NAME: process.env.OTEL_SERVICE_NAME || 'zerotrust-mcp-erp-server'
});

const MAX_BODY_BYTES = 64 * 1024;

const server = createServer(async (req, res) => {
  try {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    for await (const chunk of req) {
      const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
      totalBytes += buf.length;
      if (totalBytes > MAX_BODY_BYTES) {
        res.statusCode = 413;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'PAYLOAD_TOO_LARGE' }));
        req.destroy();
        return;
      }
      chunks.push(buf);
    }
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (Array.isArray(v)) {
        headers.set(k, v.join(', '));
      } else if (typeof v === 'string') {
        headers.set(k, v);
      }
    }
    const url = `http://${req.headers.host || `localhost:${port}`}${req.url || '/'}`;
    const webReq = new Request(url, {
      method: req.method || 'GET',
      headers,
      body: req.method && !['GET', 'HEAD'].includes(req.method) ? Buffer.concat(chunks) : undefined
    });
    const webRes = await app.fetch(webReq);
    res.statusCode = webRes.status;
    webRes.headers.forEach((value, key) => res.setHeader(key, value));
    const buf = Buffer.from(await webRes.arrayBuffer());
    res.end(buf);
  } catch (err) {
    res.statusCode = 500;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ error: 'INTERNAL_MCP_ERP_ERROR', message: err instanceof Error ? err.message : 'Unknown' }));
  }
});

server.listen(port, '0.0.0.0', () => {
  console.log(`[zerotrust-mcp-erp-server] listening on :${port}`);
});
