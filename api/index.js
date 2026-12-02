let appPromise = null;

export default async function handler(req, res) {
  try {
    if (!appPromise) {
      appPromise = import('../src/server.js').then(({ createApp }) =>
        createApp({ enableScheduler: false }),
      );
    }
    const app = await appPromise;
    await app.handleRequest(req, res);
  } catch (err) {
    appPromise = null;
    if (!res.headersSent) {
      const body = JSON.stringify({
        error: err?.message || 'Serverless handler error',
        code: err?.code || null,
      });
      res.writeHead(500, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(body),
      });
      res.end(body);
    }
  }
}
