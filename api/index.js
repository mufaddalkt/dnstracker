import { createApp } from '../src/server.js';

let appInstance = null;

function getApp() {
  if (!appInstance) {
    appInstance = createApp({ enableScheduler: false });
  }
  return appInstance;
}

export default async function handler(req, res) {
  try {
    const app = getApp();
    await app.handleRequest(req, res);
  } catch (err) {
    if (!res.headersSent) {
      const body = JSON.stringify({ error: err?.message || 'Serverless handler error' });
      res.writeHead(500, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(body),
      });
      res.end(body);
    }
  }
}
