import { createApp } from '../src/server.js';

let appInstance = null;

function getApp() {
  if (!appInstance) {
    appInstance = createApp({ enableScheduler: false });
  }
  return appInstance;
}

export default async function handler(req, res) {
  const app = getApp();
  return app.handleRequest(req, res);
}
