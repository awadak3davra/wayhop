// Cloudflare Worker entry point for the WayHop panel name service (protocol v1).

import { handleFetch, handleScheduled } from './app.js';

export default {
  async fetch(request, env, ctx) {
    const answer = handleFetch(request, env);
    // A client that hangs up must not stop the work between a record and its row.
    ctx.waitUntil(answer.catch(() => {}));
    return answer;
  },

  async scheduled(controller, env, ctx) {
    ctx.waitUntil(handleScheduled(env));
  },
};
