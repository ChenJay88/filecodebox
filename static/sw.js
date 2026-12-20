"use strict";

const streams = new Map();

self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", event => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("message", event => {
  const data = event.data;
  if (!data || !data.type) return;
  if (data.type === "register" && data.id && event.ports && event.ports[0]) {
    const port = event.ports[0];
    let controller = null;
    let closed = false;
    const queue = [];

    const stream = new ReadableStream({
      start(c) {
        controller = c;
        while (queue.length && !closed) {
          const item = queue.shift();
          if (item === null) {
            closed = true;
            try { controller.close(); } catch (_) {}
          } else {
            controller.enqueue(item);
          }
        }
      },
      pull() {
        if (!closed) {
          try { port.postMessage({ type: "pull" }); } catch (_) {}
        }
      },
      cancel() {
        closed = true;
        streams.delete(data.id);
        try { port.postMessage({ type: "cancel" }); } catch (_) {}
        try { port.close(); } catch (_) {}
      }
    }, new CountQueuingStrategy({ highWaterMark: 2 }));

    port.onmessage = ev => {
      const m = ev.data;
      if (!m || closed) return;
      if (m.type === "chunk" && m.data) {
        const u8 = new Uint8Array(m.data);
        if (controller) {
          try {
            controller.enqueue(u8);
            if (controller.desiredSize > 0) {
              port.postMessage({ type: "pull" });
            }
          } catch (_) {
            closed = true;
          }
        } else {
          queue.push(u8);
        }
      } else if (m.type === "end") {
        if (controller) {
          closed = true;
          try { controller.close(); } catch (_) {}
          try { port.close(); } catch (_) {}
        } else {
          queue.push(null);
        }
        streams.delete(data.id);
      } else if (m.type === "abort") {
        closed = true;
        streams.delete(data.id);
        if (controller) {
          try { controller.error(new Error(m.reason || "aborted")); } catch (_) {}
        }
        try { port.close(); } catch (_) {}
      } else if (m.type === "ping") {
        try { port.postMessage({ type: "pong" }); } catch (_) {}
      }
    };

    streams.set(data.id, {
      stream,
      filename: data.filename || "download",
      size: data.size || 0,
      mime: data.mime || "application/octet-stream"
    });
    // Acknowledge registration so main thread can trigger navigation immediately.
    port.postMessage({ type: "ready" });
  }
});

self.addEventListener("fetch", event => {
  const url = new URL(event.request.url);
  if (!url.pathname.startsWith("/_dl/")) return;
  const parts = url.pathname.split("/");
  const id = parts[2];
  const entry = id ? streams.get(id) : null;
  if (!entry) {
    event.respondWith(new Response("Download expired", { status: 404 }));
    return;
  }
  streams.delete(id);
  const asciiName = entry.filename.replace(/[^\x20-\x7E]/g, "_").replace(/["\\]/g, "_") || "download";
  const encoded = encodeURIComponent(entry.filename).replace(/[!'()*]/g, c => "%" + c.charCodeAt(0).toString(16).toUpperCase());
  const headers = new Headers({
    "Content-Type": entry.mime || "application/octet-stream",
    "Content-Disposition": 'attachment; filename="' + asciiName + '"; filename*=UTF-8\'\'' + encoded,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  if (entry.size > 0) {
    headers.set("Content-Length", String(entry.size));
  }
  event.respondWith(new Response(entry.stream, { status: 200, headers }));
});
