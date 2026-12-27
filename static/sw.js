"use strict";

/* Dual-purpose Service Worker:
 * 1) /_dl/<id>/<filename> : zero-RAM streaming decrypted downloads via MessageChannel backpressure
 * 2) POST /share-target   : PWA Web Share Target intake (no API or download caching)
 */
const streams = new Map();
const SHARE_CACHE = "fcb-share-target-v1";
const MAX_SHARED_FILES = 30;
const MAX_SHARED_BYTES = 200 * 1024 * 1024;
const MAX_STREAMS = 4;
const MAX_CHUNK_BYTES = 16 * 1024 * 1024;
const STREAM_IDLE_MS = 60000;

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
    if (streams.has(data.id) || streams.size >= MAX_STREAMS) {
      try { port.postMessage({ type: "abort", reason: "too_many_streams" }); } catch (_) {}
      try { port.close(); } catch (_) {}
      return;
    }
    let controller = null;
    let closed = false;
    let received = 0;
    let idleTimer = null;
    const declaredSize = Number(data.size) || 0;
    const queue = [];
    function armIdle() {
      if (idleTimer) clearTimeout(idleTimer);
      idleTimer = setTimeout(() => {
        if (closed) return;
        closed = true;
        streams.delete(data.id);
        if (controller) { try { controller.error(new Error("stream idle timeout")); } catch (_) {} }
        try { port.postMessage({ type: "abort", reason: "idle_timeout" }); } catch (_) {}
        try { port.close(); } catch (_) {}
      }, STREAM_IDLE_MS);
    }
    function failStream(reason) {
      if (closed) return;
      closed = true;
      if (idleTimer) clearTimeout(idleTimer);
      streams.delete(data.id);
      if (controller) { try { controller.error(new Error(reason)); } catch (_) {} }
      try { port.postMessage({ type: "abort", reason }); } catch (_) {}
      try { port.close(); } catch (_) {}
    }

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
        if (idleTimer) clearTimeout(idleTimer);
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
        received += u8.byteLength;
        if (u8.byteLength > MAX_CHUNK_BYTES || (declaredSize > 0 && received > declaredSize)) {
          failStream("size_mismatch");
          return;
        }
        armIdle();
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
        if (declaredSize > 0 && received !== declaredSize) { failStream("size_mismatch"); return; }
        if (idleTimer) clearTimeout(idleTimer);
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
        armIdle();
        try { port.postMessage({ type: "pong" }); } catch (_) {}
      }
    };

    const ttlTimer = setTimeout(() => {
      if (streams.has(data.id)) {
        closed = true;
        streams.delete(data.id);
        try { port.postMessage({ type: "abort", reason: "timeout" }); } catch (_) {}
        try { port.close(); } catch (_) {}
      }
    }, 60000);

    streams.set(data.id, {
      stream,
      port,
      armIdle,
      ttlTimer,
      filename: data.filename || "download",
      size: data.size || 0,
      mime: data.mime || "application/octet-stream"
    });
    port.postMessage({ type: "ready" });
  }
});

self.addEventListener("fetch", event => {
  const url = new URL(event.request.url);

  // 1) PWA Web Share Target handler
  if (event.request.method === "POST" && url.pathname === "/share-target") {
    event.respondWith((async () => {
      try {
        const formData = await event.request.formData();
        const title = String(formData.get("title") || "").trim();
        const text = String(formData.get("text") || "").trim();
        const sharedUrl = String(formData.get("url") || "").trim();
        const rawFiles = formData.getAll("files");
        const files = [];
        let totalBytes = 0;
        for (const item of rawFiles) {
          if (!(item instanceof File) || files.length >= MAX_SHARED_FILES) continue;
          if (totalBytes + item.size > MAX_SHARED_BYTES) break;
          totalBytes += item.size;
          files.push(item);
        }
        await caches.delete(SHARE_CACHE);
        const cache = await caches.open(SHARE_CACHE);
        const meta = {
          title,
          text,
          url: sharedUrl,
          files: files.map((f, i) => ({
            key: "/__shared__/file/" + i,
            name: f.name || ("shared-" + i),
            type: f.type || "application/octet-stream",
            size: f.size
          }))
        };
        await cache.put("/__shared__/meta", new Response(JSON.stringify(meta), {
          headers: { "Content-Type": "application/json" }
        }));
        for (let i = 0; i < files.length; i++) {
          await cache.put("/__shared__/file/" + i, new Response(files[i], {
            headers: { "Content-Type": files[i].type || "application/octet-stream" }
          }));
        }
        return Response.redirect("/?shared=1", 303);
      } catch (_) {
        return Response.redirect("/", 303);
      }
    })());
    return;
  }

  // 2) Streaming decrypted download handler
  if (!url.pathname.startsWith("/_dl/")) return;
  const parts = url.pathname.split("/");
  const id = parts[2];
  const entry = id ? streams.get(id) : null;
  if (!entry) {
    event.respondWith(new Response("Download expired", { status: 404 }));
    return;
  }
  if (entry.ttlTimer) clearTimeout(entry.ttlTimer);
  streams.delete(id);
  if (entry.armIdle) entry.armIdle();
  // Ack so the page knows the SW that holds the stream is alive before
  // it starts producing (a restarted SW would have 404'd above).
  try { entry.port.postMessage({ type: "started" }); } catch (_) {}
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
