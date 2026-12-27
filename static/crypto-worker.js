"use strict";
/* Argon2id derivation worker: keeps the 64MiB WASM hash off the main
   thread. Single worker + FIFO queue in app.js => at most one
   derivation (one 64MiB allocation) at a time. Output is identical to
   the previous main-thread argon2.hash call. */
importScripts("/static/argon2.js");
self.onmessage = async ev => {
  const { id, code } = ev.data || {};
  try {
    const res = await argon2.hash({
      pass: code, salt: "wjkdg.com:" + code,
      time: 3, mem: 65536, hashLen: 32, parallelism: 1,
      type: argon2.ArgonType.Argon2id
    });
    const hash = res.hash instanceof Uint8Array ? res.hash : new Uint8Array(res.hash);
    self.postMessage({ id, hash }, [hash.buffer]);
  } catch (e) {
    self.postMessage({ id, error: String(e && e.message || e) });
  }
};
