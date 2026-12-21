"use strict";

const CACHE_NAME = "legalnet-wallet-offline-v1";
const OFFLINE_PAGE = "/wallet/offline.html";

self.addEventListener("install", event => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then(cache => cache.add(OFFLINE_PAGE))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", event => {
  event.waitUntil(
    caches.keys().then(keys =>
      Promise.all(
        keys.filter(key =>
          key.startsWith("legalnet-wallet-offline-") &&
          key !== CACHE_NAME
        ).map(key => caches.delete(key))
      )
    ).then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", event => {
  const req = event.request;
  const url = new URL(req.url);

  if (
    req.method !== "GET" ||
    url.origin !== self.location.origin ||
    req.mode !== "navigate" ||
    !url.pathname.startsWith("/wallet/")
  ) return;

  event.respondWith(
    fetch(req).catch(() => caches.match(OFFLINE_PAGE))
  );
});
