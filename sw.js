/* v1.0: encrypted program shell only. Never cache data or intercepted file picker contents. */
const CACHE='s21-independent-program-v11-dev',BASE=new URL('./',self.registration.scope);
const allowed=new Set(['','index.html','manifest.webmanifest','icon-192.png','icon-512.png'].map(s=>new URL(s,BASE).href));
const entry=new URL('index.html',BASE).href;
self.addEventListener('install',e=>e.waitUntil((async()=>{const c=await caches.open(CACHE);await c.addAll([...allowed]);await self.skipWaiting()})()));
self.addEventListener('activate',e=>e.waitUntil((async()=>{for(const k of await caches.keys())if(k.startsWith('s21-independent-program-')&&k!==CACHE)await caches.delete(k);await self.clients.claim()})()));
self.addEventListener('fetch',e=>{const r=e.request;if(r.method!=='GET'||!allowed.has(r.url))return;
 e.respondWith((async()=>{const c=await caches.open(CACHE);try{const res=await fetch(r,{cache:'no-cache'});if(res.ok&&res.type!=='opaque')await c.put(r,res.clone());return res;}catch(err){const local=await c.match(r);if(local)return local;if(r.mode==='navigate'){const fallback=await c.match(entry);if(fallback)return fallback;}throw err;}})());
});
