/* S-21 v1.1.2 DEV: encrypted shell ONLY. Never cache ZIP, Excel, Drive, or arbitrary URLs. */
'use strict';
const CACHE='s21-v112-isolated-program-v112-dev', BASE=new URL('./', self.registration.scope);
const PATHS=['','index.html','manifest.webmanifest','icon-192.png','icon-512.png'];
const ALLOWED=new Set(PATHS.map(path=>new URL(path,BASE).href));
const ROOT=new URL('',BASE).href, ENTRY=new URL('index.html',BASE).href;
const TRACKING=new Set(['utm_source','utm_medium','utm_campaign','utm_term','utm_content','utm_id','utm_source_platform','utm_creative_format','utm_marketing_tactic']);
function cacheKey(request){
 if(request.method!=='GET')return null;
 const u=new URL(request.url);
 if(u.origin!==BASE.origin)return null;
 const navigate=request.mode==='navigate';
 if(navigate&&(u.pathname===BASE.pathname||u.pathname===new URL(ENTRY).pathname)){
  // Unknown query parameters may change semantics; never intercept or cache them.
  if(![...u.searchParams.keys()].every(k=>TRACKING.has(k)))return null;
  return ROOT;
 }
 if(navigate||u.search||u.hash)return null;
 return ALLOWED.has(u.href)&&u.href!==ROOT&&u.href!==ENTRY?u.href:null;
}
self.addEventListener('install',e=>e.waitUntil((async()=>{
 const c=await caches.open(CACHE);
 await c.addAll([...ALLOWED].map(url=>new Request(url,{cache:'reload',credentials:'same-origin',redirect:'error'})));
 await self.skipWaiting();
})()));
self.addEventListener('activate',e=>e.waitUntil((async()=>{
 for(const k of await caches.keys())if(k.startsWith('s21-v112-isolated-program-')&&k!==CACHE)await caches.delete(k);
 await self.clients.claim();
})()));
self.addEventListener('fetch',e=>{
 const key=cacheKey(e.request);if(!key)return;
 e.respondWith((async()=>{
  const c=await caches.open(CACHE);
  const local=async()=>await c.match(key)||(key===ROOT?await c.match(ENTRY):undefined);
  try{
   // Fetch only the canonical allowlisted address: never forward tracking query to cache or network.
   const res=await fetch(key,{cache:'no-cache',credentials:'same-origin',redirect:'error'});
   if(res.ok&&res.type==='basic'&&!res.redirected&&res.url===key)try{await c.put(key,res.clone())}catch{}
   if(res.status>=500){const fallback=await local();if(fallback)return fallback;}
   return res;
  }catch(err){const fallback=await local();if(fallback)return fallback;throw err;}
 })());
});
