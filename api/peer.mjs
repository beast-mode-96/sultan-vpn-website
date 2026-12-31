// Public local peer-request planning. Syntax checks are not proof of key
// ownership, real allocation, authorization or a working VPN.
const NAME=/^[a-z0-9_-]{1,32}$/;
const IP=/^10\.96\.0\.([2-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-4])$/;
export function isWireGuardPublicKey(key) {
  if(typeof key!=="string"||!/^[A-Za-z0-9+/]{43}=$/.test(key))return false;
  try{const b=atob(key);return b.length===32&&btoa(b)===key&&[...b].some(c=>c.charCodeAt(0)!==0);}catch{return false;}
}
const plain=v=>v&&typeof v==="object"&&!Array.isArray(v)&&(Object.getPrototypeOf(v)===Object.prototype||Object.getPrototypeOf(v)===null);
const exact=(v,ks)=>plain(v)&&Object.keys(v).length===ks.length&&ks.every(k=>Object.hasOwn(v,k));
const nameOf=v=>typeof v==="string"?v.toLowerCase():"";
export function validatePeerRequest(req,existing=[]){
  if(!plain(req))return {ok:false,reason:"missing"};
  if(Object.keys(req).some(k=>/private|secret|password|passphrase/i.test(k)))return {ok:false,reason:"private_material_refused"};
  if(!exact(req,["name","publicKey"]))return {ok:false,reason:"unexpected_field"};
  const name=nameOf(req.name.trim());
  if(!NAME.test(name))return {ok:false,reason:"bad_name"};
  if(!isWireGuardPublicKey(req.publicKey.trim()))return {ok:false,reason:"bad_public_key"};
  if(!Array.isArray(existing)||existing.length>253)return {ok:false,reason:"bad_inventory"};
  const names=new Set(),keys=new Set(),ips=new Set();
  for(const p of existing){
    if(!exact(p,["name","publicKey","ip"])||!NAME.test(nameOf(p.name))||!isWireGuardPublicKey(p.publicKey)||typeof p.ip!=="string"||!IP.test(p.ip)||names.has(nameOf(p.name))||keys.has(p.publicKey)||ips.has(p.ip))return {ok:false,reason:"bad_inventory"};
    names.add(nameOf(p.name));keys.add(p.publicKey);ips.add(p.ip);
  }
  if(names.has(name))return {ok:false,reason:"duplicate_name"};
  if(keys.has(req.publicKey))return {ok:false,reason:"duplicate_key"};
  const ip=nextPeerIp([...ips]);
  return ip?{ok:true,name,publicKey:req.publicKey,ip}:{ok:false,reason:"network_full"};
}
export function nextPeerIp(usedIps=[]){
  if(!Array.isArray(usedIps)||usedIps.length>253||usedIps.some(v=>typeof v!=="string"||!IP.test(v))||new Set(usedIps).size!==usedIps.length)return null;
  const used=new Set(usedIps);
  for(let i=2;i<=254;i++){const ip="10.96.0."+i;if(!used.has(ip))return ip;}
  return null;
}
