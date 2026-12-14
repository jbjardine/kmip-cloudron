// Local PKCS#10 request for a client identity. Only the CSR goes to the issuer.
window.generateKMIP = async function (name) {
  if (!globalThis.crypto?.subtle) throw new Error("Open this page over HTTPS to generate a certificate request.");
  const text = new TextEncoder().encode(name.trim());
  if (!text.length || text.length > 64) throw new Error("Use a NAS name of 1–64 UTF-8 bytes.");
  const join = (...parts) => Uint8Array.from(parts.flatMap(p => Array.from(p)));
  const der = (tag, ...parts) => {
    const bytes = join(...parts), n = bytes.length;
    return join([tag], n < 128 ? [n] : n < 256 ? [129,n] : [130,n >> 8,n & 255], bytes);
  };
  const seq = (...parts) => der(48, ...parts);
  const pem = (type, bytes) => ["-----BEGIN " + type + "-----", ...btoa(String.fromCharCode(...bytes)).match(/.{1,64}/g), "-----END " + type + "-----",""].join("\n");
  const alg = {name:"RSASSA-PKCS1-v1_5", hash:"SHA-256", modulusLength:3072, publicExponent:new Uint8Array([1,0,1])};
  const pair = await crypto.subtle.generateKey(alg, true, ["sign","verify"]);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki",pair.publicKey));
  const cn = seq(der(49,seq(der(6,[85,4,3]),der(12,text))));
  const request = seq([2,1,0],cn,spki,[160,0]);
  const signature = new Uint8Array(await crypto.subtle.sign(alg.name,pair.privateKey,request));
  const sha256WithRSA = seq(der(6,[42,134,72,134,247,13,1,1,11]),[5,0]);
  return {
    key:pem("PRIVATE KEY",new Uint8Array(await crypto.subtle.exportKey("pkcs8",pair.privateKey))),
    csr:pem("CERTIFICATE REQUEST",seq(request,sha256WithRSA,der(3,[0],signature)))
  };
};
