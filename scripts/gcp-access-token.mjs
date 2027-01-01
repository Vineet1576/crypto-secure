import fs from "node:fs";
import crypto from "node:crypto";

const keyPath = process.env.GOOGLE_APPLICATION_CREDENTIALS;
if (!keyPath) throw new Error("Set GOOGLE_APPLICATION_CREDENTIALS to the service account JSON path");
const sa = JSON.parse(fs.readFileSync(keyPath, "utf8"));

function b64url(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(typeof input === "string" ? input : JSON.stringify(input));
  return buf.toString("base64url");
}

const now = Math.floor(Date.now() / 1000);
const header = { alg: "RS256", typ: "JWT" };
const claim = {
  iss: sa.client_email,
  scope: "https://www.googleapis.com/auth/cloudkms https://www.googleapis.com/auth/cloud-platform",
  aud: sa.token_uri || "https://oauth2.googleapis.com/token",
  iat: now,
  exp: now + 3600,
};

const unsigned = `${b64url(header)}.${b64url(claim)}`;
const sign = crypto.createSign("RSA-SHA256");
sign.update(unsigned);
sign.end();
const sig = sign.sign(sa.private_key).toString("base64url");
const jwt = `${unsigned}.${sig}`;

const res = await fetch(claim.aud, {
  method: "POST",
  headers: { "content-type": "application/x-www-form-urlencoded" },
  body: new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
    assertion: jwt,
  }),
});
const data = await res.json();
if (!res.ok) {
  console.error(data);
  process.exit(1);
}
console.log(data.access_token);
