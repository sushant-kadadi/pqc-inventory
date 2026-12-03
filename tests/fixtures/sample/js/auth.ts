import { generateKeyPairSync, createSign, createECDH } from "crypto";
const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const signer = createSign("RSA-SHA256");
const ecdh = createECDH("prime256v1");
const token = jwt.sign(payload, key, { algorithm: "ES256" });
const k = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
