const Express = require('express');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const jose = require('node-jose');
const jwktopem = require('jwk-to-pem')
const axios = require('axios')
const app = new Express();

app.use(Express.json())

app.get('/jwks.json', async (req, res) => {
  const ks = fs.readFileSync('keys.json')
  const keyStore = await jose.JWK.asKeyStore(ks.toString())
  res.send(keyStore.toJSON())
})

app.get('/token', async (req, res) => {
  const ks = fs.readFileSync('keys.json')
  const keyStore = await jose.JWK.asKeyStore(ks.toString())
  const [key] = keyStore.all({ use: 'sig' })

  const opt = { compact: true, jwk: key, fields: { typ: 'jwt', jku: "http://localhost:5001/jwks.json" } }
  const payload = JSON.stringify({
    exp: Math.floor((Date.now() + 24 * 60 * 60 * 1000) / 1000),
    iat: Math.floor(Date.now() / 1000),
    sub: 'test',

  })
  let token = await jose.JWS.createSign(opt, key)
    .update(payload)
    .final()
  token = token.toString('base64')
  res.send({ token })
})

app.get('/admin', validateToken, async (req, res) => {
  const authHeader = req.headers["authorization"]
  const token = authHeader.split(" ")[1]
  var decoded = req.decodedToken;
  if (decoded.sub == 'admin') {
    res.send("Successfully accessed admin endpoint")
  }
  else {
    res.status(403).send("Access Forbidden")
  }
})

const ALLOWED_JKU_HOST = 'localhost:5001';

async function validateToken(req, res, next) {
  const authHeader = req.headers["authorization"]
  if (!authHeader) return res.sendStatus(401);
  const token = authHeader.split(" ")[1]
  if (token == null) return res.status(400).send("Token not present")

  // Parse header without trusting it yet
  let header;
  try {
    header = JSON.parse(Buffer.from(token.split('.')[0], 'base64').toString())
  } catch (e) {
    return res.status(400).send("Invalid token header")
  }

  // Validate jku URL against a strict allowlist to prevent JKU injection
  let jkuUrl;
  try {
    jkuUrl = new URL(header.jku);
  } catch (e) {
    return res.status(400).send("Invalid jku URL")
  }
  if (jkuUrl.host !== ALLOWED_JKU_HOST || jkuUrl.pathname !== '/jwks.json') {
    return res.status(401).send("Untrusted jku URL")
  }

  try {
    const { data } = await axios.get(jkuUrl.toString())
    const [firstKey] = data.keys
    const publicKey = jwktopem(firstKey)
    const key = await jose.JWK.asKey(publicKey, 'pem');
    const verifier = jose.JWS.createVerify(key);
    const v = await verifier.verify(token);
    // Store verified payload for downstream handlers
    req.decodedToken = JSON.parse(Buffer.from(v.payload).toString());
    next()
  } catch (e) {
    return res.status(401).send("Token verification failed")
  }
}

app.listen(5001, () => console.log("Server started http://localhost:5001"))
