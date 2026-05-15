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
  const decoded = JSON.parse(req.verifiedToken.payload.toString());

  if (decoded.sub == 'admin') {
    res.send("Successfully accessed admin endpoint")
  }
  else {
    res.status(403).send("Access Forbidden")
  }
})

async function validateToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(400).send("Token not present");
  }
  const token = authHeader.split(" ")[1];
  if (!token) return res.status(400).send("Token not present");
  try {
    // Fetch JWKS from a TRUSTED, SERVER-CONFIGURED URI only — never from the token
    const TRUSTED_JWKS_URI = process.env.JWKS_URI;
    const { data } = await axios.get(TRUSTED_JWKS_URI);
    const [firstKey] = data.keys;
    const publicKey = jwktopem(firstKey);
    const key = await jose.JWK.asKey(publicKey, 'pem');
    const verifier = jose.JWS.createVerify(key);
    const v = await verifier.verify(token); // throws if invalid
    req.verifiedToken = v;
    next();
  } catch (err) {
    return res.status(401).send("Invalid or unauthorized token");
  }
}


app.listen(5001, () => console.log("Server started http://localhost:5001"))
