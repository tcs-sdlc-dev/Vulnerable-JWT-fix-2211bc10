const Express = require('express');

const fs = require('fs');
const jose = require('node-jose');
const app = new Express();

app.use(Express.json())

app.get('/token', async (req, res) => {
  const ks = fs.readFileSync('keys.json')
  const keyStore = await jose.JWK.asKeyStore(ks.toString())
  const [key] = keyStore.all({ use: 'sig' })
  const opt = { compact: true, jwk: key, fields: { typ: 'jwt'} }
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
  if (!req.user) return res.status(401).send('Unauthorized')
  if (req.user.sub === 'admin') {
    res.send("Successfully accessed admin endpoint")
  }
  else {
    res.status(403).send("Access Forbidden")
  }
})

async function validateToken(req, res, next) {
  const authHeader = req.headers["authorization"]
  if (!authHeader) return res.status(401).send('Unauthorized')
  const token = authHeader.split(" ")[1]
  if (token == null) return res.status(400).send("Token not present")
  try {
    const ks = fs.readFileSync('keys.json')
    const keyStore = await jose.JWK.asKeyStore(ks.toString())
    const verified = await jose.JWS.createVerify(keyStore).verify(token)
    req.user = JSON.parse(verified.payload.toString())
    next()
  } catch (err) {
    res.status(401).send('Unauthorized')
  }
}

app.listen(5001, () => console.log("Server started http://localhost:5001"))