var express = require("express")
var jwt = require("jsonwebtoken");
var jws = require("jws")
const fs = require("fs")
var app = express()
const test_user = { user: "test", password: "test" }
app.use(express.json())

const privateKEY = process.env.JWT_PRIVATE_KEY
    ? process.env.JWT_PRIVATE_KEY.replace(/\\n/g, '\n')
    : fs.readFileSync(process.env.JWT_PRIVATE_KEY_PATH || './private.pem', 'utf8')
var publicKEY = process.env.JWT_PUBLIC_KEY
    ? process.env.JWT_PUBLIC_KEY.replace(/\\n/g, '\n')
    : fs.readFileSync(process.env.JWT_PUBLIC_KEY_PATH || './pubkey.pem', 'utf8')


function generateAccessTokenFromKey(sub) {
    return jwt.sign(sub, privateKEY, { expiresIn: "12h", algorithm: 'RS256' })
}

function decodeToken(req, res, next) {
    const authHeader = req.headers["authorization"]
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(400).send('Authorization header missing or malformed')
    }
    const token = authHeader.split(" ")[1]
    if (!token) return res.status(400).send('Token not present')
    try {
        const decoded = jwt.verify(token, publicKEY, { algorithms: ['RS256'] })
        req.user = decoded.user
        req.tokenPayload = decoded
        next()
    } catch (err) {
        return res.status(401).json({ error: 'Invalid or expired token' })
    }
}


app.post("/login", async (req, res) => {
    if (test_user.user != req.body.user && test_user.password != req.body.password) res.status(404).send("Login Failed!")
    const accessToken = generateAccessTokenFromKey({ sub: req.body.user })
    res.json({ accessToken: accessToken })
});

app.get("/admin", decodeToken, (req, res) => {
    if (req.tokenPayload && req.tokenPayload.sub === "admin") {
        res.send("Successfully accessed admin endpoint")
    } else {
        res.status(403).send("Access Forbidden")
    }
})


app.listen(5000, () => console.log("Server started http://localhost:5000"))