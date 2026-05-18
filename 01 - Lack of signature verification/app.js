var express = require("express")
var jwt = require("jsonwebtoken");
var jws = require("jws")
const fs = require("fs")
var app = express()
const test_user = { user: "test", password: "test" }
app.use(express.json())

const privateKEY = process.env.JWT_PRIVATE_KEY ? process.env.JWT_PRIVATE_KEY.replace(/\\n/g, '\n') : fs.readFileSync('./privkey.pem', 'utf8');
var publicKEY = fs.readFileSync('./pubkey.pem', 'utf8');

function generateAccessTokenFromKey(sub) {
    return jwt.sign(sub, privateKEY, { expiresIn: "12h", algorithm: 'RS256' })
}

function decodeToken(req, res, next) {
    const authHeader = req.headers["authorization"]
    if (!authHeader) return res.sendStatus(400).send("Token not present")
    const token = authHeader.split(" ")[1]
    if (token == null) return res.sendStatus(400).send("Token not present")
    try {
        var decoded = jwt.verify(token, publicKEY, { algorithms: ['RS256'] });
        req.user = decoded.user
        next()
    } catch (err) {
        return res.status(401).send("Invalid or expired token")
    }
}

app.post("/login", async (req, res) => {
    if (test_user.user != req.body.user && test_user.password != req.body.password) res.status(404).send("Login Failed!")
    const accessToken = generateAccessTokenFromKey({ sub: req.body.user })
    res.json({ accessToken: accessToken })
});

app.get("/admin", decodeToken, (req, res) => {
    const authHeader = req.headers["authorization"]
    const token = authHeader.split(" ")[1]
    try {
        var decoded = jwt.verify(token, publicKEY, { algorithms: ['RS256'] });
        if (decoded.sub == "admin") {
            res.send("Successfully accessed admin endpoint")
        } else {
            res.status(403).send("Access Forbidden")
        }
    } catch (err) {
        res.status(401).send("Invalid or expired token")
    }
})

app.listen(5000, () => console.log("Server started http://localhost:5000"))