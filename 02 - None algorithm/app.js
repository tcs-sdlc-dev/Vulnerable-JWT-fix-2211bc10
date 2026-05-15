var express = require("express")
var jwt = require("jsonwebtoken");
var jws = require("jws")
const fs = require("fs")
const jose = require('node-jose');
var app = express()
const test_user = { user: "test", password: "test" }
app.use(express.json())
var app = express()
app.use(express.json())

const privateKEY = process.env.JWT_PRIVATE_KEY
    ? process.env.JWT_PRIVATE_KEY.replace(/\\n/g, '\n')
    : fs.readFileSync(process.env.JWT_PRIVATE_KEY_PATH || './private.pem', 'utf8');
var publicKEY = fs.readFileSync('./pubkey.pem', 'utf8');

function generateAccessTokenFromKey(sub) {
    return jwt.sign(sub, privateKEY, { expiresIn: "12h", algorithm: 'RS256' })
}

function validateTokenRS256(req, res, next) {
    //get token from request header
    const authHeader = req.headers["authorization"]
    const token = authHeader.split(" ")[1]
    //the request header contains the token "Bearer <token>", split the string and use the second value in the split array
    if (token == null) res.sendStatus(400).send("Token not present")
    jwt.verify(token, publicKEY, (err, user) => {
        if (err) {
            res.status(403).send("Token invalid")
        }
        else {
            req.user = user
            next()
        }
    })
}

app.post("/login", async (req, res) => {
    if (test_user.user != req.body.user && test_user.password != req.body.password) res.status(404).send("Login Failed!")
    const accessToken = generateAccessTokenFromKey({ sub: req.body.user })
    res.json({ accessToken: accessToken })
});

app.get("/admin", validateTokenRS256, (req, res) => {
    const authHeader = req.headers["authorization"]
    const token = authHeader.split(" ")[1]
    var decoded = jwt.decode(token);
    if (decoded.sub == "admin") {
        res.send("Successfully accessed admin endpoint")
    } else {
        res.status(403).send("Access Forbidden")
    }
})

app.listen(5000, () => console.log("Server started http://localhost:5000"))