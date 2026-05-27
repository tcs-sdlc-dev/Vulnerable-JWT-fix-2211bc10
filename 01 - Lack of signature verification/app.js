var csrf = require("csurf");
var cookieParser = require("cookie-parser");
var express = require("express")
var jwt = require("jsonwebtoken");
var jws = require("jws")
const fs = require("fs")
var app = express()
const test_user = { user: "test", password: "test" }
app.use(express.json())
app.use(cookieParser());
app.use(csrf({ cookie: true }));
const privateKEY = fs.readFileSync('./privkey.pem', 'utf8');
var publicKEY = fs.readFileSync('./pubkey.pem', 'utf8');

function generateAccessTokenFromKey(payload) {
    return jwt.sign(payload, privateKEY, { expiresIn: "12h", algorithm: 'RS256' })
}

function decodeToken(req, res, next) {
    const authHeader = req.headers["authorization"]
    const token = authHeader.split(" ")[1]
    if (token == null) res.sendStatus(400).send("Token not present")
    try {
        var decoded = jwt.verify(token, publicKEY, { algorithms: ['RS256'] });
        req.user = decoded.user
        next()
    } catch (err) {
        return res.sendStatus(403);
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
    } catch (err) {
        return res.status(403).send("Access Forbidden");
    }
    if (decoded.sub == "admin") {
        res.send("Successfully accessed admin endpoint")
    } else {
        res.status(403).send("Access Forbidden")
    }
})

app.listen(5000, () => console.log("Server started http://localhost:5000"))