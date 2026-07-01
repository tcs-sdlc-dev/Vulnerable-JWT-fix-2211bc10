var express = require("express")
var jwt = require("jsonwebtoken");
var jws = require("jws")
const fs = require("fs")
var app = express()
const test_user = { user: "test", password: "test" }
app.use(express.json())

const privateKEY = fs.readFileSync(process.env.JWT_PRIVATE_KEY_PATH || './private.pem', 'utf8');
var publicKEY = fs.readFileSync('./pubkey.pem', 'utf8');

function generateAccessTokenFromKey(sub) {
    return jwt.sign(sub, privateKEY, { expiresIn: "12h", algorithm: 'RS256' })
}

function decodeToken(req, res, next) {
    const authHeader = req.headers["authorization"];
    const token = authHeader && authHeader.split(" ")[1];
    if (token == null) return res.status(401).send("Token not present");
    jwt.verify(token, publicKEY, { algorithms: ['RS256'] }, (err, decoded) => {
        if (err) return res.sendStatus(403);
        req.user = decoded;
        next();
    });
}

app.post("/login", async (req, res) => {
    if (test_user.user != req.body.user && test_user.password != req.body.password) res.status(404).send("Login Failed!")
    const accessToken = generateAccessTokenFromKey({ sub: req.body.user })
    res.json({ accessToken: accessToken })
});

app.get("/admin", decodeToken, (req, res) => {
    if (req.user && req.user.sub === "admin") {
        res.send("Successfully accessed admin endpoint");
    } else {
        res.status(403).send("Access Forbidden");
    }
});

app.listen(5000, () => console.log("Server started http://localhost:5000"))