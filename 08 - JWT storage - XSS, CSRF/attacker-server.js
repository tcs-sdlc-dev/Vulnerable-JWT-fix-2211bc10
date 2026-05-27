const cookieParser = require('cookie-parser');
const csrf = require('csurf');
const express = require('express');
var cors = require('cors');
const port = 4000;

const app = express();
const stolenData = [];
let maliciousLink = '';

app.use(cors());
app.use(cookieParser());
app.use(csrf({ cookie: true }));

app.set('views', './views');
app.set('view engine', 'ejs');

app.use(express.static('public'));

app.get('/', function(req, res) {
  res.render('index');
});

app.listen(port, () => console.log(`Attacker server listening at localhost:${port}`));