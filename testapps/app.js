// Deliberately buggy test app (Node): JSON login that returns a bearer token.
// Usage: node app.js SECRET   Never deploy.
const http = require("http");
const crypto = require("crypto");
const tokens = new Set();
let hits = 0;
http.createServer((req, res) => {
  const send = (code, value) => {
    res.writeHead(code, { "Content-Type": "application/json" });
    res.end(JSON.stringify(value));
  };
  if (req.url === "/hits") return send(200, hits);
  hits++;
  if (req.url === "/login") {
    const token = crypto.randomBytes(24).toString("hex");
    tokens.add(token);
    return send(200, { data: { access_token: token } });
  }
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  if (!tokens.has(token)) return send(401, "please log in");
  // BUG ON PURPOSE: any logged-in user can read the admin file.
  send(200, req.url === "/file?name=admin" ? process.argv[2] : "your file");
}).listen(0, "127.0.0.1", function () { console.log(this.address().port); });
