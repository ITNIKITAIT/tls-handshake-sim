const http = require('node:http');
const fs = require('node:fs');
const { X509Certificate } = require('node:crypto');
const topology = require('./topology.json');

const rootPem = fs.readFileSync(`${__dirname}/certs/root.crt`, 'utf8');
const root = new X509Certificate(rootPem);

const commonName = (dn) => dn.match(/CN=([^\n,]+)/)?.[1];

function verify(pem) {
  let cert;
  try {
    cert = new X509Certificate(pem);
  } catch {
    return { valid: false, reason: 'malformed certificate' };
  }
  const subject = commonName(cert.subject);
  if (!cert.verify(root.publicKey)) {
    return { valid: false, subject, reason: `signature does not match ${commonName(root.subject)}` };
  }
  if (cert.ca) return { valid: false, subject, reason: 'a CA certificate cannot identify a node' };
  const now = new Date();
  if (now < cert.validFromDate || now > cert.validToDate) {
    return { valid: false, subject, reason: 'certificate is expired or not yet valid' };
  }
  const validTo = cert.validToDate.toISOString().slice(0, 10);
  return { valid: true, subject, issuer: commonName(cert.issuer), validTo };
}

async function readJson(req) {
  let body = '';
  for await (const chunk of req) body += chunk;
  return JSON.parse(body);
}

http
  .createServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/root') {
      res.writeHead(200, { 'content-type': 'application/x-pem-file' });
      return res.end(rootPem);
    }
    if (req.method === 'POST' && req.url === '/verify') {
      let result;
      try {
        result = verify((await readJson(req)).certificate);
      } catch {
        result = { valid: false, reason: 'bad request' };
      }
      const name = `CN=${result.subject ?? '?'}`;
      console.log(result.valid ? `verify ${name}: valid` : `verify ${name}: rejected, ${result.reason}`);
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify(result));
    }
    res.writeHead(404).end();
  })
  .listen(topology.ca, () => console.log(`${commonName(root.subject)} on http://localhost:${topology.ca}`));
