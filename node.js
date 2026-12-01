const fs = require('node:fs');
const path = require('node:path');
const readline = require('node:readline');
const crypto = require('node:crypto');
const topology = require('./lib/topology');
const { Network, plural } = require('./lib/network');
const { Session, deriveKeys } = require('./lib/session');

const me = process.argv[2];
if (!(me in topology.nodes)) {
  console.error(`usage: node node.js <${Object.keys(topology.nodes).join('|')}>`);
  process.exit(1);
}

const certs = path.join(__dirname, 'certs');
const certificate = fs.readFileSync(`${certs}/${me}.crt`, 'utf8');
const privateKey = crypto.createPrivateKey(fs.readFileSync(`${certs}/${me}.key`));
const OAEP = { padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' };

const log = (message) => console.log(message);
const short = (buffer) => `${buffer.toString('hex').slice(0, 8)}…`;
const json = (value) => Buffer.from(JSON.stringify(value));
const sha256 = (...parts) => crypto.createHash('sha256').update(Buffer.concat(parts)).digest('hex');
const commonName = (pem) => new crypto.X509Certificate(pem).subject.match(/CN=([^\n,]+)/)[1];

const network = new Network(me, log);
const clientHandshakes = new Map();
const serverHandshakes = new Map();
const sessions = new Map();
const peers = new Map();
const connecting = new Map();
let attack = 'off';

network.intercept = (packet) => (attack === 'fake-cert' || attack === 'own-cert') && packet.kind === 'client_hello';

// 1. Client hello
function connect(peer) {
  if (peers.has(peer)) return Promise.resolve(peers.get(peer));
  if (connecting.has(peer)) return connecting.get(peer);
  const sid = crypto.randomBytes(8).toString('hex');
  const clientRandom = crypto.randomBytes(32);
  const hello = json({ sid, random: clientRandom.toString('hex') });
  const promise = new Promise((resolve, reject) => {
    clientHandshakes.set(sid, { peer, clientRandom, transcript: [hello], resolve, reject, started: Date.now() });
    setTimeout(() => fail(sid, 'no answer'), 30000).unref();
  }).finally(() => connecting.delete(peer));
  connecting.set(peer, promise);
  const packets = network.send(peer, 'client_hello', hello);
  log(`→ ${peer} ClientHello random=${short(clientRandom)} (${plural(packets)})`);
  return promise;
}

function fail(sid, reason) {
  const state = clientHandshakes.get(sid);
  if (!state) return;
  clientHandshakes.delete(sid);
  sessions.delete(sid);
  state.reject(new Error(`handshake with ${state.peer} aborted: ${reason}`));
}

// 2. Server hello with the certificate
function onClientHello(src, body) {
  const { sid, random } = JSON.parse(body);
  const serverRandom = crypto.randomBytes(32);
  const hello = json({ sid, random: serverRandom.toString('hex'), certificate });
  serverHandshakes.set(sid, { peer: src, clientRandom: Buffer.from(random, 'hex'), serverRandom, transcript: [body, hello] });
  log(`← ${src} ClientHello random=${random.slice(0, 8)}…`);
  const packets = network.send(src, 'server_hello', hello);
  log(`→ ${src} ServerHello random=${short(serverRandom)} + certificate CN=${me} (${plural(packets)})`);
}

// 3. Certificate check at the CA, 4. premaster, 5. session keys, 6. Finished
async function onServerHello(src, body) {
  const { sid, random, certificate: pem } = JSON.parse(body);
  const state = clientHandshakes.get(sid);
  if (!state || state.peer !== src) return;
  state.transcript.push(body);
  log(`← ${src} ServerHello random=${random.slice(0, 8)}… certificate CN=${commonName(pem)}`);

  let verdict;
  try {
    const response = await fetch(`http://localhost:${topology.ca}/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ certificate: pem }),
    });
    verdict = await response.json();
  } catch {
    return fail(sid, 'CA is unreachable');
  }
  if (!verdict.valid) return fail(sid, `CA rejected the certificate: ${verdict.reason}`);
  if (verdict.subject !== src) return fail(sid, `certificate is for ${verdict.subject}, expected ${src}`);
  log(`CA: certificate CN=${verdict.subject} is valid, issued by ${verdict.issuer} until ${verdict.validTo}`);

  const premaster = crypto.randomBytes(48);
  const encrypted = crypto.publicEncrypt({ key: new crypto.X509Certificate(pem).publicKey, ...OAEP }, premaster);
  const message = json({ sid, premaster: encrypted.toString('base64') });
  state.transcript.push(message);
  const packets = network.send(src, 'premaster', message);
  log(`→ ${src} premaster ${short(premaster)} encrypted with ${src}'s public key (${plural(packets)})`);

  const keys = deriveKeys(premaster, state.clientRandom, Buffer.from(random, 'hex'));
  const session = new Session(sid, src, keys.client, keys.server);
  sessions.set(sid, session);
  log(`session keys: ${me}→${src} ${short(keys.client)}, ${src}→${me} ${short(keys.server)}`);
  sendFinished(session, state.transcript);
}

function onPremaster(src, body) {
  const { sid, premaster: encrypted } = JSON.parse(body);
  const state = serverHandshakes.get(sid);
  if (!state || state.peer !== src) return;
  state.transcript.push(body);
  const premaster = crypto.privateDecrypt({ key: privateKey, ...OAEP }, Buffer.from(encrypted, 'base64'));
  log(`← ${src} premaster decrypted with private key: ${short(premaster)}`);
  const keys = deriveKeys(premaster, state.clientRandom, state.serverRandom);
  sessions.set(sid, new Session(sid, src, keys.server, keys.client));
  log(`session keys: ${src}→${me} ${short(keys.client)}, ${me}→${src} ${short(keys.server)}`);
}

function sendFinished(session, transcript) {
  const record = session.seal('finished', json({ message: 'готовий', transcript: sha256(...transcript) }));
  const packets = network.send(session.peer, 'finished', record);
  log(`→ ${session.peer} Finished "готовий" encrypted with session key (${plural(packets)})`);
}

// 7. Both sides confirmed the keys: the channel is open
function onFinished(src, record) {
  const sid = record.subarray(0, 8).toString('hex');
  const session = sessions.get(sid);
  const state = clientHandshakes.get(sid) ?? serverHandshakes.get(sid);
  if (!session || !state || session.peer !== src) return;
  const { message, transcript } = JSON.parse(session.open('finished', record));
  if (message !== 'готовий' || transcript !== sha256(...state.transcript)) throw new Error('Finished does not match the handshake');
  log(`← ${src} Finished "${message}" decrypted, handshake transcript matches`);
  peers.set(src, session);
  if (serverHandshakes.delete(sid)) {
    sendFinished(session, state.transcript);
    log(`✓ secure channel with ${src} open`);
  } else {
    clientHandshakes.delete(sid);
    log(`✓ secure channel with ${src} open, handshake took ${Date.now() - state.started} ms`);
    state.resolve(session);
  }
}

async function sendData(peer, payload) {
  const session = await connect(peer);
  return network.send(peer, 'data', session.seal('data', json(payload)));
}

function onData(src, record, packets) {
  const sid = record.subarray(0, 8).toString('hex');
  const session = sessions.get(sid);
  if (!session || session.peer !== src) return log(`✗ data from ${src} for an unknown session dropped`);
  let payload;
  try {
    payload = JSON.parse(session.open('data', record));
  } catch (err) {
    close(session);
    network.send(src, 'alert', json({ sid, reason: 'bad_record_mac' }));
    return log(`✗ record from ${src} rejected (${err.message}), session closed, alert sent`);
  }
  if (payload.type === 'chat') log(`← ${src} chat: "${payload.text}" (${plural(packets)})`);
  if (payload.type === 'file') saveFile(src, payload, packets);
  if (payload.type === 'broadcast') {
    const via = src === payload.origin ? '' : ` via ${src}`;
    log(`← broadcast from ${payload.origin}${via}: "${payload.text}"`);
    broadcast(payload);
  }
}

function saveFile(src, { name, content }, packets) {
  const file = path.basename(name);
  const data = Buffer.from(content, 'base64');
  const dir = path.join(__dirname, 'received', me);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, file), data);
  log(`← ${src} file ${file} (${data.length} B, ${plural(packets)}), sha256 ${sha256(data).slice(0, 16)}…, saved to received/${me}/${file}`);
}

function onAlert(src, body) {
  const { sid, reason } = JSON.parse(body);
  const session = sessions.get(sid);
  if (session) close(session);
  log(`← ${src} alert ${reason}: session closed, the next message starts a new handshake`);
}

function close(session) {
  sessions.delete(session.sid);
  if (peers.get(session.peer) === session) peers.delete(session.peer);
}

// Broadcast goes down the shortest-path tree of the origin, each hop over its own secure channel.
async function broadcast(payload) {
  const next = topology.children(payload.origin, me);
  if (!next.length) return;
  log(`broadcast → ${next.join(', ')}`);
  const results = await Promise.allSettled(next.map((peer) => sendData(peer, payload)));
  for (const result of results) if (result.status === 'rejected') log(`✗ ${result.reason.message}`);
}

// Attack demo: a relay node answers someone else's ClientHello.
function intercept(src, dst, body) {
  const { sid } = JSON.parse(body);
  const forged = attack === 'fake-cert' ? fs.readFileSync(`${certs}/fake-${dst}.crt`, 'utf8') : certificate;
  const hello = json({ sid, random: crypto.randomBytes(32).toString('hex'), certificate: forged });
  network.send(src, 'server_hello', hello, dst);
  const what = attack === 'fake-cert' ? `forged certificate CN=${dst} from a fake CA` : `own certificate CN=${me}`;
  log(`⚠ intercepted ClientHello ${src}→${dst}, answering as ${dst} with ${what}`);
}

const handlers = {
  client_hello: onClientHello,
  server_hello: onServerHello,
  premaster: onPremaster,
  finished: onFinished,
  data: onData,
  alert: onAlert,
};

network.on('message', ({ src, dst, kind, body, packets }) => {
  const handle = dst === me ? handlers[kind] : () => intercept(src, dst, body);
  Promise.resolve()
    .then(() => handle(src, body, packets))
    .catch((err) => log(`✗ ${kind} from ${src}: ${err.message}`));
});

const commands = {
  async connect(target) {
    if (peers.has(target)) return log(`secure channel with ${target} is already open`);
    await connect(target);
  },
  route(target) {
    log(`route to ${target}: ${topology.route(me, target).join(' → ')}`);
  },
  async send(target, text) {
    const packets = await sendData(target, { type: 'chat', text });
    log(`→ ${target} chat "${text}" encrypted (${plural(packets)})`);
  },
  async file(target, name) {
    const file = path.basename(name);
    const data = fs.readFileSync(path.join(__dirname, 'files', file));
    const packets = await sendData(target, { type: 'file', name: file, content: data.toString('base64') });
    log(`→ ${target} file ${file} (${data.length} B, sha256 ${sha256(data).slice(0, 16)}…) encrypted (${plural(packets)})`);
  },
  async broadcast(...words) {
    const text = words.join(' ');
    log(`broadcast "${text}"`);
    await broadcast({ type: 'broadcast', origin: me, text });
  },
  attack(mode) {
    if (!['fake-cert', 'own-cert', 'tamper', 'off'].includes(mode)) throw new Error('attack fake-cert | own-cert | tamper | off');
    attack = mode;
    network.tamper = mode === 'tamper';
    log(`attack mode: ${mode}`);
  },
};

readline.createInterface({ input: process.stdin }).on('line', (line) => {
  const [command, target, ...rest] = line.trim().split(/\s+/);
  const run = commands[command];
  if (!run) return log(`commands: ${Object.keys(commands).join(', ')}`);
  const needsNode = ['connect', 'route', 'send', 'file'].includes(command);
  if (needsNode && (!(target in topology.nodes) || target === me)) return log(`✗ unknown node ${target}`);
  const args = command === 'broadcast' ? [target, ...rest] : [target, rest.join(' ')];
  Promise.resolve()
    .then(() => run(...args))
    .catch((err) => log(`✗ ${err.message}`));
});

network.listen();
log(`node ${me} on port ${topology.nodes[me]}, neighbors: ${topology.neighbors(me).join(', ')}`);
