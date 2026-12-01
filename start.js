const { spawn } = require('node:child_process');
const readline = require('node:readline');
const topology = require('./topology.json');
const { PACKET_SIZE, LINK_DELAY } = require('./lib/network');

const colors = { CA: 37, A: 31, B: 32, C: 33, D: 34, E: 35, F: 36 };
const children = {};

function run(name, args) {
  const child = spawn(process.execPath, args, { cwd: __dirname, stdio: ['pipe', 'pipe', 'inherit'] });
  readline.createInterface({ input: child.stdout }).on('line', (line) => {
    console.log(`\x1b[${colors[name]}m[${name}]\x1b[0m ${line}`);
  });
  children[name] = child;
}

console.log(`links: ${topology.links.map((link) => link.join('–')).join(', ')}`);
console.log(`radio: ${PACKET_SIZE} B per packet, ${LINK_DELAY} ms per packet on each link`);
run('CA', ['ca.js']);
for (const name of Object.keys(topology.nodes)) run(name, ['node.js', name]);

readline.createInterface({ input: process.stdin }).on('line', (line) => {
  const [name, ...command] = line.trim().split(/\s+/);
  if (!(name in topology.nodes)) {
    return console.log('usage: <node> connect|route|send|file|broadcast|attack …   e.g. A send D Привіт');
  }
  children[name].stdin.write(`${command.join(' ')}\n`);
}).on('close', () => process.exit());

process.on('exit', () => Object.values(children).forEach((child) => child.kill()));
process.on('SIGINT', () => process.exit());
