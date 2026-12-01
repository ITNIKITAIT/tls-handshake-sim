const net = require('node:net');
const readline = require('node:readline');
const { EventEmitter } = require('node:events');
const { randomBytes } = require('node:crypto');
const { setTimeout: sleep } = require('node:timers/promises');
const topology = require('./topology');

// Slow radio: small packets, and each packet takes time to go over a link.
const PACKET_SIZE = Number(process.env.PACKET_SIZE ?? 64);
const LINK_DELAY = Number(process.env.LINK_DELAY ?? 20);

const plural = (count) => `${count} packet${count === 1 ? '' : 's'}`;

class Network extends EventEmitter {
  constructor(name, log) {
    super();
    this.name = name;
    this.log = log;
    this.links = new Map();
    this.partial = new Map();
    this.intercept = () => false;
    this.tamper = false;
  }

  listen() {
    net.createServer((socket) => this.attach(socket)).listen(topology.nodes[this.name]);
    // The node with the later name dials, so every link is opened once.
    for (const neighbor of topology.neighbors(this.name)) {
      if (neighbor < this.name) this.dial(neighbor);
    }
  }

  dial(neighbor) {
    const socket = net.connect(topology.nodes[neighbor], 'localhost');
    socket.on('connect', () => {
      socket.write(`${JSON.stringify({ link: this.name })}\n`);
      this.attach(socket, neighbor);
    });
    socket.on('error', () => {
      if (!this.links.has(neighbor)) setTimeout(() => this.dial(neighbor), 300);
    });
  }

  attach(socket, neighbor) {
    if (neighbor) this.addLink(neighbor, socket);
    readline.createInterface({ input: socket }).on('line', (line) => {
      const packet = JSON.parse(line);
      if (packet.link) {
        neighbor = packet.link;
        this.addLink(neighbor, socket);
      } else {
        this.receive(packet);
      }
    });
    socket.on('error', () => {});
    socket.on('close', () => {
      if (this.links.get(neighbor)?.socket === socket) this.links.delete(neighbor);
    });
  }

  addLink(neighbor, socket) {
    this.links.set(neighbor, { socket, queue: [], busy: false });
    const all = topology.neighbors(this.name);
    if (all.every((name) => this.links.has(name))) this.log(`links up: ${all.join(', ')}`);
  }

  send(dst, kind, body, src = this.name) {
    const id = randomBytes(4).toString('hex');
    const total = Math.max(1, Math.ceil(body.length / PACKET_SIZE));
    const next = topology.route(this.name, dst)[1];
    for (let seq = 0; seq < total; seq++) {
      const data = body.subarray(seq * PACKET_SIZE, (seq + 1) * PACKET_SIZE).toString('base64');
      this.transmit(next, { src, dst, kind, id, seq, total, data });
    }
    return total;
  }

  transmit(neighbor, packet) {
    const link = this.links.get(neighbor);
    if (!link) return this.log(`✗ no link to ${neighbor}, packet dropped`);
    link.queue.push(packet);
    if (!link.busy) this.drain(link);
  }

  async drain(link) {
    link.busy = true;
    while (link.queue.length) {
      await sleep(LINK_DELAY);
      link.socket.write(`${JSON.stringify(link.queue.shift())}\n`);
    }
    link.busy = false;
  }

  receive(packet) {
    if (packet.dst !== this.name && !this.intercept(packet)) return this.relay(packet);
    const key = `${packet.src}:${packet.id}`;
    const message = this.partial.get(key) ?? { chunks: [], count: 0 };
    message.chunks[packet.seq] = Buffer.from(packet.data, 'base64');
    message.count++;
    this.partial.set(key, message);
    if (message.count < packet.total) return;
    this.partial.delete(key);
    const { src, dst, kind, total } = packet;
    this.emit('message', { src, dst, kind, body: Buffer.concat(message.chunks), packets: total });
  }

  relay(packet) {
    const next = topology.route(this.name, packet.dst)[1];
    if (packet.seq === 0) this.log(`relay ${packet.src}→${packet.dst} ${packet.kind} (${plural(packet.total)}) → ${next}`);
    if (this.tamper && packet.kind === 'data' && packet.seq === packet.total - 1) {
      const data = Buffer.from(packet.data, 'base64');
      data[data.length - 1] ^= 1;
      packet.data = data.toString('base64');
      this.log(`⚠ tampered: flipped one bit in ${packet.src}→${packet.dst} data`);
    }
    this.transmit(next, packet);
  }
}

module.exports = { Network, plural, PACKET_SIZE, LINK_DELAY };
