const topology = require('../topology.json');

function neighbors(name) {
  return topology.links
    .filter((link) => link.includes(name))
    .map(([a, b]) => (a === name ? b : a))
    .sort();
}

// Breadth-first search gives the shortest path from `from` to every other node.
function shortestPaths(from) {
  const parent = { [from]: null };
  const queue = [from];
  while (queue.length) {
    const node = queue.shift();
    for (const next of neighbors(node)) {
      if (!(next in parent)) {
        parent[next] = node;
        queue.push(next);
      }
    }
  }
  return parent;
}

function route(from, to) {
  const parent = shortestPaths(from);
  const path = [];
  for (let node = to; node; node = parent[node]) path.unshift(node);
  return path;
}

// Children of `name` in the broadcast tree rooted at `origin`.
function children(origin, name) {
  const parent = shortestPaths(origin);
  return Object.keys(parent).filter((node) => parent[node] === name);
}

module.exports = { ...topology, neighbors, route, children };
