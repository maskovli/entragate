// Build-time helper: converts a world GeoJSON into a compact SVG path,
// equirectangular projection on a 1000x500 viewBox, written to public/worldmap.js.
// Usage: node tools/make-worldmap.mjs /tmp/world.geo.json

import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const src = process.argv[2];
if (!src) {
  console.error('usage: node make-worldmap.mjs <countries.geo.json>');
  process.exit(1);
}

const W = 1000, H = 500;
const px = (lon) => +(((lon + 180) / 360) * W).toFixed(1);
const py = (lat) => +(((90 - lat) / 180) * H).toFixed(1);

const geo = JSON.parse(readFileSync(src, 'utf8'));
let d = '';
for (const f of geo.features) {
  if (f.id === 'ATA') continue; // dropp Antarktis — visuell støy nederst
  const polys = f.geometry.type === 'Polygon' ? [f.geometry.coordinates] : f.geometry.coordinates;
  for (const poly of polys) {
    const ring = poly[0]; // ytre ring holder for et bakgrunnskart
    if (ring.length < 8) continue; // dropp småøyer
    let prev = null;
    const pts = [];
    for (const [lon, lat] of ring) {
      const x = px(lon), y = py(lat);
      if (prev && Math.abs(x - prev[0]) < 1.2 && Math.abs(y - prev[1]) < 1.2) continue;
      pts.push([x, y]);
      prev = [x, y];
    }
    if (pts.length < 3) continue;
    d += `M${pts.map(([x, y]) => `${x} ${y}`).join('L')}Z`;
  }
}

const out = `const WORLD_PATH = ${JSON.stringify(d)};\n`;
const dest = path.join(__dirname, '..', 'public', 'worldmap.js');
writeFileSync(dest, out);
console.log(`wrote ${dest} (${(out.length / 1024).toFixed(0)} KB)`);
