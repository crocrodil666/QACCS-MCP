// JavaScript worker for the qaccs-op/1.0 schema.
// Reads one envelope from stdin, writes one JSON result to stdout.
// Runs with a scrubbed environment: no credentials are passed in.
import { createHash } from 'node:crypto';

const round6 = (x) => Math.floor(x * 1000000 + 0.5) / 1000000;

function apply(env) {
  if (env.schema !== 'qaccs-op/1.0') throw new Error(`schema mismatch: ${env.schema}`);
  const payload = env.payload || {};
  if (env.op === 'normalize') {
    const values = (payload.values || []).map(Number);
    if (!values.length) throw new Error('normalize needs a non-empty values list');
    const lo = Math.min(...values);
    const hi = Math.max(...values);
    const span = hi - lo;
    const out = values.map((v) => (Math.abs(span) <= 1e-12 ? 0.5 : (v - lo) / span));
    return { values: out.map(round6), min: round6(lo), max: round6(hi) };
  }
  if (env.op === 'threshold') {
    return { values: (payload.values || []).map((v) => (Number(v) >= 0.5 ? 1.0 : 0.0)) };
  }
  if (env.op === 'digest') {
    const text = String(payload.text ?? '');
    return {
      sha256: createHash('sha256').update(text, 'utf8').digest('hex'),
      bytes: Buffer.byteLength(text, 'utf8'),
    };
  }
  throw new Error(`unknown op: ${env.op}`);
}

let raw = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => { raw += chunk; });
process.stdin.on('end', () => {
  try {
    const result = apply(JSON.parse(raw));
    process.stdout.write(JSON.stringify(result));
  } catch (err) {
    process.stderr.write(String((err && err.message) || err));
    process.exit(1);
  }
});
