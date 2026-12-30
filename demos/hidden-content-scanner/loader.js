// Thin wrapper over the wasm exports. Also used by the Node parity test.
const enc = new TextEncoder();
const dec = new TextDecoder();

export async function load(source) {
  // source is a Response, ArrayBuffer or Uint8Array of the wasm file
  const bytes = source instanceof Response ? await source.arrayBuffer() : source;
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const x = instance.exports;
  const readOut = (len) => dec.decode(new Uint8Array(x.memory.buffer, x.out_ptr(), len));
  return {
    scan(bytesIn, kind) {
      const data = bytesIn instanceof Uint8Array ? bytesIn : enc.encode(bytesIn);
      const ptr = x.alloc(data.length);
      new Uint8Array(x.memory.buffer, ptr, data.length).set(data);
      const len = x.scan(ptr, data.length, kind);
      x.dealloc(ptr, data.length);
      return JSON.parse(readOut(len));
    },
    samples() {
      return JSON.parse(readOut(x.samples()));
    },
  };
}

export function kindFor(name, bytes) {
  const n = name.toLowerCase();
  const head = String.fromCharCode(...bytes.slice(0, 5));
  if (head === "%PDF-" || n.endsWith(".pdf")) return 3;
  if (n.endsWith(".svg")) return 2;
  if (/\.(html?|xhtml)$/.test(n)) return 1;
  return 0;
}
