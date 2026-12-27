// BLAKE2b-256 (RFC 7693), unkeyed and incremental: the digest fs.replace.check compares contents by. Web Crypto has no
// BLAKE2. 64-bit words are pairs of 32-bit ones, the low one first. Pure; see blake2b.test.ts.

const IV = new Uint32Array([
  0xf3bcc908, 0x6a09e667, 0x84caa73b, 0xbb67ae85, 0xfe94f82b, 0x3c6ef372, 0x5f1d36f1, 0xa54ff53a, 0xade682d1, 0x510e527f, 0x2b3e6c1f, 0x9b05688c,
  0xfb41bd6b, 0x1f83d9ab, 0x137e2179, 0x5be0cd19,
])

// Message word per round and position, as an index into the 32-bit words.
const SIGMA = new Uint8Array(
  [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  ]
    .flat()
    .map(word => word * 2),
)

const BLOCK = 128
const OUT = 32

const v = new Uint32Array(32)
const m = new Uint32Array(32)

const mix = (a: number, b: number, c: number, d: number, x: number, y: number) => {
  let aLo = v[a]
  let aHi = v[a + 1]
  let bLo = v[b]
  let bHi = v[b + 1]
  let cLo = v[c]
  let cHi = v[c + 1]
  let dLo = v[d]
  let dHi = v[d + 1]

  let sum = (aLo >>> 0) + (bLo >>> 0) + m[x]
  aHi = (aHi + bHi + m[x + 1] + ((sum / 0x100000000) | 0)) | 0
  aLo = sum | 0
  let lo = dLo ^ aLo
  dLo = dHi ^ aHi // rotated right by 32
  dHi = lo
  sum = (cLo >>> 0) + (dLo >>> 0)
  cHi = (cHi + dHi + ((sum / 0x100000000) | 0)) | 0
  cLo = sum | 0
  lo = bLo ^ cLo
  let hi = bHi ^ cHi
  bLo = (lo >>> 24) ^ (hi << 8)
  bHi = (hi >>> 24) ^ (lo << 8)

  sum = (aLo >>> 0) + (bLo >>> 0) + m[y]
  aHi = (aHi + bHi + m[y + 1] + ((sum / 0x100000000) | 0)) | 0
  aLo = sum | 0
  lo = dLo ^ aLo
  hi = dHi ^ aHi
  dLo = (lo >>> 16) ^ (hi << 16)
  dHi = (hi >>> 16) ^ (lo << 16)
  sum = (cLo >>> 0) + (dLo >>> 0)
  cHi = (cHi + dHi + ((sum / 0x100000000) | 0)) | 0
  cLo = sum | 0
  lo = bLo ^ cLo
  hi = bHi ^ cHi

  v[a] = aLo
  v[a + 1] = aHi
  v[b] = (hi >>> 31) ^ (lo << 1) // by 63
  v[b + 1] = (lo >>> 31) ^ (hi << 1)
  v[c] = cLo
  v[c + 1] = cHi
  v[d] = dLo
  v[d + 1] = dHi
}

export class Blake2b256 {
  private h = new Uint32Array(IV)
  private block = new Uint8Array(BLOCK)
  private filled = 0
  private total = 0

  constructor() {
    this.h[0] ^= 0x01010000 ^ OUT
  }

  update(data: Uint8Array): this {
    let at = 0
    while (at < data.length) {
      if (this.filled === BLOCK) {
        this.total += BLOCK
        this.compress(this.block, 0, false)
        this.filled = 0
      }
      // Whole blocks straight from the input; the last one waits, as it may be the final one.
      while (this.filled === 0 && data.length - at > BLOCK) {
        this.total += BLOCK
        this.compress(data, at, false)
        at += BLOCK
      }
      const n = Math.min(BLOCK - this.filled, data.length - at)
      this.block.set(data.subarray(at, at + n), this.filled)
      this.filled += n
      at += n
    }
    return this
  }

  hex(): string {
    this.total += this.filled
    this.block.fill(0, this.filled)
    this.compress(this.block, 0, true)
    let out = ''
    for (let i = 0; i < OUT; i++) out += ((this.h[i >> 2] >>> (8 * (i & 3))) & 0xff).toString(16).padStart(2, '0')
    return out
  }

  private compress(data: Uint8Array, offset: number, last: boolean) {
    for (let i = 0; i < 16; i++) {
      v[i] = this.h[i]
      v[i + 16] = IV[i]
    }
    v[24] ^= this.total >>> 0
    v[25] ^= Math.floor(this.total / 0x100000000)
    if (last) {
      v[28] = ~v[28]
      v[29] = ~v[29]
    }
    for (let i = 0, p = offset; i < 32; i++, p += 4) m[i] = data[p] | (data[p + 1] << 8) | (data[p + 2] << 16) | (data[p + 3] << 24)
    for (let r = 0; r < 192; r += 16) {
      mix(0, 8, 16, 24, SIGMA[r], SIGMA[r + 1])
      mix(2, 10, 18, 26, SIGMA[r + 2], SIGMA[r + 3])
      mix(4, 12, 20, 28, SIGMA[r + 4], SIGMA[r + 5])
      mix(6, 14, 22, 30, SIGMA[r + 6], SIGMA[r + 7])
      mix(0, 10, 20, 30, SIGMA[r + 8], SIGMA[r + 9])
      mix(2, 12, 22, 24, SIGMA[r + 10], SIGMA[r + 11])
      mix(4, 14, 16, 26, SIGMA[r + 12], SIGMA[r + 13])
      mix(6, 8, 18, 28, SIGMA[r + 14], SIGMA[r + 15])
    }
    for (let i = 0; i < 16; i++) this.h[i] ^= v[i] ^ v[i + 16]
  }
}

const SLICE = 1024 * 1024

// A file's digest, read a megabyte at a time so the page stays usable. Rejects with an AbortError once `signal` says so.
export const fileDigest = async (file: Blob, signal: AbortSignal): Promise<string> => {
  const hash = new Blake2b256()
  for (let at = 0; at < file.size; at += SLICE) {
    const bytes = await file.slice(at, at + SLICE).arrayBuffer()
    if (signal.aborted) throw new DOMException('Cancelled', 'AbortError')
    hash.update(new Uint8Array(bytes))
  }
  return hash.hex()
}
