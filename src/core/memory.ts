/**
 * crypto-secure v3 — best-effort memory hygiene for secret material.
 *
 * JavaScript cannot guarantee the physical erasure of plaintext (the GC and
 * optimizing compilers may keep extra copies), but explicitly zeroing every
 * buffer we control strictly narrows the window that process-memory
 * inspection tools get. The core wipes:
 *   - ML-KEM / X25519 shared secrets immediately after HKDF derivation
 *   - derived AEAD keys after every seal/open call
 *   - session signing material on provider dispose
 */

// Type-only augmentation so `Symbol.dispose` is available with lib ES2022.
declare global {
  interface SymbolConstructor {
    readonly dispose: symbol;
  }
}

export function randomBytes(n: number): Uint8Array {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

const PASSES = 3;

/** Overwrite every byte with zeros, multiple passes (OWASP W2/W3 guidance). */
export function secureZero(data: Uint8Array): void {
  for (let p = 0; p < PASSES; p++) data.fill(0);
}

/**
 * A secret byte container that is scrubbed on dispose.
 *
 * Usage:
 *   using (const key = Secret.of(randomBytes(32))) { ... }   // TS 5.2+
 *   const key = Secret.of(x); try { ... } finally { key.dispose(); }
 *
 * `reveal()` returns the *internal* view — never branch on/keep/copy it
 * except into other Secret objects.
 */
export class Secret {
  private _bytes: Uint8Array | null;
  private _wiped = false;

  private constructor(bytes: Uint8Array) {
    this._bytes = bytes;
  }

  /** Wrap existing bytes (becomes owned by the Secret). */
  static of(bytes: Uint8Array): Secret {
    return new Secret(bytes);
  }

  /** Create `n` random secret bytes. */
  static random(n: number): Secret {
    return new Secret(randomBytes(n));
  }

  get length(): number {
    return this._bytes?.length ?? 0;
  }

  get wiped(): boolean {
    return this._wiped;
  }

  /** Direct view of the bytes. Callers must not write to or retain this. */
  reveal(): Uint8Array {
    if (this._bytes === null) throw new TypeError("Secret already wiped");
    return this._bytes;
  }

  /** Independent copy (caller is responsible for its lifetime). */
  clone(): Uint8Array {
    if (this._bytes === null) throw new TypeError("Secret already wiped");
    return new Uint8Array(this._bytes);
  }

  /** Scrub the material. Idempotent. */
  dispose(): void {
    if (!this._wiped && this._bytes !== null) {
      secureZero(this._bytes);
      this._bytes = null;
      this._wiped = true;
    }
  }

  /** TS 5.2+ explicit resource management (`using`) compatibility. */
  [Symbol.dispose](): void {
    this.dispose();
  }
}

// `Symbol.dispose` exists natively on modern runtimes; ensure fallback shape.
if (!(Symbol as { dispose?: symbol }).dispose) {
  Object.defineProperty(Symbol, "dispose", { value: Symbol.for("Symbol.dispose") });
}
