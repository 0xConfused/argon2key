// SPDX-License-Identifier: AGPL-3.0-or-later

import { argon2id } from 'hash-wasm';

export interface Argon2WorkerDeriveRequest {
  id: string;
  type: 'derive';
  password: Uint8Array;
  salt: Uint8Array;
  secret?: Uint8Array;
  iterations: number;
  parallelism: number;
  memorySize: number;
  hashLength: number;
}

export interface Argon2WorkerResponse {
  id: string;
  ok: boolean;
  derivedBytes?: Uint8Array;
  error?: string;
}

self.onmessage = async (event: MessageEvent<Argon2WorkerDeriveRequest>) => {
  const msg = event.data;
  try {
    const derived = await argon2id({
      password: msg.password,
      salt: msg.salt,
      secret: msg.secret,
      iterations: msg.iterations,
      parallelism: msg.parallelism,
      memorySize: msg.memorySize,
      hashLength: msg.hashLength,
      outputType: 'binary',
    });

    msg.password.fill(0);
    if (msg.secret) msg.secret.fill(0);

    const response: Argon2WorkerResponse = {
      id: msg.id,
      ok: true,
      derivedBytes: derived,
    };
    (self as unknown as Worker).postMessage(response, [derived.buffer]);
  } catch (err: unknown) {
    if (msg.password) msg.password.fill(0);
    if (msg.secret) msg.secret.fill(0);
    const response: Argon2WorkerResponse = {
      id: msg.id,
      ok: false,
      error: err instanceof Error ? err.message : 'Argon2id WebAssembly worker execution failed.',
    };
    (self as unknown as Worker).postMessage(response);
  }
};
