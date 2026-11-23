// SPDX-License-Identifier: Apache-2.0
import type { FetchLike } from "./types.js";

type Answer = Awaited<ReturnType<FetchLike>>;

/** Thrown when an answer is larger than the limit. */
export class BodyTooLarge extends Error {}

/**
 * Read a JSON answer with a size limit. With a body stream the bytes are counted as they arrive and
 * reading stops past `limit`; without one (a minimal fetch stand-in) `json()` is used.
 */
export async function readJson(res: Answer, limit: number): Promise<unknown> {
  const stream = res.body;
  if (!stream) return res.json();
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > limit) {
        await Promise.resolve(reader.cancel()).catch(() => undefined);
        throw new BodyTooLarge();
      }
      chunks.push(value);
    }
  }
  const all = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    all.set(c, at);
    at += c.byteLength;
  }
  return JSON.parse(new TextDecoder().decode(all));
}
