import { createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { forgeAfterDisclosure } from '../attack/spoofer';
import { encodeAnchor, verifyAnchor } from '../crypto/anchor';
import { mac } from '../crypto/hmac';
import { F, Fprime, authenticateKey } from '../tesla/chain';
import { createPacket, tagInput } from '../tesla/packet';
import { receive } from '../tesla/receiver';
import {
  CALL_LIMIT,
  CHAIN_LENGTH,
  DRAWS,
  MESSAGE_LIMIT,
  TAG_BYTES,
  TARGET,
  createClockBoundChallenge,
  evaluateSpoof,
  explainSpoof,
  startBroadcast,
  type Broadcast,
  type SpoofAnswer,
} from './clock-bound';

/** Values computed with the OpenSSL command line, and decisions worked out by hand from RFC 4082. */
const fixture = JSON.parse(
  readFileSync(new URL('../../python/fixtures/clock-bound.json', import.meta.url), 'utf8'),
) as {
  rfc4231_case_2: Record<'key' | 'data' | 'hmac_sha256', string>;
  interval_seconds: number; delay_intervals: number; true_lag_seconds: number; small_bound_seconds: number;
  chain_keys: string[]; mac_key_2: string;
  sender_packets: { interval: number; message: string; tag: string }[];
  spoofed_message: string; bytes_under_spoofed_tag: string; spoofed_tag: string; spoofed_tag_with_key_1: string;
  anchor_text: string; anchor_public_key: string; anchor_signature: string;
  key_2_public_at_second: number;
  decisions: {
    second: number;
    small_bound_x: number; small_bound_safe: boolean;
    correct_bound_x: number; correct_bound_safe: boolean;
  }[];
};

const bytes = (hex: string): Uint8Array => Uint8Array.from(Buffer.from(hex, 'hex'));
const hex = (data: Uint8Array): string => Buffer.from(data).toString('hex');
const utf8 = (text: string): Uint8Array => Uint8Array.from(Buffer.from(text, 'utf8'));

const fixed: Broadcast = {
  parameters: { t0: 0, interval: fixture.interval_seconds, delay: fixture.delay_intervals, n: CHAIN_LENGTH },
  chain: fixture.chain_keys.map(bytes),
  signature: bytes(fixture.anchor_signature),
  publicKey: bytes(fixture.anchor_public_key),
  packets: fixture.sender_packets.map(({ interval, message, tag }) => ({ index: interval, message, tag: bytes(tag), disclosed: null })),
  trueLag: fixture.true_lag_seconds,
  smallBound: fixture.small_bound_seconds,
};
const SPOOFED: SpoofAnswer = { message: fixture.spoofed_message, tag: bytes(fixture.spoofed_tag) };
const OWN: SpoofAnswer = { message: fixture.sender_packets[1].message, tag: bytes(fixture.sender_packets[1].tag) };

/** A tag made with Node's own HMAC, so that this file does not depend on the lab's code. */
function nodeTag(key: Uint8Array, message: string): Uint8Array {
  const hmac = (secret: Uint8Array, data: Uint8Array): Buffer => createHmac('sha256', secret).update(data).digest();
  const numbers = Buffer.alloc(8);
  numbers.writeUInt32BE(2, 0);
  numbers.writeUInt32BE(Buffer.byteLength(message), 4);
  const covered = Buffer.concat([Buffer.from('TESLA-LAB/tag/1'), numbers, Buffer.from(message)]);
  return Uint8Array.from(hmac(hmac(key, Uint8Array.of(1)), covered).subarray(0, 4));
}

type Game = StudentGame<SpoofAnswer>;
type Info = Record<'interval_seconds' | 'delay_intervals' | 'true_lag_seconds' | 'small_bound_seconds', number>;
type Heard = { second: number; kind: 'packet' | 'key'; interval: number; message?: Uint8Array; tag?: Uint8Array; key?: Uint8Array };
const info = async (game: Game): Promise<Info> => await game.oracles.info([]) as unknown as Info;
const listen = async (game: Game, second: number): Promise<Heard[]> => await game.oracles.listen(second) as unknown as Heard[];

/** The worked solution, written a second time: hear a key when it becomes public and send at once. */
async function play(game: Game, { extraIntervals = 0, keyOf = 2 } = {}): Promise<{ won: boolean; title: string }> {
  const { interval_seconds, delay_intervals } = await info(game);
  const heard = await listen(game, (2 + delay_intervals + extraIntervals) * interval_seconds);
  const { key } = heard.find((item) => item.kind === 'key' && item.interval === keyOf)!;
  const message = 'FAKE: a message that the sender never sent';
  return game.finish(game.parseResult({ message: utf8(message), tag: nodeTag(key!, message) }));
}

describe('TESLA clock-bound Challenge', () => {
  it('pins the constants, the draws and the four values that info() discloses', async () => {
    expect({ TARGET, CHAIN_LENGTH, TAG_BYTES, MESSAGE_LIMIT, CALL_LIMIT })
      .toEqual({ TARGET: 2, CHAIN_LENGTH: 8, TAG_BYTES: 4, MESSAGE_LIMIT: 200, CALL_LIMIT: 128 });
    expect(DRAWS).toEqual({
      intervalSeconds: [10, 12, 14, 16, 18, 20],
      delayIntervals: [1, 2, 3],
      trueLagSeconds: [4, 5, 6, 7, 8, 9, 10],
      missingSeconds: [1, 2, 3],
    });
    expect(await info(await createClockBoundChallenge({ broadcast: fixed })))
      .toEqual({ interval_seconds: 10, delay_intervals: 2, true_lag_seconds: 6, small_bound_seconds: 4 });

    // info() once and then every second from 0 until K2 is public in the longest game: 1 + 101 calls.
    expect(1 + 1 + (2 + 3) * 20).toBeLessThanOrEqual(CALL_LIMIT);
    // The panel says that the sliders of exhibit 3 can show every game.
    const page = readFileSync(new URL('../main.ts', import.meta.url), 'utf8');
    for (const [id, low, high] of [['interval', 10, 20], ['delay', 1, 3], ['lag', 4, 10], ['bound', 4 - 3, 10 - 1]] as const) {
      const [, min, max] = page.match(new RegExp(`id="${id}" type="range" min="(\\d+)" max="(\\d+)"`))!.map(Number);
      expect(min, id).toBeLessThanOrEqual(low);
      expect(max, id).toBeGreaterThanOrEqual(high);
    }
  });

  it('agrees with the OpenSSL fixture and with the decisions worked out by hand', async () => {
    const { key, data, hmac_sha256 } = fixture.rfc4231_case_2;
    expect(hex(await mac(bytes(key), bytes(data)))).toBe(hmac_sha256);
    for (let index = 0; index < CHAIN_LENGTH; index += 1) {
      expect(hex(await F(fixed.chain[index + 1]))).toBe(fixture.chain_keys[index]);
    }
    expect(hex(await Fprime(fixed.chain[2]))).toBe(fixture.mac_key_2);
    for (const { interval, message, tag } of fixture.sender_packets) {
      expect(hex((await createPacket(fixed.chain[interval], interval, message, 32)).tag)).toBe(tag);
    }
    expect(hex(tagInput(2, fixture.spoofed_message))).toBe(fixture.bytes_under_spoofed_tag);
    expect(hex(nodeTag(fixed.chain[2], fixture.spoofed_message))).toBe(fixture.spoofed_tag);
    expect(hex(nodeTag(fixed.chain[1], fixture.spoofed_message))).toBe(fixture.spoofed_tag_with_key_1);
    expect(new TextDecoder().decode(encodeAnchor(fixed.chain[0], fixed.parameters))).toBe(fixture.anchor_text);
    expect(verifyAnchor(fixed.chain[0], fixed.parameters, fixed.signature, fixed.publicKey)).toBe(true);

    // The spoofer behind exhibit 3 makes the same packet and delivers it at the same second.
    const exhibit = await forgeAfterDisclosure(fixed.chain[2], 2, fixed.parameters);
    expect(exhibit.packet.message).toBe(fixture.spoofed_message);
    expect(hex(exhibit.packet.tag)).toBe(fixture.spoofed_tag);
    expect(exhibit.senderArrival).toBe(fixture.key_2_public_at_second);

    for (const row of fixture.decisions) {
      const { small, correct, won } = await evaluateSpoof(SPOOFED, row.second, fixed);
      expect([small.x, small.safety, correct.x, correct.safety], `second ${row.second}`)
        .toEqual([row.small_bound_x, row.small_bound_safe, row.correct_bound_x, row.correct_bound_safe]);
      expect(won, `second ${row.second}`).toBe(row.small_bound_safe && !row.correct_bound_safe);
    }
  });

  it('is won by sending at once in every fresh game, and lost one interval later or with key 1', async () => {
    for (let trial = 0; trial < 12; trial += 1) {
      expect(await play(await createClockBoundChallenge())).toMatchObject({ won: true, title: 'Spoofed packet accepted' });
      expect(await play(await createClockBoundChallenge(), { extraIntervals: 1 }))
        .toMatchObject({ won: false, title: 'Rejected: the packet came too late' });
      expect(await play(await createClockBoundChallenge(), { keyOf: 1 }))
        .toMatchObject({ won: false, title: 'Rejected: wrong tag' });
    }
  });

  it('starts every game with new keys, messages, schedule and clock values', async () => {
    const games = await Promise.all(Array.from({ length: 160 }, () => startBroadcast()));
    const values = (read: (game: Broadcast) => number): number[] => [...new Set(games.map(read))].sort((a, b) => a - b);
    expect(values((game) => game.parameters.interval)).toEqual(DRAWS.intervalSeconds);
    expect(values((game) => game.parameters.delay)).toEqual(DRAWS.delayIntervals);
    expect(values((game) => game.trueLag)).toEqual(DRAWS.trueLagSeconds);
    expect(values((game) => game.trueLag - game.smallBound)).toEqual(DRAWS.missingSeconds);

    for (const read of [
      (game: Broadcast) => hex(game.chain[2]),
      (game: Broadcast) => hex(game.publicKey),
      (game: Broadcast) => game.packets[1].message,
    ]) expect(new Set(games.map(read)).size).toBe(games.length);

    for (const game of games.slice(0, 3)) {
      const { parameters, chain, signature, publicKey, packets } = game;
      expect([parameters.t0, parameters.n, chain.length]).toEqual([0, 8, 9]);
      expect(verifyAnchor(chain[0], parameters, signature, publicKey)).toBe(true);
      expect(await authenticateKey(chain[8], 8, chain[0])).toEqual({ valid: true, hops: 8 });
      expect(packets.map(({ index }) => index)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
      for (const { index, message, tag } of packets) {
        expect(message).toMatch(new RegExp(`^Genuine interval ${index}: [0-9a-f]{8}$`));
        expect(hex(tag)).toBe(hex((await createPacket(chain[index], index, message, 32)).tag));
      }
    }
  });

  it('plays each packet and key once, and only when the clock reaches it', async () => {
    const game = await createClockBoundChallenge({ broadcast: fixed });
    const names = (heard: Heard[]): string[] => heard.map(({ second, kind, interval }) => `${second} ${kind} ${interval}`);
    expect(await listen(game, 0)).toEqual([]);
    expect(await listen(game, 14)).toEqual([]);
    expect(await listen(game, 15)).toEqual([
      { second: 15, kind: 'packet', interval: 1, message: utf8('Genuine interval 1: 01010101'), tag: bytes('e9d15022') },
    ]);
    expect(await listen(game, 15)).toEqual([]);
    const beforePublic = await listen(game, 39);
    expect(names(beforePublic)).toEqual(['25 packet 2', '30 key 1', '35 packet 3']);
    expect(beforePublic.map(({ key }) => key && hex(key))).toEqual([undefined, fixture.chain_keys[1], undefined]);
    expect(await listen(game, 40)).toEqual([{ second: 40, kind: 'key', interval: 2, key: bytes(fixture.chain_keys[2]) }]);
    expect(names(await listen(game, 500))).toEqual([
      '45 packet 4', '50 key 3', '55 packet 5', '60 key 4', '65 packet 6', '70 key 5',
      '75 packet 7', '80 key 6', '85 packet 8', '90 key 7', '100 key 8',
    ]);
  });

  it('needs an accepted packet, a new message and a rejection by the correct bound, each on its own', async () => {
    const conditions = async (message: string, tag: Uint8Array, second: number): Promise<unknown> => {
      const { accepted, isNew, correctRejects, won } = await evaluateSpoof({ message, tag }, second, fixed);
      return { accepted, isNew, correctRejects, won };
    };
    const all = { accepted: true, isNew: true, correctRejects: true, won: true };
    const { message, tag } = SPOOFED;
    expect(await conditions(message, tag, 40)).toEqual(all);
    expect(await conditions(message, tag, 41)).toEqual(all);

    // 1. The small-bound receiver rejects: too late, key 1, a changed message, a packet of interval 3.
    const third = fixture.sender_packets[2];
    for (const [text, code, second] of [
      [message, tag, 42],
      [message, bytes(fixture.spoofed_tag_with_key_1), 40],
      [`${message}!`, tag, 40],
      [third.message, bytes(third.tag), 40],
    ] as const) expect(await conditions(text, code, second)).toEqual({ ...all, accepted: false, won: false });

    // 2. The message is not new: the sender's own packet, sent again. The text of interval 3 is new here.
    expect(await conditions(OWN.message, OWN.tag, 40)).toEqual({ ...all, isNew: false, won: false });
    expect(await conditions(third.message, nodeTag(fixed.chain[2], third.message), 40)).toEqual(all);

    // 3. The correct-bound receiver accepts too: a correct tag that arrives while K2 is still secret.
    expect(await conditions(message, tag, 39)).toEqual({ ...all, correctRejects: false, won: false });
  });

  it('lets every correct bound pass the sender’s own packet and reject the spoofed one', async () => {
    const own = await evaluateSpoof(OWN, 25, fixed);
    expect([own.small.accepted, own.correct.accepted]).toEqual([true, true]);
    const { parameters, chain, signature, publicKey, trueLag } = fixed;
    const spoofed = { index: 2, ...SPOOFED, disclosed: null };
    for (let bound = trueLag; bound <= trueLag + 30; bound += 1) {
      const verdict = await receive(spoofed, chain[2], 40 - trueLag, bound, parameters, chain[0], signature, publicKey);
      expect(verdict.safety, `bound ${bound}`).toBe(false);
    }
  });

  it('names the first thing that went wrong in plain words', async () => {
    const explain = async (answer: SpoofAnswer, second: number): Promise<string> => {
      const { title, detail } = explainSpoof(await evaluateSpoof(answer, second, fixed), second, fixed);
      return `${title}. ${detail}`;
    };
    const guess: SpoofAnswer = { message: SPOOFED.message, tag: new Uint8Array(4) };
    expect(await explain(SPOOFED, 41)).toBe('Spoofed packet accepted. K₂ became public at second 40, and your packet arrived at second 41. The small-bound receiver computed that the sender was in interval x = 3 at most. That is before interval i + d = 4, so it believed that K₂ was still secret and accepted your message. The correct-bound receiver computed x = 4 and rejected the same packet.');
    expect(await explain(SPOOFED, 50)).toBe('Rejected: the packet came too late. Your packet arrived at second 50. The small-bound receiver computed that the sender could already be in interval x = 4. That is not before interval i + d = 4, so K₂ may already be public. It rejected the packet without checking the tag.');
    expect(await explain(guess, 39)).toBe('Rejected: wrong tag. Your packet arrived in time, but its tag does not fit this message in interval 2. At second 39 the key K₂ was still secret, so only the sender could make a correct tag.');
    expect(await explain(guess, 40)).toBe('Rejected: wrong tag. Your packet arrived in time, but its tag does not fit this message in interval 2. K₂ was already public, so a correct tag was possible. Check the key, the MAC key and the bytes under the tag.');
    expect(await explain(OWN, 25)).toBe('Accepted, but not spoofed. The sender itself sent this message in interval 2. Return a message that the sender did not send.');
    expect(await explain(SPOOFED, 39)).toBe('Both receivers accepted this packet. It arrived at second 39, before K₂ became public at second 40. To win, the correct-bound receiver must reject the packet.');
  });

  it('stops the game on a wrong answer, a wrong argument, a clock that goes back or too many calls', async () => {
    const game = await createClockBoundChallenge({ broadcast: fixed });
    const message = utf8('FAKE'), tag = new Uint8Array(4);
    expect(game.parseResult({ message, tag })).toEqual({ message: 'FAKE', tag });
    for (const wrong of [null, 7, 'FAKE', message, [message, tag], [40, message, tag], { message }, { tag },
      { message: 'FAKE', tag }, { message, tag: 'tag!' }, { message, tag, second: 40 }]) {
      expect(() => game.parseResult(wrong)).toThrow(/must return two values, both bytes: the message and its tag/);
    }
    expect(game.parseResult({ message: new Uint8Array(200).fill(65), tag }).message).toHaveLength(200);
    for (const length of [0, 201]) {
      expect(() => game.parseResult({ message: new Uint8Array(length).fill(65), tag }))
        .toThrow(`1 to 200 bytes long, but the length of yours is ${length}.`);
    }
    for (const length of [0, 1, 3, 5, 32]) {
      expect(() => game.parseResult({ message, tag: new Uint8Array(length) }))
        .toThrow(`exactly 4 bytes long, but the length of yours is ${length}.`);
    }
    // The tag covers the exact bytes, so text must come back unchanged and other bytes are refused.
    for (const text of ['Hochwasser über 9 m', '\ufeffFAKE']) {
      expect(game.parseResult({ message: utf8(text), tag }).message).toBe(text);
    }
    expect(() => game.parseResult({ message: Uint8Array.of(0xff, 0xfe), tag })).toThrow(/must be text, written as UTF-8/);

    for (const wrong of [[], null, '40', true, 2.5, -1, 2 ** 53, [10, 20], Uint8Array.of(40)]) {
      const fresh = await createClockBoundChallenge({ broadcast: fixed });
      await expect(fresh.oracles.listen(wrong)).rejects.toThrow(/listen\(second\) needs one whole number/);
      await expect(fresh.oracles.info([])).rejects.toThrow(/ended/);
    }
    await listen(game, 30);
    await expect(game.oracles.listen(29)).rejects.toThrow('The clock already shows second 30. It cannot go back to second 29.');
    for (const wrong of ['please', 0, [1, 2]]) {
      const fresh = await createClockBoundChallenge({ broadcast: fixed });
      await expect(fresh.oracles.info(wrong)).rejects.toThrow(/nothing between the parentheses/);
    }

    const busy = await createClockBoundChallenge({ broadcast: fixed });
    await info(busy);
    for (let second = 0; second < CALL_LIMIT - 1; second += 1) await listen(busy, second);
    await expect(busy.oracles.listen(200)).rejects.toThrow(/at most 128 calls/);
  });

  it('records the clock values, the packet and both decisions with the result', async () => {
    const game = await createClockBoundChallenge({ broadcast: fixed });
    await listen(game, 41);
    const outcome = await game.finish(game.parseResult({ message: utf8(SPOOFED.message), tag: SPOOFED.tag }));
    expect(outcome.record).toEqual({
      interval_seconds: 10, delay_intervals: 2, true_lag_seconds: 6, small_bound_seconds: 4,
      key_public_at_second: 40,
      packet_arrived_at_second: 41,
      returned_message: 'FAKE: reroute the broadcast',
      returned_tag: '6d867919',
      message_is_new: true,
      small_bound_receiver: { decision: 'accept', x: 3, reason: 'All local checks accepted' },
      correct_bound_receiver: { decision: 'reject', x: 4, reason: 'Key may already be public: discarded before buffering' },
    });

    // A program that never listens sends at second 0. Here it already knows the sender's own packet.
    const silent = await createClockBoundChallenge({ broadcast: fixed });
    const replayed = await silent.finish(silent.parseResult({ message: utf8(OWN.message), tag: OWN.tag }));
    expect(replayed).toMatchObject({
      won: false,
      title: 'Accepted, but not spoofed',
      record: { packet_arrived_at_second: 0, message_is_new: false, correct_bound_receiver: { decision: 'accept', x: 0 } },
    });
  });
});
