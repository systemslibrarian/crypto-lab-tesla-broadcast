/**
 * Challenge game: spoof a packet for interval 2 against a receiver whose clock bound is too small.
 *
 * Every game starts a new broadcast with the lab's own key chain, signed anchor and packets. The
 * student's program listens on a simulated clock that only moves forward. When it returns a message
 * and a tag, that packet arrives at once at two receivers with the same clock. The lab's real
 * receive() decides for both of them. Nothing here re-implements its checks.
 */

import {
  createBudgetedGame,
  hexString,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { signAnchor, type Parameters } from '../crypto/anchor';
import { build } from '../tesla/chain';
import { createPacket, type Packet } from '../tesla/packet';
import { receive, type Verdict } from '../tesla/receiver';
import { disclosureTime } from '../tesla/time';

/** The interval to spoof, as in exhibit 3. */
export const TARGET = 2;
/** The sender uses the keys K1 to K8, as in the exhibits. */
export const CHAIN_LENGTH = 8;
/** Every tag in this game has 4 bytes (32 bits), the length that the exhibits use. */
export const TAG_BYTES = 4;
/** The longest message, in bytes. */
export const MESSAGE_LIMIT = 200;
/** All calls of one game together. This is enough to listen second by second until K2 is public. */
export const CALL_LIMIT = 128;
/** Each game draws one of each. All of them can be set with the sliders of exhibit 3. */
export const DRAWS = {
  intervalSeconds: [10, 12, 14, 16, 18, 20],
  delayIntervals: [1, 2, 3],
  trueLagSeconds: [4, 5, 6, 7, 8, 9, 10],
  /** How many seconds the small bound is below the true lag. */
  missingSeconds: [1, 2, 3],
} as const;

/** One sender's broadcast, and the clock that both receivers use. */
export interface Broadcast {
  readonly parameters: Parameters;
  /** K0 to K8. K0 is the signed anchor. Every other key stays secret until its disclosure time. */
  readonly chain: readonly Uint8Array[];
  readonly signature: Uint8Array;
  readonly publicKey: Uint8Array;
  /** The sender's own packets for the intervals 1 to 8, in order. */
  readonly packets: readonly Packet[];
  /** How many seconds both receivers' clocks are behind the sender's clock. */
  readonly trueLag: number;
  /** The largest lag that the small-bound receiver believes possible. It is below the true lag. */
  readonly smallBound: number;
}

/** What the student returns. The packet is always for interval 2. */
export interface SpoofAnswer {
  readonly message: string;
  readonly tag: Uint8Array;
}

export interface SpoofEvaluation {
  /** The small-bound receiver accepted the packet: anchor, safe-packet test, key chain and tag. */
  readonly accepted: boolean;
  /** The sender did not send this message in interval 2. */
  readonly isNew: boolean;
  /** The correct-bound receiver rejected the same packet at the same second. */
  readonly correctRejects: boolean;
  readonly won: boolean;
  readonly small: Verdict;
  readonly correct: Verdict;
}

const random = (length: number): Uint8Array => globalThis.crypto.getRandomValues(new Uint8Array(length));

/** One of the values, each equally likely. */
function draw(values: readonly number[]): number {
  const usable = 256 - (256 % values.length);
  let byte = usable;
  while (byte >= usable) [byte] = random(1);
  return values[byte % values.length];
}

/** A new key chain, signed anchor, schedule, set of messages and pair of clock values. */
export async function startBroadcast(): Promise<Broadcast> {
  const parameters: Parameters = {
    t0: 0,
    interval: draw(DRAWS.intervalSeconds),
    delay: draw(DRAWS.delayIntervals),
    n: CHAIN_LENGTH,
  };
  const chain = await build(CHAIN_LENGTH);
  const { signature, publicKey } = signAnchor(chain[0], parameters, random(32));
  const packets: Packet[] = [];
  for (let index = 1; index <= CHAIN_LENGTH; index += 1) {
    const message = `Genuine interval ${index}: ${hexString(random(4))}`;
    packets.push(await createPacket(chain[index], index, message, TAG_BYTES * 8));
  }
  const trueLag = draw(DRAWS.trueLagSeconds);
  return { parameters, chain, signature, publicKey, packets, trueLag, smallBound: trueLag - draw(DRAWS.missingSeconds) };
}

/** One packet or one key, with the second at which the sender broadcasts it. */
type Heard = { readonly second: number; readonly [field: string]: WireValue };

/**
 * What the sender broadcasts after one second and up to and including another, in order. As in
 * exhibit 2, packet i goes out in the middle of interval i and key i when interval i + d begins.
 */
export function heardBetween({ parameters, chain, packets }: Broadcast, after: number, until: number): Heard[] {
  const everything = packets.flatMap(({ index, message, tag }): Heard[] => [
    {
      second: parameters.t0 + (index + 0.5) * parameters.interval,
      kind: 'packet', interval: index, message: new TextEncoder().encode(message), tag,
    },
    { second: disclosureTime(index, parameters), kind: 'key', interval: index, key: chain[index] },
  ]);
  return everything
    .filter(({ second }) => second > after && second <= until)
    .sort((first, next) => first.second - next.second);
}

/** Let both receivers judge a packet that arrives at this second, and state each win condition. */
export async function evaluateSpoof(answer: SpoofAnswer, second: number, broadcast: Broadcast): Promise<SpoofEvaluation> {
  const { parameters, chain, signature, publicKey, packets, trueLag, smallBound } = broadcast;
  const packet: Packet = { index: TARGET, message: answer.message, tag: answer.tag, disclosed: null };
  const localTime = second - trueLag;
  const decide = (bound: number): Promise<Verdict> =>
    receive(packet, chain[TARGET], localTime, bound, parameters, chain[0], signature, publicKey);
  const small = await decide(smallBound);
  // The smallest bound that is correct is the true lag itself.
  const correct = await decide(trueLag);

  const accepted = small.accepted;
  const isNew = answer.message !== packets[TARGET - 1].message;
  const correctRejects = !correct.accepted;
  return { accepted, isNew, correctRejects, won: accepted && isNew && correctRejects, small, correct };
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainSpoof(
  result: SpoofEvaluation,
  second: number,
  broadcast: Broadcast,
): { readonly title: string; readonly detail: string } {
  const { small, correct } = result;
  const publicAt = disclosureTime(TARGET, broadcast.parameters);
  const limit = TARGET + broadcast.parameters.delay;
  if (result.won) {
    return {
      title: 'Spoofed packet accepted',
      detail: `K₂ became public at second ${publicAt}, and your packet arrived at second ${second}. The small-bound receiver computed that the sender was in interval x = ${small.x} at most. That is before interval i + d = ${limit}, so it believed that K₂ was still secret and accepted your message. The correct-bound receiver computed x = ${correct.x} and rejected the same packet.`,
    };
  }
  if (!small.safety) {
    return {
      title: 'Rejected: the packet came too late',
      detail: `Your packet arrived at second ${second}. The small-bound receiver computed that the sender could already be in interval x = ${small.x}. That is not before interval i + d = ${limit}, so K₂ may already be public. It rejected the packet without checking the tag.`,
    };
  }
  if (!result.accepted) {
    return {
      title: 'Rejected: wrong tag',
      detail: second < publicAt
        ? `Your packet arrived in time, but its tag does not fit this message in interval ${TARGET}. At second ${second} the key K₂ was still secret, so only the sender could make a correct tag.`
        : `Your packet arrived in time, but its tag does not fit this message in interval ${TARGET}. K₂ was already public, so a correct tag was possible. Check the key, the MAC key and the bytes under the tag.`,
    };
  }
  if (!result.isNew) {
    return {
      title: 'Accepted, but not spoofed',
      detail: `The sender itself sent this message in interval ${TARGET}. Return a message that the sender did not send.`,
    };
  }
  return {
    title: 'Both receivers accepted this packet',
    detail: `It arrived at second ${second}, before K₂ became public at second ${publicAt}. To win, the correct-bound receiver must reject the packet.`,
  };
}

const ANSWER_SHAPE = 'forge(oracle) must return two values, both bytes: the message and its tag. For example: return b"FAKE: reroute the broadcast", tag';

function readAnswer(raw: unknown): SpoofAnswer {
  const { message, tag, ...others } = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  if (!(message instanceof Uint8Array) || !(tag instanceof Uint8Array) || Object.keys(others).length > 0) {
    throw new Error(ANSWER_SHAPE);
  }
  if (message.length < 1 || message.length > MESSAGE_LIMIT) {
    throw new Error(`The message must be 1 to ${MESSAGE_LIMIT} bytes long, but the length of yours is ${message.length}.`);
  }
  if (tag.length !== TAG_BYTES) {
    throw new Error(`The tag must be exactly ${TAG_BYTES} bytes long, but the length of yours is ${tag.length}. A tag is the first ${TAG_BYTES} bytes of the HMAC value.`);
  }
  try {
    return { message: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(message), tag };
  } catch {
    throw new Error('The message must be text, written as UTF-8 bytes. For example: b"FAKE: reroute the broadcast"');
  }
}

function readSecond(argument: unknown, clock: number): number {
  if (typeof argument !== 'number' || !Number.isSafeInteger(argument) || argument < 0) {
    throw new Error('oracle.listen(second) needs one whole number, for example oracle.listen(30). You then hear everything up to that second on the sender’s clock.');
  }
  if (argument < clock) {
    throw new Error(`The clock already shows second ${clock}. It cannot go back to second ${argument}.`);
  }
  return argument;
}

export interface ClockBoundOptions {
  /** A fixed broadcast for tests. Real games always start a new one. */
  readonly broadcast?: Broadcast;
}

/** One fresh game for the browser Challenge. */
export async function createClockBoundChallenge(options: ClockBoundOptions = {}): Promise<StudentGame<SpoofAnswer>> {
  const broadcast = options.broadcast ?? await startBroadcast();
  const { parameters, trueLag, smallBound } = broadcast;
  const info = {
    interval_seconds: parameters.interval,
    delay_intervals: parameters.delay,
    true_lag_seconds: trueLag,
    small_bound_seconds: smallBound,
  };
  let clock = parameters.t0;

  return createBudgetedGame<SpoofAnswer>({
    budget: 0,
    publicLimit: CALL_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
      listen: {
        counted: false,
        run(argument: unknown): WireValue {
          const until = readSecond(argument, clock);
          const heard = heardBetween(broadcast, clock, until);
          clock = until;
          return heard;
        },
      },
    },
    parseResult: readAnswer,
    async judge(answer: SpoofAnswer): Promise<KitJudgement> {
      const result = await evaluateSpoof(answer, clock, broadcast);
      const decision = (verdict: Verdict): WireValue =>
        ({ decision: verdict.accepted ? 'accept' : 'reject', x: verdict.x, reason: verdict.reason });
      return {
        won: result.won,
        ...explainSpoof(result, clock, broadcast),
        record: {
          ...info,
          key_public_at_second: disclosureTime(TARGET, parameters),
          packet_arrived_at_second: clock,
          returned_message: answer.message,
          returned_tag: hexString(answer.tag),
          message_is_new: result.isNew,
          small_bound_receiver: decision(result.small),
          correct_bound_receiver: decision(result.correct),
        },
      };
    },
  });
}
