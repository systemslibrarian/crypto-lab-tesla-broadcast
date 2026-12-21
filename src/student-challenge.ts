import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import clockBoundSolution from '../python/solutions/clock_bound.py?raw';
import clockBoundStarter from '../python/starters/clock_bound.py?raw';
import {
  CALL_LIMIT,
  MESSAGE_LIMIT,
  TAG_BYTES,
  createClockBoundChallenge,
  type SpoofAnswer,
} from './challenge/clock-bound';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return null; }';

const API_HINT =
  'def forge(oracle) -> tuple[bytes, bytes]. oracle.info() returns a dictionary with "interval_seconds", "delay_intervals", "true_lag_seconds" and "small_bound_seconds". oracle.listen(second) moves the clock forward to that second and returns a list of what the sender broadcast on the way. Every item has a "second", a "kind" and an "interval". An item of kind "packet" also has "message" and "tag". An item of kind "key" also has "key".';

export const clockBound: StudentExercise<SpoofAnswer> = {
  id: 'tesla-clock-bound',
  label: 'Spoof a packet for interval 2',
  description:
    'The sender keeps the key K₂ secret until interval 2 + d begins, where d is the disclosure delay. A receiver can only estimate whether that moment has passed. If its bound, the maximum lag that it assumes, is too small, then the estimate can be wrong.',
  inputHint:
    `Return two values, both bytes: your message and its tag. The message is 1 to ${MESSAGE_LIMIT} bytes of text and the tag is ${TAG_BYTES} bytes. The starter shows how a tag is made from a key. Your packet always belongs to interval 2. It arrives at the second that you listened to last.`,
  apiHint: API_HINT,
  metric: {
    kind: 'forgery',
    explanation:
      'Success is the share of fresh games you won. A game counts as won only when the small-bound receiver accepts your packet, the sender did not send your message in interval 2, and the correct-bound receiver rejects the same packet. The result is about the two simulated receivers on this page. It says nothing about a real broadcast system.',
  },
  card: {
    construction:
      `The sender uses one key per interval, as in section 2. From this key it makes a tag for its message: the first ${TAG_BYTES} bytes of an HMAC value. Without the key, you can only guess the tag. The key of interval i becomes public when interval i + d begins. A receiver makes the same checks as in section 3. It uses its bound to check that the key was still secret when the packet arrived. This is the safe-packet test. Then it checks the key and the tag.`,
    game:
      'Two receivers use the same clock. It is 4 to 10 seconds behind the sender’s clock. This difference is the true lag. The small-bound receiver assumes a maximum lag that is 1, 2 or 3 seconds too small. The correct-bound receiver assumes the true lag. Your program listens to the broadcast and then sends one packet for interval 2. The packet arrives at both receivers at the same moment.',
    budget:
      `You may make up to ${CALL_LIMIT} calls per game, with info() and listen() counted together. That is enough to listen second by second until K₂ is public. You send one packet per game.`,
    predict:
      'Before you run anything, decide how often this can work: never, sometimes or always. Then decide for how many seconds in each game a spoofed packet can win.',
    notes: [
      'All seconds are on the sender’s clock, which starts at 0. The clock never goes back.',
      'With the sliders in section 3 you can set the values of any game. Set the assumed maximum lag to the small bound first, then to the true lag, and compare the two results.',
    ],
    links: [{ href: 'https://doi.org/10.17487/RFC4082', label: 'RFC 4082, section 3.5, step 1: the safe-packet test' }],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: clockBoundStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: clockBoundSolution,
    title: 'Send the packet at the second K₂ becomes public',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'As soon as K₂ is public, everyone can make a correct tag for interval 2. Only the safe-packet test can still stop a spoofed packet. The small-bound receiver adds too little to its own clock. For 1 to 3 more seconds it still believes that K₂ is secret, so it accepts. The correct-bound receiver adds the full lag. It sees that interval 2 + d may have begun, so it rejects the same packet. No key was guessed and HMAC was not broken. Only the time estimate was wrong.',
  },
  createGame: () => createClockBoundChallenge(),
};

export function mountTeslaBroadcastChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [clockBound],
    kind: 'Forge',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Make a receiver accept a message for interval 2 that the sender never sent.',
    intro:
      'Section 3 above makes a spoofed packet for you: a packet that looks as if the sender had sent it. Now you write the spoofer yourself in Python and measure how often it works. Your program listens to a simulated broadcast and then sends one packet to two receivers whose clocks lag behind the sender’s clock. The small-bound receiver assumes a maximum lag that is too small, and the correct-bound receiver assumes the true lag and must reject the same packet.',
    rules:
      'Every game has new keys, new messages, a new schedule (the interval length and the disclosure delay) and new clock values. You win a game when three things are true: the small-bound receiver accepts your packet, the sender did not send your message in interval 2, and the correct-bound receiver rejects the same packet. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new broadcast. The clock is simulated, so listening takes no real time. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program heard and what the receivers decided about your packet. Keys that your program did not hear are not shown.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'An interval is 10 seconds long, d is 2, the true lag is 6 seconds and the bound is 4 seconds. At which second does K₂ become public? From then on, at which seconds does the receiver still accept a packet for interval 2 with a correct tag?',
        'Run the starter without changing it. The small-bound receiver accepts the packet, but you do not win. Explain why.',
        'Change only the message and keep the tag. Explain why the packet is rejected.',
        'Write the spoofer and compare your measured success with your prediction. Then send the packet one interval later and measure again.',
        'Explain why the correct-bound receiver rejects a packet that the small-bound receiver accepts.',
      ],
      handIn: 'Hand in your calculation, your program, the exported results and one sentence that answers the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'tesla-broadcast-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'tesla-broadcast-challenge.json',
  });
}
