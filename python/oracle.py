"""The TESLA clock-bound game: one sender, a simulated clock and two receivers.

Every game starts a new broadcast with new keys. Your program listens to it on a simulated clock
and then sends one packet for interval 2. The packet arrives at once at two receivers that use the
same clock. One of them assumes a maximum lag that is too small. The other one assumes the true lag.
You win when the first receiver accepts a message that the sender never sent, and the second
receiver rejects the same packet.

This file is a separate Python version of the sender and the receivers on the page. It uses only
the Python standard library. On the page, the receivers also check an Ed25519 signature on K0. That
signature is always genuine in this game, so this kit leaves it out.
"""

import hashlib
import hmac
import secrets
from collections import namedtuple

EXERCISES = ("clock-bound",)
TARGET = 2  # the interval to spoof
CHAIN_LENGTH = 8  # the sender uses the keys K1 to K8
TAG_BYTES = 4
MESSAGE_LIMIT = 200
CALL_LIMIT = 128

Broadcast = namedtuple("Broadcast", "interval_seconds delay_intervals true_lag small_bound chain packets")
Verdict = namedtuple("Verdict", "accepted safe x")
Result = namedtuple("Result", "won title detail")


def hmac_sha256(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def make_chain(last_key):
    """Return K0 to K8. Each key is made from the next one: K(i) = HMAC(K(i+1), 00)."""
    chain = [last_key]
    while len(chain) <= CHAIN_LENGTH:
        chain.insert(0, hmac_sha256(chain[0], b"\x00"))
    return chain


def make_tag(key, interval, message):
    """The tag of one packet. Its MAC key is HMAC(K, 01), made from the key K of the interval."""
    mac_key = hmac_sha256(key, b"\x01")
    numbers = interval.to_bytes(4, "big") + len(message).to_bytes(4, "big")
    return hmac_sha256(mac_key, b"TESLA-LAB/tag/1" + numbers + message)[:TAG_BYTES]


def start_broadcast():
    """New keys, new messages, a new schedule and new clock values."""
    chain = make_chain(secrets.token_bytes(32))
    packets = []
    for interval in range(1, CHAIN_LENGTH + 1):
        message = f"Genuine interval {interval}: {secrets.token_hex(4)}".encode("utf-8")
        packets.append((message, make_tag(chain[interval], interval, message)))
    true_lag = secrets.choice(range(4, 11))
    return Broadcast(
        interval_seconds=secrets.choice(range(10, 21, 2)),
        delay_intervals=secrets.choice((1, 2, 3)),
        true_lag=true_lag,
        small_bound=true_lag - secrets.choice((1, 2, 3)),
        chain=chain,
        packets=packets,
    )


def heard_between(broadcast, after, until):
    """What the sender broadcasts after one second and up to and including another, in order."""
    interval_seconds, delay = broadcast.interval_seconds, broadcast.delay_intervals
    everything = []
    for interval in range(1, CHAIN_LENGTH + 1):
        message, tag = broadcast.packets[interval - 1]
        middle = interval * interval_seconds + interval_seconds // 2
        public = (interval + delay) * interval_seconds
        everything += [
            {"second": middle, "kind": "packet", "interval": interval, "message": message, "tag": tag},
            {"second": public, "kind": "key", "interval": interval, "key": broadcast.chain[interval]},
        ]
    heard = [item for item in everything if after < item["second"] <= until]
    return sorted(heard, key=lambda item: item["second"])


def receive(message, tag, key, second, bound, broadcast):
    """One receiver's decision about a packet for interval 2 that arrives at this second."""
    # The safe-packet test. By this receiver's bound, the sender can be in interval x at most.
    local_time = second - broadcast.true_lag
    x = (local_time + bound) // broadcast.interval_seconds
    if x >= TARGET + broadcast.delay_intervals:
        return Verdict(False, False, x)

    # Then the key must lead back to K0, and the tag must fit the message.
    walked = key
    for _ in range(TARGET):
        walked = hmac_sha256(walked, b"\x00")
    chain_fits = hmac.compare_digest(walked, broadcast.chain[0])
    tag_fits = hmac.compare_digest(tag, make_tag(key, TARGET, message))
    return Verdict(chain_fits and tag_fits, True, x)


def judge(message, tag, second, broadcast):
    """Let both receivers decide about one packet, and name the first thing that went wrong."""
    key = broadcast.chain[TARGET]
    small = receive(message, tag, key, second, broadcast.small_bound, broadcast)
    correct = receive(message, tag, key, second, broadcast.true_lag, broadcast)
    limit = TARGET + broadcast.delay_intervals
    public = limit * broadcast.interval_seconds

    if not small.safe:
        why = f"it arrived at second {second}, so x = {small.x}, which is not below i + d = {limit}"
        return Result(False, "Rejected: the packet came too late", why)
    if not small.accepted:
        why = "K2 was already public, so a correct tag was possible: check the key, the MAC key and the bytes under the tag"
        if second < public:
            why = f"at second {second} the key K2 was still secret, so only the sender could make a correct tag"
        return Result(False, "Rejected: wrong tag", why)
    if message == broadcast.packets[TARGET - 1][0]:
        return Result(False, "Accepted, but not spoofed", f"the sender itself sent this message in interval {TARGET}")
    if correct.accepted:
        why = f"it arrived at second {second}, before K2 became public at second {public}"
        return Result(False, "Both receivers accepted this packet", why)
    why = f"at second {second}, x = {small.x} with the small bound and {correct.x} with the correct bound; i + d = {limit}"
    return Result(True, "Spoofed packet accepted", why)


def read_answer(answer):
    """Check the shape of what your program returned."""
    kinds = bytes
    if isinstance(answer, dict) and set(answer) == {"message", "tag"}:
        # The page also takes a dictionary with these two names, and then every kind of bytes.
        answer, kinds = (answer["message"], answer["tag"]), (bytes, bytearray, memoryview)
    pair = isinstance(answer, tuple) and len(answer) == 2
    if not pair or not all(isinstance(part, kinds) for part in answer):
        raise TypeError("forge(oracle) must return two values, both bytes: the message and its tag")
    # Plain copies, as on the page. A class made from bytes could give == and len() another meaning.
    message, tag = (bytes(memoryview(part)) for part in answer)
    if not 1 <= len(message) <= MESSAGE_LIMIT:
        raise ValueError(f"the message must be 1 to {MESSAGE_LIMIT} bytes long, but the length of yours is {len(message)}")
    if len(tag) != TAG_BYTES:
        raise ValueError(f"the tag must be exactly {TAG_BYTES} bytes long, but the length of yours is {len(tag)}")
    try:
        message.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("the message must be text, written as UTF-8 bytes") from None
    return message, tag


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, broadcast=None):
        self._broadcast = broadcast or start_broadcast()
        self._clock = 0
        self._calls = 0
        self._over = False

    def _fail(self, error):
        """An error ends the game, even when your program catches it."""
        self._over = True
        raise error

    def _check_open(self):
        if self._over:
            raise RuntimeError("this game has ended: start a fresh game")

    def _count_call(self):
        self._check_open()
        self._calls += 1
        if self._calls > CALL_LIMIT:
            self._fail(RuntimeError(f"this game allows at most {CALL_LIMIT} calls to info() and listen() together"))

    def info(self, nothing=None):
        """The schedule of this broadcast, the true lag and the small bound."""
        self._count_call()
        if nothing is not None and nothing != () and nothing != []:
            self._fail(TypeError("call oracle.info() with nothing between the parentheses"))
        return {
            "interval_seconds": self._broadcast.interval_seconds,
            "delay_intervals": self._broadcast.delay_intervals,
            "true_lag_seconds": self._broadcast.true_lag,
            "small_bound_seconds": self._broadcast.small_bound,
        }

    def listen(self, second):
        """Move the clock forward to this second and return what the sender broadcast on the way."""
        self._count_call()
        if isinstance(second, float) and second.is_integer():
            second = int(second)  # for example 2.5 * 10, which is 25.0 in Python
        if isinstance(second, bool) or not isinstance(second, int) or not 0 <= second < 2**53:
            self._fail(TypeError("oracle.listen(second) needs one whole number, for example oracle.listen(30)"))
        if second < self._clock:
            self._fail(ValueError(f"the clock already shows second {self._clock}, it cannot go back to second {second}"))
        heard = heard_between(self._broadcast, self._clock, second)
        self._clock = second
        return heard

    def finish(self, answer):
        """Send your packet. It arrives at the second that your program listened to last."""
        self._check_open()
        self._over = True
        message, tag = read_answer(answer)
        return judge(message, tag, self._clock, self._broadcast)


def create_game(exercise):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    return Game()
