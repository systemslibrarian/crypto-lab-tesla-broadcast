"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "clock-bound.json").read_text(encoding="utf-8"))
SPOOFED = (FIXTURE["spoofed_message"].encode(), bytes.fromhex(FIXTURE["spoofed_tag"]))
OWN = (FIXTURE["sender_packets"][1]["message"].encode(), bytes.fromhex(FIXTURE["sender_packets"][1]["tag"]))


def fixture_broadcast():
    return oracle.Broadcast(
        interval_seconds=FIXTURE["interval_seconds"],
        delay_intervals=FIXTURE["delay_intervals"],
        true_lag=FIXTURE["true_lag_seconds"],
        small_bound=FIXTURE["small_bound_seconds"],
        chain=[bytes.fromhex(key) for key in FIXTURE["chain_keys"]],
        packets=[(row["message"].encode(), bytes.fromhex(row["tag"])) for row in FIXTURE["sender_packets"]],
    )


def fixture_game():
    return oracle.Game(fixture_broadcast())


class ReceiverTests(unittest.TestCase):
    def test_openssl_keys_and_tags_are_reproduced(self):
        vector = {name: bytes.fromhex(value) for name, value in FIXTURE["rfc4231_case_2"].items()}
        self.assertEqual(oracle.hmac_sha256(vector["key"], vector["data"]), vector["hmac_sha256"])
        chain = oracle.make_chain(bytes.fromhex(FIXTURE["chain_keys"][-1]))
        self.assertEqual([key.hex() for key in chain], FIXTURE["chain_keys"])
        self.assertEqual(oracle.hmac_sha256(chain[2], b"\x01").hex(), FIXTURE["mac_key_2"])
        for row in FIXTURE["sender_packets"]:
            tag = oracle.make_tag(chain[row["interval"]], row["interval"], row["message"].encode())
            self.assertEqual(tag.hex(), row["tag"], row["interval"])
        self.assertEqual(oracle.make_tag(chain[2], 2, SPOOFED[0]), SPOOFED[1])
        self.assertEqual(oracle.make_tag(chain[1], 2, SPOOFED[0]).hex(), FIXTURE["spoofed_tag_with_key_1"])

    def test_both_receivers_follow_the_decisions_worked_out_by_hand(self):
        broadcast = fixture_broadcast()
        key = broadcast.chain[2]
        for row in FIXTURE["decisions"]:
            small = oracle.receive(*SPOOFED, key, row["second"], broadcast.small_bound, broadcast)
            correct = oracle.receive(*SPOOFED, key, row["second"], broadcast.true_lag, broadcast)
            self.assertEqual((small.x, small.safe), (row["small_bound_x"], row["small_bound_safe"]), row)
            self.assertEqual((correct.x, correct.safe), (row["correct_bound_x"], row["correct_bound_safe"]), row)
            won = oracle.judge(*SPOOFED, row["second"], broadcast).won
            self.assertEqual(won, row["small_bound_safe"] and not row["correct_bound_safe"], row)
        # A key must lead back to K0 in two steps. K1 does not, even with a tag that fits K1.
        tag_with_key_1 = bytes.fromhex(FIXTURE["spoofed_tag_with_key_1"])
        wrong_key = oracle.receive(SPOOFED[0], tag_with_key_1, broadcast.chain[1], 40, broadcast.small_bound, broadcast)
        self.assertEqual((wrong_key.accepted, wrong_key.safe), (False, True))


class GameTests(unittest.TestCase):
    def test_each_win_condition_matters_on_its_own(self):
        broadcast = fixture_broadcast()

        def title(packet, second):
            return oracle.judge(*packet, second, broadcast).title

        for second in (40, 41):
            self.assertEqual(title(SPOOFED, second), "Spoofed packet accepted")
        self.assertEqual(title(SPOOFED, 42), "Rejected: the packet came too late")
        self.assertEqual(title((SPOOFED[0], bytes.fromhex(FIXTURE["spoofed_tag_with_key_1"])), 40), "Rejected: wrong tag")
        self.assertEqual(title((SPOOFED[0] + b"!", SPOOFED[1]), 40), "Rejected: wrong tag")
        self.assertEqual(title(OWN, 40), "Accepted, but not spoofed")
        self.assertEqual(title(SPOOFED, 39), "Both receivers accepted this packet")
        self.assertIn("still secret", oracle.judge(SPOOFED[0], bytes(4), 39, broadcast).detail)
        self.assertIn("already public", oracle.judge(SPOOFED[0], bytes(4), 40, broadcast).detail)

    def test_listening_plays_everything_once_and_in_order(self):
        game = fixture_game()
        self.assertEqual(game.listen(14), [])
        first = {"second": 15, "kind": "packet", "interval": 1, "message": b"Genuine interval 1: 01010101", "tag": bytes.fromhex("e9d15022")}
        self.assertEqual(game.listen(15), [first])
        self.assertEqual(game.listen(15), [])
        self.assertEqual([(item["second"], item["kind"], item["interval"]) for item in game.listen(39.0)],
                         [(25, "packet", 2), (30, "key", 1), (35, "packet", 3)])
        self.assertEqual(game.listen(40), [{"second": 40, "kind": "key", "interval": 2, "key": bytes.fromhex(FIXTURE["chain_keys"][2])}])
        rest = game.listen(500)
        self.assertEqual([item["second"] for item in rest], [45, 50, 55, 60, 65, 70, 75, 80, 85, 90, 100])
        self.assertEqual(rest[-1]["key"].hex(), FIXTURE["chain_keys"][8])

    def test_info_gives_four_values_and_every_broadcast_is_new(self):
        self.assertEqual(fixture_game().info(), {
            "interval_seconds": 10, "delay_intervals": 2, "true_lag_seconds": 6, "small_bound_seconds": 4,
        })
        games = [oracle.start_broadcast() for _ in range(300)]
        self.assertEqual({game.interval_seconds for game in games}, {10, 12, 14, 16, 18, 20})
        self.assertEqual({game.delay_intervals for game in games}, {1, 2, 3})
        self.assertEqual({game.true_lag for game in games}, set(range(4, 11)))
        self.assertEqual({game.true_lag - game.small_bound for game in games}, {1, 2, 3})
        self.assertEqual(len({game.chain[2] for game in games}), 300)
        self.assertEqual(len({game.packets[1][0] for game in games}), 300)

    def test_wrong_answers_stop_the_game(self):
        text, tag = SPOOFED
        self.assertEqual(oracle.read_answer({"message": text, "tag": tag}), SPOOFED)
        for wrong in (None, text, (text,), [text, tag], (40, text, tag), (text.decode(), tag), {"message": text}):
            with self.assertRaisesRegex(TypeError, "must return two values"):
                fixture_game().finish(wrong)
        for message, code, reason in (
            (b"", tag, "the length of yours is 0"),
            (b"A" * 201, tag, "the length of yours is 201"),
            (text, tag[:3], "exactly 4 bytes long, but the length of yours is 3"),
            (text, tag + b"\x00", "exactly 4 bytes long, but the length of yours is 5"),
            (b"\xff\xfe", tag, "written as UTF-8"),
        ):
            with self.assertRaisesRegex(ValueError, reason):
                fixture_game().finish((message, code))
        game = fixture_game()
        game.finish(OWN)
        with self.assertRaisesRegex(RuntimeError, "this game has ended"):
            game.finish(SPOOFED)

    def test_an_answer_counts_by_its_bytes_as_on_the_page(self):
        class Odd(bytes):
            """The same bytes, but == is never true and the length is always 4."""

            __hash__ = bytes.__hash__

            def __eq__(self, other):
                return False

            def __len__(self):
                return 4

        for answer, title in (
            ((Odd(OWN[0]), OWN[1]), "Accepted, but not spoofed"),
            ((Odd(SPOOFED[0]), Odd(SPOOFED[1])), "Spoofed packet accepted"),
            ({"message": bytearray(SPOOFED[0]), "tag": memoryview(SPOOFED[1])}, "Spoofed packet accepted"),
        ):
            game = fixture_game()
            game.listen(40)
            self.assertEqual(game.finish(answer).title, title)

    def test_wrong_calls_end_the_game_even_when_caught(self):
        self.assertEqual(fixture_game().info([]), fixture_game().info())  # the page cannot tell these two apart
        for wrong in ("please", 0, False):
            game = fixture_game()
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                game.info(wrong)
            with self.assertRaisesRegex(RuntimeError, "this game has ended"):
                game.finish(SPOOFED)
        for wrong in ("30", None, True, 2.5, -1, b"30", 2**53, 1e300):
            game = fixture_game()
            with self.assertRaisesRegex(TypeError, "one whole number"):
                game.listen(wrong)
            with self.assertRaisesRegex(RuntimeError, "this game has ended"):
                game.finish(SPOOFED)
        game = fixture_game()
        game.listen(30)
        with self.assertRaisesRegex(ValueError, "already shows second 30"):
            game.listen(29)
        busy = fixture_game()
        busy.info()
        for second in range(oracle.CALL_LIMIT - 1):
            busy.listen(second)
        with self.assertRaisesRegex(RuntimeError, "at most 128 calls"):
            busy.listen(200)
        with self.assertRaises(ValueError):
            oracle.create_game("another-game")


class ProgramTests(unittest.TestCase):
    def play(self, source, old=None, new=None):
        """Play 30 fresh games with one of the programs, or with a changed copy of it."""
        text = (ROOT / source).read_text(encoding="utf-8")
        if old:
            self.assertEqual(text.count(old), 1)
            text = text.replace(old, new)
        program = {"__name__": "__student__"}
        exec(compile(text, source, "exec"), program)
        return {run_game.play(program["forge"], "clock-bound").title for _ in range(30)}

    def test_the_solution_wins_every_game_and_the_controls_lose_every_game(self):
        solution = "solutions/clock_bound.py"
        self.assertEqual(self.play(solution), {"Spoofed packet accepted"})
        self.assertEqual(self.play(solution, "listen(public_at)", 'listen(public_at + info["interval_seconds"])'), {"Rejected: the packet came too late"})
        self.assertEqual(self.play(solution, '["interval"] == 2', '["interval"] == 1'), {"Rejected: wrong tag"})

    def test_the_command_line_plays_the_starter_and_the_solution(self):
        for folder, line in (("starters", "clock-bound: 0/1 wins"), ("solutions", "clock-bound: 1/1 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "clock_bound.py"), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
