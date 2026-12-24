# TESLA Broadcast Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-tesla-broadcast/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/clock_bound.py` and read it.
2. Run it. It sends the sender's own packet again, so it wins no games yet.

   ```sh
   python3 run_game.py starters/clock_bound.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The exercise

Your program listens to one broadcast and then sends one packet for interval 2.

| You use | What it does |
| --- | --- |
| `oracle.info()` | Returns a dictionary with `interval_seconds`, `delay_intervals`, `true_lag_seconds` and `small_bound_seconds`. |
| `oracle.listen(second)` | Moves the clock forward to that second. Returns a list of the packets and keys that the sender broadcast on the way. |
| `return message, tag` | Sends your packet. It arrives at the second that you listened to last. The message is 1 to 200 bytes of text, and the tag is 4 bytes. |

All seconds are on the sender's clock, which starts at 0. The clock never goes back. You may make up
to 128 calls per game.

Two receivers get your packet at the same moment. Their clocks are behind the sender's clock by the
true lag. The small-bound receiver assumes a maximum lag that is 1, 2 or 3 seconds too small. The
correct-bound receiver assumes the true lag. You win when

1. the small-bound receiver accepts your packet,
2. the sender did not send your message in interval 2, and
3. the correct-bound receiver rejects the same packet.

Every game makes new keys, new messages, a new schedule (the interval length and the disclosure
delay) and new clock values.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

In these results, i = 2 is the interval of your packet and d is the disclosure delay. The number x is
the latest interval that the sender can be in, by a receiver's own clock and bound. A receiver accepts
a packet only when x is below i + d.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the sender, the clock, the two receivers and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The sender and the receivers here are small teaching programs with a simulated clock. They are not
software for a real broadcast.
