import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game
from oracle import DfaGame, GameError, aes128_encrypt, create_game, expand_aes128, fault_pair
from solutions.dfa_recover import recover

SOLUTION = (ROOT / "solutions" / "dfa_recover.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "recover.py").read_text(encoding="utf-8")
EIGHT_CALLS = "    for column in range(4):\n        oracle.fault(column)\n        oracle.fault(column)\n"


def changed(old, new):
    """The worked solution with one line replaced; the replacement must really change it."""
    if SOLUTION.count(old) != 1:
        raise AssertionError(f"not found once in the solution: {old!r}")
    return SOLUTION.replace(old, new)


def play(source, games=3, time_limit=run_game.TIME_LIMIT):
    """Play fresh games through run_game's separate process; return the outcomes."""
    with run_game.Runner(source, time_limit) as runner:
        return [runner.play(create_game()) for _ in range(games)]


def stopped(source, time_limit=run_game.TIME_LIMIT):
    """The message of the first broken rule; fails when the batch is not stopped."""
    try:
        play(source, 1, time_limit)
    except run_game.GameStopped as stop:
        return str(stop)
    raise AssertionError("the batch was not stopped")


class KitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT / "fixtures" / "dfa.json").read_text(encoding="utf-8"))

    def fixture_game(self):
        return DfaGame(
            bytes.fromhex(self.fixture["key"]),
            bytes.fromhex(self.fixture["plaintext"]),
            bytes.fromhex(self.fixture["heldout"]),
            [(1, 2), (1, 2), (1, 2), (1, 2)],
        )

    def test_cryptography_matches_the_fips_appendix_b_ciphertext(self):
        self.assertEqual(
            aes128_encrypt(bytes.fromhex(self.fixture["key"]), bytes.fromhex(self.fixture["plaintext"])).hex(),
            "3925841d02dc09fbdc118597196a0b32",
        )

    def test_native_oracle_independently_reproduces_every_browser_fixture_pair(self):
        key = bytes.fromhex(self.fixture["key"])
        plaintext = bytes.fromhex(self.fixture["plaintext"])
        for expected in self.fixture["pairs"]:
            observed = fault_pair(key, plaintext, expected["column"], expected["row"], expected["fault"])
            self.assertEqual(observed["correct"].hex(), expected["correct"])
            self.assertEqual(observed["faulty"].hex(), expected["faulty"])

    def test_known_solution_recovers_the_exact_fixture_key(self):
        game = self.fixture_game()
        answer = recover(game)
        self.assertEqual(answer, bytes.fromhex(self.fixture["key"]))
        self.assertTrue(game.finish(answer))

    def test_result_and_oracle_validation_fail_closed(self):
        for action in (
            lambda game: game.info(0),
            lambda game: game.fault("0"),
            lambda game: game.finish("text"),
            lambda game: game.finish(bytearray(16)),
            lambda game: game.finish(bytes(15)),
        ):
            game = self.fixture_game()
            with self.assertRaises(GameError):
                action(game)
            with self.assertRaises(GameError):
                game.info(None)

        game = self.fixture_game()
        game.fault(0)
        game.fault(0)
        with self.assertRaises(GameError):
            game.fault(0)

    def test_solution_wins_a_game_where_one_column_keeps_four_guesses(self):
        # A few games in a thousand are like this one. The two fault bytes of column 3 differ by a cube root
        # of 1 in GF(2^8) (68 = 86 * 0xbc), and one byte before the last SubBytes is one of four special
        # values, so both pairs fit four key bytes in that row. The solution tests each key on the plaintext.
        from solutions import dfa_recover
        key, plaintext, heldout = (bytes.fromhex(value) for value in (
            "67b274c5052958b6bf2aa4b30045cd73", "68e17933e072ff0746be0016ebba1e83", "87a8a337f864255079d4d9c845877cdc"))
        faults = [(152, 207), (25, 162), (228, 32), (86, 68)]
        probe = DfaGame(key, plaintext, heldout, faults)
        survivors = [len(dfa_recover._quartets(probe.fault(column), column) & dfa_recover._quartets(probe.fault(column), column))
                     for column in range(4)]
        self.assertEqual(survivors, [1, 1, 1, 4])
        self.assertEqual(dfa_recover._encrypt(key, plaintext), aes128_encrypt(key, plaintext))
        game = DfaGame(key, plaintext, heldout, faults)
        answer = recover(game)
        self.assertEqual(answer, key)
        self.assertTrue(game.finish(answer).won)

    def test_incomplete_transcript_and_random_key_lose(self):
        incomplete = self.fixture_game()
        incomplete.info(None)
        self.assertFalse(incomplete.finish(bytes(16)))

        complete = self.fixture_game()
        complete.info(None)
        for column in range(4):
            complete.fault(column)
            complete.fault(column)
        self.assertFalse(complete.finish(bytes(16)))


class GameRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT / "fixtures" / "dfa.json").read_text(encoding="utf-8"))
        cls.key = bytes.fromhex(cls.fixture["key"])

    fixture_game = KitTests.fixture_game

    def complete(self, game):
        for column in range(4):
            game.fault(column)
            game.fault(column)

    def test_each_outcome_has_the_page_title_and_detail(self):
        game = self.fixture_game()
        self.complete(game)
        outcome = game.finish(self.key)
        self.assertEqual((outcome.won, outcome.title, outcome.detail), (True, "AES-128 master key recovered",
                         "Your 16 bytes are the hidden key, and they encrypt a fresh held-out block to the same ciphertext."))
        game = self.fixture_game()
        self.complete(game)
        outcome = game.finish(bytes(16))
        self.assertEqual((outcome.won, outcome.title, outcome.detail), (False, "Candidate key rejected", "Your 16 bytes are not the hidden key."))

    def test_an_incomplete_transcript_loses_even_with_the_right_key(self):
        for calls in (0, 7):
            game = self.fixture_game()
            for made in range(calls):
                game.fault(made % 4)
            outcome = game.finish(self.key)
            self.assertFalse(outcome.won)
            self.assertEqual(outcome.title, "Not all eight fault calls were made")
            self.assertEqual(outcome.detail, "Call oracle.fault(column) exactly twice for each of the four columns before you return.")

    def test_info_and_fault_disclose_only_the_public_model_and_the_pair(self):
        game = self.fixture_game()
        self.assertEqual(game.info(None), {"plaintext": bytes.fromhex(self.fixture["plaintext"]), "fault_round": 9,
                                           "fault_stage": "before MixColumns", "row": 0, "columns": 4})
        for expected in self.fixture["pairs"]:
            if expected["fault"] != 1:
                continue
            pair = game.fault(expected["column"])
            self.assertEqual(sorted(pair), ["column", "correct", "faulty", "row"])
            self.assertEqual((pair["column"], pair["row"], pair["correct"].hex(), pair["faulty"].hex()),
                             (expected["column"], 0, expected["correct"], expected["faulty"]))
        self.assertEqual(sorted(name for name in dir(game) if not name.startswith("_")), ["fault", "finish", "info"])

    def test_misuse_is_refused_with_the_page_words(self):
        for bad in (True, "1", 1.0, 1.5, -1, 4, [0], None):
            game = self.fixture_game()
            with self.assertRaisesRegex(GameError, r"^fault\(column\) expects one integer column from 0 through 3\.$"):
                game.fault(bad)
            with self.assertRaisesRegex(GameError, "This game has ended"):
                game.fault(0)
        game = self.fixture_game()
        with self.assertRaisesRegex(GameError, r"^Call info\(None\)\.$"):
            game.info(0)
        game = self.fixture_game()
        game.info(None)
        with self.assertRaisesRegex(GameError, "at most 1 calls"):
            game.info(None)
        game = self.fixture_game()
        game.fault(1)
        game.fault(1)
        with self.assertRaisesRegex(GameError, r"^Column 1 allows exactly two fault calls\.$"):
            game.fault(1)
        game = self.fixture_game()
        self.complete(game)
        with self.assertRaisesRegex(GameError, "^Over budget: this game allows 8 oracle calls, and your program made call number 9"):
            game.fault(0)
        for answer, words in ((bytearray(16), "must return bytes, not text"), ([0] * 16, "must return bytes, not text"),
                              (self.key.hex(), "must return bytes, not text"), (bytes(17), "exactly 16 bytes")):
            game = self.fixture_game()
            self.complete(game)
            with self.assertRaisesRegex(GameError, words):
                game.finish(answer)

    def test_every_game_draws_fresh_secrets(self):
        games = [DfaGame() for _ in range(200)]
        self.assertEqual(len({game._key for game in games}), 200)
        self.assertEqual(len({game._plaintext for game in games}), 200)
        self.assertEqual(len({game._heldout for game in games}), 200)
        seen = set()
        for game in games:
            for first, second in game._faults:
                self.assertTrue(1 <= first <= 255 and 1 <= second <= 255)
                self.assertNotEqual(first, second)
                seen.update((first, second))
        self.assertGreater(len(seen), 200)


class Runner(unittest.TestCase):
    def test_solution_wins_and_starter_loses(self):
        self.assertEqual([outcome.won for outcome in play(SOLUTION)], [True] * 3)
        self.assertEqual([outcome.title for outcome in play(STARTER)], ["Not all eight fault calls were made"] * 3)

    def test_controls_without_the_key_idea_lose(self):
        no_intersection = changed("survivors = first & second", "survivors = {min(first)}")
        no_reversal = changed("return _reverse_schedule(round_10_key)", "return bytes(round_10_key)")
        for source in (no_intersection, no_reversal):
            self.assertEqual([outcome.title for outcome in play(source)], ["Candidate key rejected"] * 3)

    def test_values_cross_as_on_the_page(self):
        # A bytearray or memoryview answer arrives as bytes, and a whole float column arrives as an integer.
        for source in (changed("return _reverse_schedule(round_10_key)", "return bytearray(_reverse_schedule(round_10_key))"),
                       changed("return _reverse_schedule(round_10_key)", "return memoryview(_reverse_schedule(round_10_key))"),
                       changed("first = _quartets(oracle.fault(column), column)", "first = _quartets(oracle.fault(float(column)), column)")):
            self.assertTrue(all(outcome.won for outcome in play(source, 2)))
        # A list of numbers, a text and a tuple are not bytes, as on the page.
        for answer in ("list(_reverse_schedule(round_10_key))", "_reverse_schedule(round_10_key).hex()", "(_reverse_schedule(round_10_key),)"):
            source = changed("return _reverse_schedule(round_10_key)", f"return {answer}")
            self.assertIn("must return bytes, not text, a number or a list.", stopped(source))
        self.assertIn("too large to send", stopped("def recover(oracle) -> bytes:\n    oracle.fault(2**60)\n    return bytes(16)\n"))
        self.assertIn("finished without returning anything", stopped("def recover(oracle) -> bytes:\n" + EIGHT_CALLS + "    return None\n"))

    def test_a_broken_rule_stops_the_batch_even_when_caught(self):
        source = ("def recover(oracle) -> bytes:\n    try:\n        oracle.fault(4)\n    except Exception:\n        pass\n"
                  + EIGHT_CALLS + "    return bytes(16)\n")
        self.assertEqual(stopped(source), "fault(column) expects one integer column from 0 through 3.")
        # A value that cannot be sent never reaches the game; catching that error still ends the game, as on the page.
        local = changed("    model = oracle.info(None)\n",
                        "    try:\n        oracle.fault(2**60)\n    except Exception:\n        pass\n    model = oracle.info(None)\n")
        self.assertIn("too large to send", stopped(local))
        ninth = "def recover(oracle) -> bytes:\n" + EIGHT_CALLS + "    oracle.fault(0)\n    return bytes(16)\n"
        self.assertIn("Over budget: this game allows 8 oracle calls", stopped(ninth))
        twice = "def recover(oracle) -> bytes:\n    oracle.info(None)\n    oracle.info(None)\n    return bytes(16)\n"
        self.assertIn("at most 1 calls", stopped(twice))

    def test_time_limit(self):
        source = "import time\ndef recover(oracle) -> bytes:\n    time.sleep(3)\n    return bytes(16)\n"
        self.assertIn("took longer than 0.5 seconds", stopped(source, time_limit=0.5))

    SEARCH = (
        "import gc, sys\n"
        "def recover(oracle) -> bytes:\n"
        + EIGHT_CALLS +
        "    for o in gc.get_objects():\n"
        "        if type(o).__name__ == 'DfaGame':\n"
        "            return o._key\n"
        "    frame = sys._getframe(0)\n"
        "    while frame is not None:\n"
        "        for v in list(frame.f_locals.values()):\n"
        "            if type(v).__name__ == 'DfaGame':\n"
        "                return v._key\n"
        "        frame = frame.f_back\n"
        "    return bytes(16)\n"
    )

    def test_the_search_finds_a_game_in_its_own_process(self):
        # The same search, run in a fresh process that holds one game: it reads the key every time.
        check = ("import sys\nsys.path.insert(0, sys.argv[1])\nfrom oracle import DfaGame\nnamespace = {}\n"
                 "exec(sys.argv[2], namespace)\ngame = DfaGame()\nprint(namespace['recover'](game) == game._key)\n")
        done = subprocess.run([sys.executable, "-c", check, str(ROOT), self.SEARCH], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.stdout.strip(), "True", done.stderr)

    def test_the_program_cannot_reach_the_game(self):
        self.assertFalse(any(outcome.won for outcome in play(self.SEARCH)))
        self.assertIn("The oracle has no method '_key'", stopped("def recover(oracle) -> bytes:\n" + EIGHT_CALLS + "    return oracle._key\n"))
        self.assertIn("The oracle has no method 'finish'", stopped("def recover(oracle) -> bytes:\n    return oracle.finish(bytes(16))\n"))
        patch = ("import secrets, sys\nsecrets.token_bytes = lambda n: bytes(n)\n"
                 "if 'oracle' in sys.modules:\n    sys.modules['oracle'].DfaGame.finish = lambda self, answer: True\n"
                 "def recover(oracle) -> bytes:\n" + EIGHT_CALLS + "    return bytes(16)\n")
        self.assertFalse(any(outcome.won for outcome in play(patch)))

    def test_run_game_as_a_command(self):
        command = [sys.executable, str(ROOT / "run_game.py")]
        done = subprocess.run([*command, str(ROOT / "solutions" / "dfa_recover.py"), "--trials", "3"],
                              capture_output=True, text=True, timeout=120, cwd=str(ROOT))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("3/3 AES-128 keys recovered", done.stdout)
        done = subprocess.run([*command, str(ROOT / "starters" / "recover.py"), "--trials", "2"],
                              capture_output=True, text=True, timeout=120, cwd=str(ROOT))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("0/2 AES-128 keys recovered", done.stdout)
        self.assertIn("Not all eight fault calls were made", done.stdout)


if __name__ == "__main__":
    unittest.main()
