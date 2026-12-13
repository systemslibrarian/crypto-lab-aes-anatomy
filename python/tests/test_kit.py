import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import DfaGame, GameError, aes128_encrypt, fault_pair
from solutions.dfa_recover import recover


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


if __name__ == "__main__":
    unittest.main()
