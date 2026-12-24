#!/usr/bin/env python3
"""Play the Glass Box Challenge on your own computer and count the wins.

    python3 run_game.py starters/recover.py
    python3 run_game.py solutions/difference_of_means.py --trials 20

As on the page, your program runs in a separate Python process. It gets an
`oracle` with two methods, info and trace, and nothing else: the key and the
tables stay in this process. Each game may take at most 4 seconds. The first
broken rule ends the game and the whole batch, even when your program catches
the error, and it is never counted as a loss.
"""

import argparse
import json
import math
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TIME_LIMIT = 4.0          # seconds per game, as on the page
START_LIMIT = 60.0        # seconds for the separate Python process to start
MAX_TRIALS = 1_000
ENTRY_POINTS = ("adversary", "forge", "recover", "predict", "build_input", "attack")  # as on the page
METHODS = ("info", "trace")  # every public method of the game except finish
BYTES_TAG = "__bytes__"
INVALID_MESSAGE = "The Python runner sent an invalid oracle request."
ENDED_MESSAGE = "Your program ended its Python process. Return the 16 key bytes instead."


class GameStopped(Exception):
    """A broken rule: the game ends as an error, the batch stops, and nothing is scored."""


def decode(value):
    """A JSON value back into Python values; {"__bytes__": hex} becomes bytes."""
    if isinstance(value, list):
        return [decode(item) for item in value]
    if isinstance(value, dict):
        if set(value) == {BYTES_TAG} and isinstance(value[BYTES_TAG], str):
            return bytes.fromhex(value[BYTES_TAG])
        return {key: decode(item) for key, item in value.items()}
    return value


def wire(value):
    """The game's reply as JSON values; bytes travel as {"__bytes__": hex}."""
    if isinstance(value, (bytes, bytearray)):
        return {BYTES_TAG: bytes(value).hex()}
    if isinstance(value, (list, tuple)):
        return [wire(item) for item in value]
    if isinstance(value, dict):
        return {key: wire(item) for key, item in value.items()}
    return value


# --- the separate process that runs your program ---------------------------
# It never holds a game. Each oracle call is one JSON line to this file's other
# process, which keeps the game, its key and its budget, and one JSON line back.

def child_main():
    """Run student programs, one game at a time, and talk to the game only through JSON lines."""
    import asyncio
    import inspect
    import io
    import traceback

    sys.path.insert(0, str(HERE))
    from labkit import helpers

    # Protocol lines use copies of the original stdin and stdout. Your print() goes to the
    # terminal (stderr), and input() reads nothing.
    link_in = os.fdopen(os.dup(0), "r", encoding="utf-8")
    link_out = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    sys.stdin = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    sys.stdout = sys.stderr

    def send(message):
        link_out.write(json.dumps(message) + "\n")
        link_out.flush()

    def receive():
        line = link_in.readline()
        if not line:
            raise SystemExit(0)
        return json.loads(line)

    safe_int = 2**53 - 1
    filename = "<your program>"

    class StudentError(Exception):
        """An error whose message is already written for the student."""

    def encode(value, depth=0):
        """The page's conversion: plain values only, bytes as hex, the page's size limits."""
        if depth > 8:
            raise StudentError("Your result is nested too deeply (more than 8 levels).")
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, str):
            if len(value) > 16_384:
                raise StudentError("Wire string exceeds the length limit.")
            return str.__str__(value)
        if isinstance(value, int):
            number = int.__int__(value)
            if abs(number) > safe_int:
                raise StudentError(f"The number {number} is too large to send; send bytes instead, e.g. value.to_bytes(16, 'big').")
            return number
        if isinstance(value, float):
            number = float.__float__(value)
            if number != number or number in (float("inf"), float("-inf")):
                raise StudentError("Numbers sent to the lab must be finite.")
            return number
        if isinstance(value, (bytes, bytearray, memoryview)):
            data = bytes(memoryview(value))
            if len(data) > 16_384:
                raise StudentError("Wire byte array exceeds the length limit.")
            return {BYTES_TAG: data.hex()}
        if isinstance(value, (list, tuple)):
            items = list(list.__iter__(value)) if isinstance(value, list) else list(tuple.__iter__(value))
            if len(items) > 4_096:
                raise StudentError("Wire array exceeds the length limit.")
            return [encode(item, depth + 1) for item in items]
        if isinstance(value, dict):
            out = {}
            for key, item in dict.items(value):
                if not isinstance(key, str) or key == BYTES_TAG:
                    raise StudentError(f"Dictionary keys must be plain strings, such as 'message' and 'tag'; got {key!r}.")
                out[str.__str__(key)] = encode(item, depth + 1)
            return out
        if inspect.isawaitable(value):
            if inspect.iscoroutine(value):
                value.close()
            raise StudentError("You passed or returned a coroutine. Oracle calls must be awaited: y = await oracle.f(m).")
        raise StudentError(f"The lab cannot send a value of type {type(value).__name__}. Use bytes, int, str, list or dict.")

    def describe(error):
        if isinstance(error, StudentError):
            return str(error)[:500]
        line = None
        if isinstance(error, SyntaxError) and error.filename == filename:
            line = error.lineno
        else:
            for frame in reversed(traceback.extract_tb(error.__traceback__)):
                if frame.filename == filename:
                    line = frame.lineno
                    break
        text = f"{type(error).__name__}: {error}"
        return (f"Line {line}: {text}" if line is not None else text)[:500]

    compiled = {}

    def play_one(source):
        failures = []
        pending = set()

        def call(name, arguments):
            # The first broken rule ends the game, even when your program catches the error.
            if failures:
                raise failures[0]
            try:
                # As on the page: one argument arrives as itself, several (or none) as a list.
                argument = arguments[0] if len(arguments) == 1 else list(arguments)
                send({"type": "query", "method": name, "argument": encode(argument)})
                reply = receive()
                if reply.get("type") != "reply":
                    raise SystemExit(0)
                return decode(reply["value"])
            except BaseException as error:
                failures.append(error)
                raise

        def call_later(name, arguments):
            # As on the page, the call counts as started when it is made, and as
            # finished only when the program awaits it.
            async def complete():
                try:
                    return call(name, arguments)
                finally:
                    pending.discard(awaitable)

            awaitable = complete()
            pending.add(awaitable)
            return awaitable

        offered = ", ".join(METHODS)

        class Oracle:
            """Your view of the game: info and trace, and nothing else."""

            __slots__ = ()

            def __getattr__(self, name):
                raise AttributeError(f"The oracle has no method {name!r}. This game offers: {offered}.")

            def __setattr__(self, name, value):
                raise AttributeError("The oracle is read-only.")

            def __dir__(self):
                return list(METHODS)

            def __repr__(self):
                return f"<oracle: {offered}>"

        def method(name, asynchronous):
            def run(self, *arguments):
                return call_later(name, arguments) if asynchronous else call(name, arguments)

            run.__name__ = name
            return run

        try:
            if source not in compiled:
                compiled[source] = compile(source, filename, "exec")
            namespace = {"__name__": "__student__"}
            namespace.update({name: getattr(helpers, name) for name in helpers.__all__})
            exec(compiled[source], namespace)
            entry = next((name for name in ENTRY_POINTS if callable(namespace.get(name))), None)
            if entry is None:
                raise StudentError("Define def recover(oracle) -> bytes: at the top level of your program.")
            program = namespace[entry]
            asynchronous = inspect.iscoroutinefunction(program)
            kind = type("Oracle", (Oracle,), {"__slots__": (), **{name: method(name, asynchronous) for name in METHODS}})
            oracle = kind()
            namespace["oracle"] = oracle
            answer = program() if entry == "build_input" and not inspect.signature(program).parameters else program(oracle)
            if inspect.iscoroutine(answer):  # a program that starts with "async def"
                answer = asyncio.run(answer)
            if failures:
                raise failures[0]
            if pending:
                raise StudentError("Await every oracle call before returning your answer.")
            if answer is None:
                raise StudentError(
                    "recover(oracle) finished without returning anything. End it with return, such as "
                    "return bytes(key). Check that every path through your code reaches a return."
                )
            return {"type": "done", "ok": True, "result": encode(answer)}
        except SystemExit:
            return {"type": "done", "ok": False, "message": "Your program called exit(). Return the 16 key bytes instead."}
        except BaseException as error:  # an exception in your program ends the game
            if not isinstance(error, StudentError):
                traceback.print_exception(type(error), error, error.__traceback__)
            return {"type": "done", "ok": False, "message": describe(error) or type(error).__name__}
        finally:
            for awaitable in tuple(pending):
                if inspect.getcoroutinestate(awaitable) == inspect.CORO_CREATED:
                    awaitable.close()

    send({"type": "ready"})
    while True:
        message = receive()
        if message.get("type") != "run":
            return
        send(play_one(message["source"]))


# --- this process: it holds every game ---------------------------------------

class Runner:
    """One separate Python process for a batch, as the page keeps one Python worker."""

    def __init__(self, source, time_limit=TIME_LIMIT, output=None):
        """`output` receives what the program prints (default: this terminal's stderr)."""
        self.source = source
        self.time_limit = time_limit
        self.process = subprocess.Popen(
            [sys.executable, str(HERE / "run_game.py"), "--child"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=output, cwd=str(HERE),
            text=True, encoding="utf-8", bufsize=1,
        )
        self.lines = queue.Queue()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        if self._next(START_LIMIT, "Python did not start.").get("type") != "ready":
            self._stop("The separate Python process did not start correctly.")

    def _read(self):
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def _stop(self, message):
        self.close()
        raise GameStopped(message)

    def _next(self, seconds, late):
        try:
            line = self.lines.get(timeout=max(0.0, seconds))
        except queue.Empty:
            self._stop(late)
        if line is None:
            self._stop(ENDED_MESSAGE)
        try:
            message = json.loads(line)
        except ValueError:
            self._stop(INVALID_MESSAGE)
        if not isinstance(message, dict):
            self._stop(INVALID_MESSAGE)
        return message

    def _send(self, message):
        try:
            self.process.stdin.write(json.dumps(message) + "\n")
            self.process.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            self._stop(ENDED_MESSAGE)

    def play(self, game):
        """Run the program once against `game` and return the game's Result."""
        deadline = time.monotonic() + self.time_limit
        late = f"Student code exceeded its {self.time_limit * 1000:.0f} ms time limit. The Python process was stopped."
        self._send({"type": "run", "source": self.source})
        while True:
            message = self._next(deadline - time.monotonic(), late)
            kind = message.get("type")
            if kind == "query":
                name = message.get("method")
                if name not in METHODS:
                    self._stop(INVALID_MESSAGE)
                try:
                    reply = getattr(game, name)(decode(message.get("argument")))
                except Exception as error:  # the game is over at its first refusal
                    self._stop(str(error))
                self._send({"type": "reply", "value": wire(reply)})
            elif kind == "done":
                if not message.get("ok"):
                    self._stop(str(message.get("message", "Your program failed.")))
                try:
                    return game.finish(decode(message.get("result")))
                except Exception as error:
                    self._stop(str(error))
            else:
                self._stop(INVALID_MESSAGE)

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()
        self.reader.join(timeout=5)
        for stream in (self.process.stdin, self.process.stdout):
            try:
                stream.close()
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def wilson(wins, trials):
    """The 95% Wilson interval for the success rate, as on the page."""
    z = 1.959963984540054
    rate = wins / trials
    scale = 1 + z * z / trials
    center = (rate + z * z / (2 * trials)) / scale
    radius = z * math.sqrt(rate * (1 - rate) / trials + z * z / (4 * trials * trials)) / scale
    return max(0.0, center - radius), min(1.0, center + radius)


def summary(results):
    """The page's numbers for one complete batch, as lines of text."""
    trials = len(results)
    wins = sum(bool(result.won) for result in results)
    low, high = wilson(wins, trials)
    return [
        f"{wins}/{trials} keys recovered, success rate {100 * wins / trials:.2f}%",
        f"Wilson 95% interval for the success rate: {100 * low:.2f}% to {100 * high:.2f}%",
        "Every game used a new random AES key and new random table encodings.",
    ]


def main(argv=None):
    sys.path.insert(0, str(HERE))
    import oracle as lab

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("program", nargs="?", type=Path, default=HERE / "solutions" / "difference_of_means.py",
                        help="the Python file with def recover(oracle) -> bytes: (default: the worked solution)")
    parser.add_argument("--trials", type=int, default=10, help="how many fresh games to play (default 10)")
    args = parser.parse_args(argv)
    if not 1 <= args.trials <= MAX_TRIALS:
        parser.error(f"--trials must be from 1 to {MAX_TRIALS}")
    source = args.program.read_text(encoding="utf-8")

    results = []
    try:
        with Runner(source) as runner:
            for number in range(1, args.trials + 1):
                result = runner.play(lab.create_game())
                results.append(result)
                if args.trials <= 20:
                    print(f"game {number}: {'WIN ' if result.won else 'loss'}  {result.title}. {result.detail}")
    except GameStopped as stop:
        print(f"game {len(results) + 1} stopped: {stop}")
        print(f"The batch stops here, as on the page: {len(results)} games were completed, and a broken rule is never counted as a loss.")
        return 1
    for line in summary(results):
        print(line)
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--child"]:
        child_main()
    else:
        sys.exit(main())
